import asyncio
import math
import re
from datetime import UTC, datetime

from langchain_core.tools import ToolException
from mcp import McpError
from pydantic import TypeAdapter, ValidationError

from api.contracts import Alert, FlowEvidence, FlowPage, ModelStatus
from pipeline.detector import FEATURE_NAMES
from pipeline.investigation.contracts import Assessment, Investigation, Question, Source, TraceEvent
from pipeline.investigation.mcp_reader import READ_TOOLS, open_reader
from pipeline.investigation.provider import ProviderUnavailable
from pipeline.investigation.references import ReferenceUnavailable

MAX_READS = 8
HISTORY_LIMIT = 10
TECHNIQUE_ID = re.compile(r"\bT[0-9]{4}(?:\.[0-9]{3})?\b")


class EvidenceUnavailable(Exception):
    pass


def bound_assessment(assessment: Assessment, flows: set[str], sources: set[str]) -> None:
    cited_flows = set(assessment.flow_ids)
    cited_sources = set(assessment.source_ids)
    techniques = {item.technique_id for item in assessment.hypotheses}
    if not cited_flows <= flows or not cited_sources <= sources:
        raise EvidenceUnavailable("The model cited evidence outside this investigation")
    if assessment.verdict != "inconclusive" and not cited_flows:
        raise EvidenceUnavailable("The model returned a verdict without a flow reference")
    for item in assessment.hypotheses:
        if item.technique_id not in cited_sources or not set(item.flow_ids) <= cited_flows:
            raise EvidenceUnavailable("A technique hypothesis is missing supporting citations")
    if set(TECHNIQUE_ID.findall(assessment.summary)) - techniques:
        raise EvidenceUnavailable("The model mentioned a technique without a supported hypothesis")
    if assessment.disposition == "consider_simulated_block" and (
        assessment.verdict != "confirmed" or not assessment.hypotheses
    ):
        raise EvidenceUnavailable("A simulated response requires a corroborated assessment")


def flow_summary(flow: FlowEvidence) -> dict:
    return {
        "flow_id": flow.flow_id, "event_time": flow.event_time.isoformat(),
        "source_host_id": flow.source_host_id, "destination_host_id": flow.destination_host_id,
        "features": {name: flow.features[name] for name in FEATURE_NAMES
                     if name in flow.features and math.isfinite(flow.features[name])},
    }


async def investigate(grant, base_url, index, provider, *, question=None, notify=None,
                      reader_factory=open_reader, timeout=45) -> Investigation:
    if question is not None:
        question = TypeAdapter(Question).validate_python(question)
    scope = grant.scope
    trace = []
    flows = {}
    sources = []
    alert = None
    coverage = "The archive supplies sampled flow aggregates. Corroborating logs may be unavailable."
    args = {"run_id": scope.run_id, "through": scope.through.isoformat()}

    def record(tool, status, detail):
        event = TraceEvent(tool=tool, at=datetime.now(UTC), status=status, detail=detail)
        trace.append(event)
        if notify:
            notify(event)

    async def read(invoke, tool, schema, parameters, references):
        if tool not in READ_TOOLS:
            raise EvidenceUnavailable("The investigation requested an unknown read tool")
        for attempt in range(2):
            if len(trace) >= MAX_READS:
                raise EvidenceUnavailable("The investigation reached its read-call limit")
            try:
                result = await invoke(tool, parameters)
            except (McpError, ToolException, TimeoutError):
                record(tool, "failed", "Detector read failed" + (". Retrying within the case budget." if attempt == 0 else "."))
            else:
                try:
                    value = schema.model_validate(result)
                    detail = references(value)
                except (ValidationError, EvidenceUnavailable):
                    record(tool, "failed", "Detector response did not match the selected case")
                    raise EvidenceUnavailable("Detector evidence did not match the selected replay") from None
                record(tool, "ok", detail)
                return value
        raise EvidenceUnavailable(f"Detector read failed for {tool}")

    def alert_reference(value):
        if (value.alert_id, value.run_id, value.host_id, value.flow_id, value.model_version) != (
            scope.alert_id, scope.run_id, scope.host_id, scope.flow_id, scope.model_version,
        ) or value.event_time > scope.through:
            raise EvidenceUnavailable
        return f"Alert {value.alert_id}"

    def primary_reference(value):
        if (value.flow_id, value.run_id, value.source_host_id) != (scope.flow_id, scope.run_id, scope.host_id):
            raise EvidenceUnavailable
        if value.event_time > scope.through:
            raise EvidenceUnavailable
        return f"Flow {value.flow_id}"

    def history_reference(value):
        if len(value.items) > HISTORY_LIMIT or any(
            item.run_id != scope.run_id or not scope.since <= item.event_time <= scope.through
            or scope.host_id not in (item.source_host_id, item.destination_host_id) for item in value.items
        ):
            raise EvidenceUnavailable
        return f"{len(value.items)} flow records for {scope.host_id}"

    def model_reference(value):
        if value.model_version != scope.model_version:
            raise EvidenceUnavailable
        return f"Detector {value.model_version}"

    try:
        async with asyncio.timeout(timeout):
            async with reader_factory(base_url, grant.token) as invoke:
                alert = await read(invoke, "get_alert", Alert, {**args, "alert_id": scope.alert_id}, alert_reference)
                flow = await read(invoke, "get_flow", FlowEvidence, {**args, "flow_id": scope.flow_id}, primary_reference)
                flows[flow.flow_id] = flow_summary(flow)
                history = await read(invoke, "host_history", FlowPage, {
                    **args, "host_id": scope.host_id, "limit": HISTORY_LIMIT, "since": scope.since.isoformat(),
                }, history_reference)
                flows.update({item.flow_id: flow_summary(item) for item in history.items})
                observed = "No host flows returned."
                if history.items:
                    first = min(item.event_time for item in history.items).isoformat()
                    last = max(item.event_time for item in history.items).isoformat()
                    observed = f"{len(history.items)} host flows returned from {first} to {last}."
                page = " Results reached the displayed page limit." if history.next_offset is not None else ""
                coverage = (f"Window {scope.since.isoformat()} to {scope.through.isoformat()}. {observed}{page} "
                            "The replay is a sample, so gaps in coverage are possible.")
                model = await read(invoke, "model_status", ModelStatus, {"run_id": scope.run_id}, model_reference)

            search = ("Review sampled network flow packets bytes duration and anomalous traffic "
                      "host history replay coverage manual corroboration " + (question or ""))
            try:
                sources = index.search(search)
            except ReferenceUnavailable:
                record("reference_search", "failed", "The local reference index was unavailable")
                raise
            record("reference_search", "ok", f"{len(sources)} local references returned")
            if provider is None:
                raise ProviderUnavailable("No assessment provider is configured. Evidence review is available.")
            assessment = await provider.assess({
                "question": question or "Investigate the selected anomaly.",
                "alert": alert.model_dump(mode="json"), "model": model.model_dump(mode="json"),
                "flows": list(flows.values()), "coverage": coverage,
                "references": [reference.model_dump(mode="json") for reference in sources],
            })
            bound_assessment(assessment, set(flows), {reference.source_id for reference in sources})
            status, reason = "complete", None
    except TimeoutError:
        status, reason = "partial", "The investigation reached its time limit"
    except (EvidenceUnavailable, ProviderUnavailable, ReferenceUnavailable) as exc:
        status, reason = "partial", str(exc)
    except (ExceptionGroup, McpError, ToolException, OSError):
        status, reason = "partial", "The detector tool session was unavailable"

    if status == "partial":
        assessment = Assessment(
            verdict="inconclusive", severity=alert.severity if alert else "low",
            disposition="review_manually", flow_ids=list(flows)[:10], source_ids=[], hypotheses=[],
            summary=f"The investigation collected {len(flows)} flow records. Review the available evidence and coverage.",
        )
    return Investigation(
        scope=scope, question=question, assessment=assessment, status=status, reason=reason,
        evidence_ids=list(flows), sources=[Source.model_validate(item, from_attributes=True) for item in sources],
        coverage=coverage, reference_version=index.version, provider_model=provider.name if provider else None,
        trace=trace,
    )
