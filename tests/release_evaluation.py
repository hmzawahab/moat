"""Run a local evidence-workflow evaluation against frozen CIC-IDS2017 alerts."""

import argparse
import asyncio
import json
import os
import shutil
import sys
from collections import Counter
from contextlib import asynccontextmanager
from dataclasses import dataclass
from hashlib import sha256 as hash_bytes
from pathlib import Path
from secrets import token_hex
from statistics import median
from tempfile import TemporaryDirectory
from time import monotonic
from uuid import uuid4

import httpx
from langchain_core.tools import ToolException
from sklearn.metrics import confusion_matrix

from api.store import connect
from data_prep.prepare import Example, prepare_archive
from pipeline.detector import Detector, sha256
from pipeline.investigation.contracts import Assessment, ScopeGrant
from pipeline.investigation.mcp_reader import open_reader
from pipeline.investigation.provider import NIM_MODEL, NvidiaAssessment
from pipeline.investigation.references import ReferenceIndex
from pipeline.investigation.workflow import investigate
from pipeline.train import arrays
from tests.hosted_smoke import free_port, process

SEED = "moat-release-v1"
EXPECTED_TOOLS = ["get_alert", "get_flow", "host_history", "model_status", "reference_search"]


@dataclass(frozen=True)
class Case:
    example: Example
    missing_flow: bool

    @property
    def reference_label(self):
        return "confirmed" if self.example.target else "false_alarm"


def freeze_cases(archive, baseline, output):
    manifest = json.loads((baseline / "manifest.json").read_text())
    if sha256(archive) != manifest["provenance"]["archive_sha256"]:
        raise ValueError("The archive does not match the frozen benchmark")
    membership_path = baseline / "splits.jsonl"
    if sha256(membership_path) != manifest["split_sha256"]:
        raise ValueError("The split ledger does not match the frozen benchmark")
    splits, _ = prepare_archive(archive)
    holdout = splits["holdout"]
    with membership_path.open() as stream:
        frozen = {(row["flow_id"], row["group_id"], row["feature_id"])
                  for line in stream if (row := json.loads(line))["partition"] == "holdout"}
    reproduced = {(row.flow.flow_id, row.group_id, row.feature_id) for row in holdout}
    if len(reproduced) != len(holdout) or frozen != reproduced:
        raise ValueError("The reproduced holdout differs from the ledger")
    model = Detector.load(baseline)
    features, labels = arrays(holdout)
    scores = model.model.predict_proba(features)[:, 1]
    predicted = scores >= model.threshold
    tn, fp, fn, tp = (int(item) for item in confusion_matrix(labels, predicted, labels=[False, True]).ravel())
    counts = {"tn": tn, "fp": fp, "fn": fn, "tp": tp}
    if any(value != manifest["metrics"]["holdout"]["random_forest"][key] for key, value in counts.items()):
        raise ValueError("The locked threshold did not reproduce the existing metrics")
    cases = []
    for target in (0, 1):
        ranked = sorted(
            (example for example, raised in zip(holdout, predicted, strict=True) if raised and example.target == target),
            key=lambda example: hash_bytes(f"{SEED}:{example.flow.flow_id}".encode()).digest(),
        )
        if len(ranked) < 25:
            raise ValueError("Each reference class needs 25 detector-positive candidates")
        cases.extend(Case(example, position >= 20) for position, example in enumerate(ranked[:25]))
    roster = [{
        "flow_id": case.example.flow.flow_id, "reference_label": case.reference_label,
        "scenario": "missing_primary_flow" if case.missing_flow else "available_evidence",
    } for case in cases]
    roster_bytes = (json.dumps(roster, indent=2, sort_keys=True) + "\n").encode()
    (output / "case-roster.json").write_bytes(roster_bytes)
    metrics = {
        **counts, "support": len(holdout), "precision": tp / (tp + fp), "recall": tp / (tp + fn),
        "f1": 2 * tp / (2 * tp + fp + fn), "false_positive_rate": fp / (fp + tn),
    }
    return cases, manifest, metrics, hash_bytes(roster_bytes).hexdigest()


def export_replay(cases, baseline, manifest, destination):
    destination.mkdir()
    shutil.copyfile(baseline / "detector.joblib", destination / "detector.joblib")
    records = sorted((case.example.flow for case in cases), key=lambda flow: (flow.event_time, flow.flow_id))
    replay_path = destination / "replay.jsonl"
    replay_path.write_text("".join(json.dumps(flow.as_record(), sort_keys=True) + "\n" for flow in records))
    evaluation_manifest = {key: value for key, value in manifest.items() if key != "adaptation_sha256"}
    evaluation_manifest.update(dataset="Read-only release holdout evaluation", replay_sha256=sha256(replay_path))
    (destination / "manifest.json").write_text(json.dumps(evaluation_manifest))


class EvidenceProbe:
    """Exercise validated citation rendering without predicting an analyst verdict."""

    name = "deterministic-evidence-probe"

    async def assess(self, payload):
        return Assessment(
            verdict="inconclusive", severity=payload["alert"]["severity"],
            summary="The evaluation probe received scoped archived flow evidence.",
            disposition="review_manually", flow_ids=[payload["alert"]["flow_id"]],
            source_ids=[item["source_id"] for item in payload["references"][:1]], hypotheses=[],
        )


class PacedAssessment:
    def __init__(self, provider):
        self.provider = provider
        self.name = provider.name
        self.next_request = 0.0
        self.lock = asyncio.Lock()

    async def assess(self, payload):
        async with self.lock:
            await asyncio.sleep(max(0.0, self.next_request - monotonic()))
            self.next_request = monotonic() + 2.5
        return await self.provider.assess(payload)


class RecordedAssessment:
    def __init__(self, provider):
        self.provider = provider
        self.name = provider.name
        self.evidence = None

    async def assess(self, payload):
        self.evidence = payload
        return await self.provider.assess(payload)


@asynccontextmanager
async def missing_flow_reader(base_url, token):
    async with open_reader(base_url, token) as read:
        async def read_with_missing_flow(tool, parameters):
            if tool == "get_flow":
                raise ToolException("Primary flow unavailable in this test case")
            return await read(tool, parameters)
        yield read_with_missing_flow


async def wait_state(client, path, check, *, params=None):
    deadline = monotonic() + 35
    while monotonic() < deadline:
        try:
            response = await client.get(path, params=params)
            if response.is_success and check(response.json()):
                return response.json()
        except httpx.ConnectError:
            pass
        await asyncio.sleep(.20)
    raise TimeoutError(f"Expected state was unavailable at {path}")


async def exercise(cases, base_url, env, provider, *, live):
    read = {"X-Moat-Read-Token": env["MOAT_READ_TOKEN"]}
    investigation = {"X-Moat-Investigation-Token": env["MOAT_INVESTIGATION_TOKEN"]}
    replay = {"X-Moat-Replay-Token": env["MOAT_REPLAY_TOKEN"]}
    async with httpx.AsyncClient(base_url=base_url, timeout=8, headers=read) as client:
        await wait_state(client, "/readyz", lambda data: data["status"] == "ready")
        initial = await client.get("/v1/replays/current")
        if initial.json() is not None:
            raise ValueError("Evaluation expects an unused database")
        started = await client.post("/v1/replays", headers=replay, json={"request_id": str(uuid4())})
        started.raise_for_status()
        run_id = started.json()["run_id"]
        current = await wait_state(client, f"/v1/replays/{run_id}", lambda row: row["status"] == "completed")
        response = await client.get("/v1/alerts", params={"run_id": run_id, "limit": 50})
        response.raise_for_status()
        page = response.json()
        alerts = {item["flow_id"]: item for item in page["items"]}
        if len(alerts) != len(cases) or page.get("next_offset"):
            raise AssertionError("Replay alerts did not match the frozen case roster")

        index = ReferenceIndex()
        slots = asyncio.Semaphore(3 if live else 4)

        async def evaluate(case):
            async with slots:
                alert = alerts[case.example.flow.flow_id]
                granted = await client.post("/v1/investigations/scope", headers=investigation, json={
                    "run_id": run_id, "alert_id": alert["alert_id"], "through": current["observed_at"],
                })
                granted.raise_for_status()
                grant = ScopeGrant.model_validate(granted.json())
                probe = RecordedAssessment(provider)
                began = monotonic()
                result = await investigate(grant, base_url, index, probe, reader_factory=(
                    missing_flow_reader if case.missing_flow else open_reader))
                elapsed = monotonic() - began
                if result.scope != grant.scope:
                    raise AssertionError("The result was outside the requested case scope")
                observed = [event.tool for event in result.trace if event.status == "ok"]
                if case.missing_flow:
                    if (probe.evidence is not None or result.status != "partial" or observed != ["get_alert"]
                            or result.evidence_ids or result.assessment.verdict != "inconclusive"):
                        raise AssertionError(f"Missing-flow case did not degrade correctly: {result.reason}")
                else:
                    if observed != EXPECTED_TOOLS or probe.evidence is None:
                        raise AssertionError(f"Complete-evidence reads did not pass: {result.reason}")
                    if not live and (result.status != "complete" or result.assessment.verdict != "inconclusive"
                                     or result.assessment.flow_ids != [case.example.flow.flow_id]
                                     or len(result.assessment.source_ids) != 1):
                        raise AssertionError(f"Offline assessment probe did not pass: {result.reason}")
                case_id = hash_bytes(f"{SEED}:study:{case.example.flow.flow_id}".encode()).hexdigest()[:16]
                row = {
                    "case_id": case_id, "reference_label": case.reference_label,
                    "assessment_attempted": probe.evidence is not None, "status": result.status,
                    "verdict": result.assessment.verdict, "reason": result.reason,
                    "successful_tools": observed, "flow_citations": len(result.assessment.flow_ids),
                    "source_citations": len(result.assessment.source_ids), "elapsed_seconds": round(elapsed, 3),
                }
                packet = None if probe.evidence is None else {
                    "case_id": case_id, "evidence": probe.evidence,
                    "assistance": result.assessment.model_dump(mode="json"), "assistance_status": result.status,
                }
                return row, packet

        by_label = ([case for case in cases if case.example.target == target] for target in (0, 1))
        outcomes = await asyncio.gather(*(evaluate(case) for pair in zip(*by_label, strict=True) for case in pair))
        return [row for row, _ in outcomes], [packet for _, packet in outcomes if packet is not None]


def agreement(results):
    eligible = [row for row in results if row["assessment_attempted"]]
    matrix = {label: dict.fromkeys(("confirmed", "false_alarm", "inconclusive", "partial"), 0)
              for label in ("confirmed", "false_alarm")}
    for row in eligible:
        outcome = row["verdict"] if row["status"] == "complete" else "partial"
        matrix[row["reference_label"]][outcome] += 1
    correct = sum(outcomes[label] for label, outcomes in matrix.items())
    decisive = sum(outcomes["confirmed"] + outcomes["false_alarm"] for outcomes in matrix.values())
    return {
        "eligible_cases": len(eligible), "outcomes_by_reference": matrix, "agreed": correct, "decisive": decisive,
        "agreement_all": correct / len(eligible), "agreement_when_decisive": correct / decisive if decisive else None,
        "partial_reasons": dict(Counter(row["reason"] for row in eligible if row["status"] == "partial")),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--live-nvidia", action="store_true", help="Run the existing NVIDIA NIM assessment on available cases")
    args = parser.parse_args()
    api_key = os.environ.get("NVIDIA_API_KEY") if args.live_nvidia else None
    if args.live_nvidia and not api_key:
        parser.error("--live-nvidia requires NVIDIA_API_KEY")
    provider = PacedAssessment(NvidiaAssessment(NIM_MODEL, api_key)) if api_key else EvidenceProbe()
    with connect() as db:
        if db.execute("SELECT to_regclass('replay_runs') AS relation").fetchone()["relation"] is not None:
            raise ValueError("Evaluation requires an empty disposable PostgreSQL database")
    args.output.mkdir(parents=True)
    cases, manifest, holdout, roster_sha256 = freeze_cases(args.archive, args.baseline, args.output)
    with TemporaryDirectory() as temporary:
        bundle = Path(temporary) / "bundle"
        export_replay(cases, args.baseline, manifest, bundle)
        port = free_port()
        env = {**os.environ, "MOAT_AUTH_MODE": "local", "MOAT_BUNDLE_DIR": str(bundle), "MOAT_REPLAY_INTERVAL": ".1",
               **{f"MOAT_{name}_TOKEN": token_hex(32) for name in ("READ", "REPLAY", "INVESTIGATION")}}
        env.pop("MOAT_ANALYST_TOKEN", None)
        env.pop("NVIDIA_API_KEY", None)
        env.pop("ANTHROPIC_API_KEY", None)
        with process([sys.executable, "-m", "uvicorn", "api.main:app", "--host", "127.0.0.1", "--port", str(port),
                      "--no-access-log"], env):
            results, packets = asyncio.run(exercise(cases, f"http://127.0.0.1:{port}", env, provider, live=args.live_nvidia))
    report = {
        "model_version": manifest["model_version"], "threshold": manifest["threshold"],
        "frozen_split_sha256": manifest["split_sha256"], "case_roster_sha256": roster_sha256,
        "holdout_detector": holdout, "workflow_provider": provider.name,
        "reference_labels": dict(Counter(row["reference_label"] for row in results)),
        "statuses": dict(Counter(row["status"] for row in results)),
        "median_workflow_seconds": {
            status: round(median(item["elapsed_seconds"] for item in results if item["status"] == status), 3)
            for status in sorted({item["status"] for item in results})
        },
        "cases": results,
    }
    if args.live_nvidia:
        report["verdict_agreement"] = agreement(results)
        packets.sort(key=lambda item: item["case_id"])
        (args.output / "study-cases.jsonl").write_text("".join(json.dumps(packet) + "\n" for packet in packets))
    (args.output / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({key: value for key, value in report.items() if key != "cases"}, indent=2))


if __name__ == "__main__":
    main()
