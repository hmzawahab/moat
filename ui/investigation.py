import asyncio
from datetime import UTC
from uuid import uuid4

import requests
import streamlit as st
from pydantic import ValidationError

from pipeline.investigation.contracts import Investigation, ScopeGrant
from pipeline.investigation.provider import configured_provider
from pipeline.investigation.references import ReferenceIndex
from pipeline.investigation.workflow import investigate
from ui.traffic import utc_time


@st.cache_resource
def reference_index():
    return ReferenceIndex()


def show_flow(read, run_id, through, flow_id):
    try:
        flow = read(f"/v1/flows/{flow_id}", run_id=run_id, through=through)
    except (requests.RequestException, ValueError):
        st.warning("Flow evidence is unavailable. Use Refresh queue to retry.")
        return
    st.caption(f"{flow['source_host_id']} → {flow['destination_host_id']} · {utc_time(flow['event_time']):%d %b %H:%M:%S} UTC")
    st.text(flow["flow_id"])
    fields = {
        "duration_us": "Duration (µs)", "forward_packets": "Forward packets",
        "reverse_packets": "Reverse packets", "forward_bytes": "Forward bytes",
        "reverse_bytes": "Reverse bytes", "packet_length_mean": "Mean packet length",
        "packet_length_std": "Packet length standard deviation", "interarrival_mean_us": "Mean interarrival (µs)",
        "interarrival_std_us": "Interarrival standard deviation (µs)",
    }
    st.dataframe([{"Feature": label, "Value": flow["features"][name]} for name, label in fields.items()
                  if name in flow["features"]], hide_index=True)


def show_result(read, result: Investigation):
    if result.reason:
        st.warning(result.reason)
    if result.provider_model and result.status == "complete":
        st.caption(f"Assessment model · {result.provider_model}")
    assessment = result.assessment
    st.markdown(f"**{assessment.verdict.replace('_', ' ').title()} · {assessment.severity.title()} severity**")
    st.text(assessment.summary)
    st.caption(f"Suggested action · {assessment.disposition.replace('_', ' ')}")
    st.caption(result.coverage)
    if assessment.hypotheses:
        st.text("Technique hypotheses · " + ", ".join(item.technique_id for item in assessment.hypotheses))

    case_id = str(result.scope.case_id)
    if result.evidence_ids:
        flow_id = st.selectbox("Open flow evidence", result.evidence_ids, index=None,
                               key=f"evidence:{case_id}", placeholder="Choose an evidence record")
        if flow_id:
            show_flow(read, result.scope.run_id, result.scope.through.isoformat(), flow_id)
    if result.sources:
        with st.expander("References"):
            cited = set(assessment.source_ids)
            for source in result.sources:
                title = f"{source.source_id} · {source.title}"
                if source.url.startswith("https://attack.mitre.org/techniques/"):
                    st.link_button(title, source.url)
                else:
                    st.text(title)
                st.caption(f"{source.version} · {'Cited in assessment' if source.source_id in cited else 'Retrieved'}")
    with st.expander("Investigation activity"):
        if result.trace:
            st.dataframe([{
                "Time (UTC)": f"{event.at.astimezone(UTC):%H:%M:%S}",
                "Tool": event.tool, "Status": event.status.title(), "Result": event.detail,
            } for event in result.trace], hide_index=True)
        else:
            st.caption("No tool results available.")


def investigation_panel(base_url, token, current, alert, subject, read):
    run_id, alert_id = current["run_id"], alert["alert_id"]
    with st.expander("Alert flow", key=f"primary-flow:{subject}:{run_id}:{alert_id}", on_change="rerun") as details:
        if details.open:
            show_flow(read, run_id, current["observed_at"], alert["flow_id"])
    if not token:
        st.info("Investigation access is unavailable. You can still inspect the alert flow.")
        return

    session_id = st.session_state.setdefault(f"investigation-session:{subject}", str(uuid4()))
    identity = f"{session_id}:{run_id}:{alert_id}"
    history_key = f"investigations:{identity}"
    headers = {"X-Moat-Investigation-Token": token}
    results = st.session_state.get(history_key)
    if results is None:
        try:
            history = requests.get(
                f"{base_url}/v1/investigations", headers=headers,
                params={"session_id": session_id, "run_id": run_id, "alert_id": alert_id}, timeout=(2, 3),
            )
            history.raise_for_status()
            results = [Investigation.model_validate(row) for row in history.json()]
            st.session_state[history_key] = results
        except (requests.RequestException, ValueError):
            st.warning("Saved investigations are unavailable. Refresh the queue to retry.")
            return

    start = st.button("Investigate alert" if not results else "Run investigation again",
                      key=f"investigate:{identity}", type="primary", icon=":material/search:")
    if results:
        for result in reversed(results):
            if result.question:
                with st.chat_message("user"):
                    st.text(result.question)
            with st.chat_message("assistant"):
                show_result(read, result)
        question = st.chat_input("Ask about this host’s replay history", max_chars=320, key=f"question:{identity}")
    else:
        st.caption("The investigation gathers archived flow evidence and defensive references for this alert.")
        question = None

    if start or question:
        cutoff = results[0].scope.through.isoformat() if question else current["observed_at"]
        with st.status("Gathering archived flow evidence", expanded=True) as progress:
            result = run_investigation(base_url, headers, session_id, run_id, alert_id, cutoff, question, progress)
        if result:
            st.session_state[history_key] = [result, *results[:19]]
            st.rerun()
    if st.session_state.get(f"unsaved:{identity}"):
        st.warning("The last result is visible in this session. The investigation store did not confirm the save.")


def run_investigation(base_url, headers, session_id, run_id, alert_id, cutoff, question, progress):
    try:
        response = requests.post(
            f"{base_url}/v1/investigations/scope", headers=headers,
            json={"run_id": run_id, "alert_id": alert_id, "through": cutoff}, timeout=(2, 3),
        )
        response.raise_for_status()
        grant = ScopeGrant.model_validate(response.json())
        result = asyncio.run(investigate(
            grant, base_url, reference_index(), configured_provider(), question=question,
            notify=lambda event: progress.text(f"{event.tool} · {event.detail}"),
        ))
    except (requests.RequestException, ValidationError):
        progress.update(label="Investigation unavailable", state="error")
        return None

    unsaved_key = f"unsaved:{session_id}:{run_id}:{alert_id}"
    try:
        saved = requests.put(
            f"{base_url}/v1/investigations/{result.scope.case_id}", headers=headers,
            json={"session_id": session_id, "scope_token": grant.token, "result": result.model_dump(mode="json")},
            timeout=(2, 3),
        )
        saved.raise_for_status()
        st.session_state.pop(unsaved_key, None)
    except requests.RequestException:
        st.session_state[unsaved_key] = True
    progress.update(label="Investigation ready", state="complete", expanded=False)
    return result
