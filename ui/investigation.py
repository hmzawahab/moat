import asyncio
from uuid import uuid4

import requests
import streamlit as st
from pydantic import ValidationError

from pipeline.investigation.contracts import Investigation, ScopeGrant
from pipeline.investigation.provider import configured_provider
from pipeline.investigation.references import ReferenceIndex
from pipeline.investigation.workflow import investigate


@st.cache_resource
def reference_index():
    return ReferenceIndex()


def show_result(result: Investigation):
    if result.reason:
        st.info(result.reason)
    if result.provider_model and result.status == "complete":
        st.caption(f"Assessment model · {result.provider_model}")
    if result.question:
        st.text(result.question)
    st.text(f"{result.assessment.verdict.replace('_', ' ').title()} · {result.assessment.severity.title()} severity")
    st.text(result.assessment.summary)
    st.text(f"Suggested action: {result.assessment.disposition.replace('_', ' ')}")
    st.caption(result.coverage)
    if result.assessment.flow_ids:
        st.text("Flow evidence: " + ", ".join(result.assessment.flow_ids))
    if result.assessment.hypotheses:
        st.text("Technique hypotheses: " + ", ".join(item.technique_id for item in result.assessment.hypotheses))
    if result.sources:
        with st.expander("References"):
            cited = set(result.assessment.source_ids)
            for source in result.sources:
                title = f"{source.source_id} · {source.title}"
                if source.url.startswith("https://attack.mitre.org/techniques/"):
                    st.link_button(title, source.url)
                else:
                    st.text(title)
                st.caption(f"{source.version} · {'Cited in assessment' if source.source_id in cited else 'Retrieved'}")
    with st.expander("Investigation activity"):
        for event in result.trace:
            st.text(f"{event.at:%H:%M:%S UTC} · {event.tool} · {event.detail}")


def investigation_panel(base_url, token, current, items):
    if not token or current is None or not current["observed_at"] or not items:
        return
    st.subheader("Investigation")
    run_id = current["run_id"]
    alert_id = st.selectbox("Alert to investigate", [row["alert_id"] for row in items], key=f"case:{run_id}")
    if alert_id is None:
        return
    session_id = st.session_state.setdefault("investigation-session", str(uuid4()))
    unsaved_key = f"unsaved:{run_id}:{alert_id}"
    headers = {"X-Moat-Investigation-Token": token}
    try:
        history = requests.get(
            f"{base_url}/v1/investigations", headers=headers,
            params={"session_id": session_id, "run_id": run_id, "alert_id": alert_id}, timeout=(2, 3),
        )
        history.raise_for_status()
        results = [Investigation.model_validate(row) for row in history.json()]
    except (requests.RequestException, ValueError):
        st.warning("Saved investigations are unavailable. The view will retry.")
        return

    start = st.button("Investigate alert", key=f"investigate:{alert_id}")
    question = None
    if results:
        with st.form(f"follow-up:{alert_id}", clear_on_submit=True):
            draft = st.text_input("Ask about this alert or its host history", max_chars=320)
            if st.form_submit_button("Ask") and draft.strip():
                question = draft.strip()

    if start or question:
        through = results[0].scope.through.isoformat() if question else current["observed_at"]
        with st.status("Gathering read-only evidence", expanded=True) as progress:
            try:
                response = requests.post(
                    f"{base_url}/v1/investigations/scope", headers=headers,
                    json={"run_id": run_id, "alert_id": alert_id, "through": through}, timeout=(2, 3),
                )
                response.raise_for_status()
                grant = ScopeGrant.model_validate(response.json())
                result = asyncio.run(investigate(
                    grant, base_url, reference_index(), configured_provider(), question=question,
                    notify=lambda event: progress.text(f"{event.tool} · {event.detail}"),
                ))
            except (requests.RequestException, ValidationError):
                progress.update(label="Investigation unavailable", state="error")
            else:
                results.insert(0, result)
                try:
                    saved = requests.put(
                        f"{base_url}/v1/investigations/{result.scope.case_id}", headers=headers,
                        json={"session_id": session_id, "scope_token": grant.token, "result": result.model_dump(mode="json")},
                        timeout=(2, 3),
                    )
                    saved.raise_for_status()
                    st.session_state.pop(unsaved_key, None)
                except requests.RequestException:
                    st.warning("The result is available below. Saving it failed.")
                    st.session_state[unsaved_key] = result
                progress.update(label="Investigation ready", state="complete", expanded=False)

    unsaved = st.session_state.get(unsaved_key)
    if unsaved and all(item.scope.case_id != unsaved.scope.case_id for item in results):
        results.insert(0, unsaved)
    if results:
        show_result(results[0])
        for previous in results[1:]:
            with st.expander(f"Earlier result · {previous.trace[0].at:%H:%M UTC}" if previous.trace else "Earlier result"):
                st.text(previous.question or previous.assessment.summary)
