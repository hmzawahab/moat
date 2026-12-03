import os
from datetime import UTC, datetime
from time import time
from uuid import uuid4

import requests
import streamlit as st

from pipeline.analyst_auth import LOCAL_ANALYST, mint_analyst, subjects


def dashboard_subject(mode, *, controls=True):
    if mode == "local":
        return LOCAL_ANALYST
    if not st.user.is_logged_in:
        if controls and st.button("Sign in"):
            st.login()
        return None
    identity = st.user.to_dict()
    subject = identity.get("sub")
    issuer = os.environ.get("MOAT_ANALYST_OIDC_ISSUER")
    expires = identity.get("exp")
    authenticated = (issuer and identity.get("iss") == issuer and isinstance(expires, (int, float))
                     and expires > time() and isinstance(subject, str) and bool(subject))
    if controls and not authenticated:
        st.info("Sign out and sign in again to renew your session.")
    if controls and st.button("Sign out"):
        st.logout()
    return subject if authenticated else None


def analyst_client(base_url, subject):
    secret = os.environ.get("MOAT_ANALYST_TOKEN")
    if not secret:
        return

    def call(method, path, **kwargs):
        headers = {"X-Moat-Analyst-Assertion": mint_analyst(secret.encode(), subject)}
        response = requests.request(method, base_url + path, headers=headers, timeout=(2, 5), **kwargs)
        if not response.ok:
            detail = response.json().get("detail")
            raise ValueError(detail if isinstance(detail, str) else "The analyst request could not be completed.")
        return response.json()

    return call


def review_alert(call, subject, current, alert):
    alert_id = alert["alert_id"]
    identity = f"{subject}:{current['run_id']}:{alert_id}"
    preview_key = f"block-preview:{identity}"
    st.subheader("Simulated response", anchor=False)
    if st.button("Preview simulated block", key=f"preview:{identity}"):
        st.session_state[preview_key] = call("POST", "/v1/proposals", json={
            "kind": "block_host", "run_id": current["run_id"], "alert_id": alert_id,
        })["proposal_id"]
    if proposal_id := st.session_state.get(preview_key):
        plan = call("GET", f"/v1/proposals/{proposal_id}")
        decision_form(call, subject, plan)

    st.subheader("Review verdict", anchor=False)
    with st.form(f"verdict:{identity}"):
        st.caption(f"Reviewed detector {alert['model_version']}")
        label = st.selectbox("Analyst verdict", ["confirmed", "false_alarm", "uncertain"], index=None,
                             format_func=lambda value: value.replace("_", " ").capitalize())
        reason = st.text_input("Reason", max_chars=320)
        if st.form_submit_button("Save verdict"):
            if label is None:
                st.warning("Choose a verdict before saving.")
            else:
                key = f"verdict-id:{identity}"
                payload = {"verdict": label, "model_version": alert["model_version"], "reason": reason or None}
                previous, event_id = st.session_state.get(key, (None, None))
                if previous != payload:
                    event_id = str(uuid4())
                    st.session_state[key] = (payload, event_id)
                result = call("PUT", f"/v1/alerts/{alert_id}/verdict", json={**payload, "verdict_id": event_id})
                st.session_state[f"saved-verdict:{identity}"] = result
    if saved := st.session_state.get(f"saved-verdict:{identity}"):
        label = saved["verdict"].replace("_", " ").capitalize()
        st.success(f"{label} recorded. " + ("Eligible for adaptation." if saved["eligible"] else "Stored for review."))


def adaptation_panel(call, subject):
    st.subheader("Detector adaptation", anchor=False)
    st.button("Refresh candidates", icon=":material/refresh:")
    active = call("GET", "/v1/proposals")
    jobs = call("GET", "/v1/adaptation/jobs")
    job_status = {job["job_id"]: job["status"] for job in jobs}
    if jobs:
        st.dataframe([{
            "Candidate": item["version"] or item["job_id"], "Status": item["status"].capitalize(),
            "Evaluation": (item["result"] or {}).get("reason") or (item["result"] or {}).get("method", ""),
        } for item in jobs], hide_index=True)
    else:
        st.caption("No candidate evaluations yet.")
    selected = set()
    pending = 0
    for plan in active:
        scope = plan["args"]
        key = plan["kind"], tuple(item["verdict_id"] for item in scope.get("feedback", [])), scope.get("job_id")
        if plan["kind"] == "block_host" or key in selected:
            continue
        if plan["kind"] == "promote" and job_status.get(scope["job_id"]) != "ready":
            continue
        selected.add(key)
        if plan["decision"] is None:
            pending += 1
            if plan["kind"] == "promote" and expired(plan) and st.button("Refresh promotion preview", key=plan["proposal_id"]):
                call("POST", "/v1/proposals", json={"kind": "promote", "job_id": scope["job_id"]})
                st.rerun()
            decision_form(call, subject, plan)
    if pending == 0:
        st.info("No proposals are awaiting review.")


def audit_panel(call, current):
    st.subheader("Replay audit", anchor=False)
    if current is None:
        st.info("Start a replay to view its blocklist and audit history.")
        return
    run_id = current["run_id"]
    st.caption(f"Replay {run_id}")
    blocks = call("GET", "/v1/simulated-blocks", params={"run_id": run_id})
    events = call("GET", "/v1/audit", params={"run_id": run_id})
    block_panel, history_panel = st.columns([2, 3], gap="large")
    with block_panel, st.container(border=True):
        st.subheader("Simulated blocklist", anchor=False)
        if blocks:
            st.dataframe(blocks, hide_index=True, column_order=("host_id", "actor", "created_at"),
                         column_config={"host_id": "Host", "actor": "Analyst", "created_at": "Recorded at"})
        else:
            st.info("No hosts marked in this replay.")
    with history_panel, st.container(border=True):
        st.subheader("Recorded decisions", anchor=False)
        if events:
            st.dataframe([{
                "Event": row["event"].replace("_", " ").capitalize(), "Actor": row["actor"],
                "Target": row["details"].get("host_id") or row["details"].get("alert_id")
                or row["details"].get("candidate_version") or "",
                "Recorded at": row["created_at"],
            } for row in events], hide_index=True)
        else:
            st.info("No analyst activity in this replay.")


def expired(plan):
    return datetime.fromisoformat(plan["expires_at"]) <= datetime.now(UTC)


def decision_form(call, subject, plan):
    args = plan["args"]
    with st.form(f"decision:{subject}:{plan['proposal_id']}"):
        if plan["kind"] == "block_host":
            st.markdown(f"**Simulated block for {args['host_id']}**")
            st.write(args["effect"])
            st.text(f"Alert {args['alert_id']} · Flow {args['flow_id']}")
        elif plan["kind"] == "train":
            st.markdown("**Evaluate detector candidate**")
            st.write("Threshold evaluation starts first. Retraining requires coverage of both verdict classes.")
        else:
            st.markdown(f"**Promote {args['candidate_version']}**")
            metrics = args["evaluation"]
            st.table([{
                "Detector": label, "Recall": f"{item['recall']:.2%}",
                "False positive rate": f"{item['false_positive_rate']:.2%}",
            } for label, item in (("Active", metrics["baseline"]), ("Candidate", metrics["candidate"]))])
            st.caption(f"Minimum recall {metrics['minimum_recall']:.2%} · Maximum false positive rate {metrics['maximum_false_positive_rate']:.2%}")
        if feedback := args.get("feedback"):
            st.dataframe(feedback, hide_index=True, column_order=("flow_id", "verdict", "reviewed_version", "actor"))
        st.caption(f"Replay {plan['run_id']} · Detector {plan['model_version']} · Expires {plan['expires_at']}")
        disabled = bool(plan["decision"]) or expired(plan)
        approve = st.form_submit_button("Approve", disabled=disabled, type="primary")
        reject = st.form_submit_button("Reject", disabled=disabled)
        if approve or reject:
            call("PUT", f"/v1/proposals/{plan['proposal_id']}/decision",
                 json={"choice": "approve" if approve else "reject", "preview": plan["preview"]})
            st.rerun()
        if plan["decision"]:
            outcome = "Approved" if plan["decision"] == "approve" else "Rejected"
            st.success(f"{outcome} by {plan['decided_by']} at {plan['decided_at']}")
        elif disabled:
            st.info("This preview expired.")
