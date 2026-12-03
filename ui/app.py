import os
from uuid import uuid4

import requests
import streamlit as st

from pipeline.analyst_auth import subjects
from ui.analyst import analyst_panel, dashboard_subject
from ui.investigation import investigation_panel

st.set_page_config(page_title="Moat")
st.title("Moat")

base_url = os.environ["ENDPOINT_BASE_URL"]
read_headers = {"X-Moat-Read-Token": os.environ["MOAT_READ_TOKEN"]}
replay_token = os.environ.get("MOAT_REPLAY_TOKEN")
investigation_token = os.environ.get("MOAT_INVESTIGATION_TOKEN")
auth_mode = os.environ.get("MOAT_AUTH_MODE", "local")


def read(path):
    response = requests.get(base_url + path, headers=read_headers, timeout=(2, 3))
    response.raise_for_status()
    return response.json()


def control(action, run_id=None):
    key = f"command:{action}:{run_id}"
    request_id = st.session_state.setdefault(key, str(uuid4()))
    response = requests.post(
        base_url + ("/v1/replays" if run_id is None else f"/v1/replays/{run_id}/commands"),
        headers={"X-Moat-Replay-Token": replay_token},
        json={"request_id": request_id, "action": action}, timeout=(2, 3),
    )
    response.raise_for_status()
    del st.session_state[key]


@st.fragment(run_every="1s")
def replay_panel():
    subject = dashboard_subject(auth_mode)
    if subject is None:
        return
    is_analyst = subject in subjects(auth_mode)
    try:
        model = read("/v1/model/status")
        current = read("/v1/replays/current")
    except (requests.RequestException, ValueError):
        st.error("The detector is unavailable. The view will retry.")
        return

    st.caption(f"{model['dataset']} · Random Forest · {model['model_version']}")
    if current:
        st.progress(
            current["processed"] / current["total_flows"],
            text=f"{current['status'].title()} · {current['processed']} of {current['total_flows']} flows",
        )
        if current["observed_at"]:
            st.caption(f"Replay time {current['observed_at']}")

    if replay_token and is_analyst:
        try:
            if current is None and st.button("Start replay", type="primary"):
                control("start")
                st.rerun()
            if current is not None:
                run_id = current["run_id"]
                pause, reset = st.columns(2)
                with pause:
                    if current["status"] == "running" and st.button("Pause replay"):
                        control("pause", run_id)
                        st.rerun()
                    if current["status"] == "paused" and st.button("Resume replay"):
                        control("resume", run_id)
                        st.rerun()
                with reset:
                    if st.button("Reset replay"):
                        control("reset", run_id)
                        st.rerun()
        except requests.RequestException:
            st.warning("The replay command could not be confirmed. Refresh the status and retry if needed.")

    try:
        query = "?limit=50" if current is None else f"?limit=50&run_id={current['run_id']}"
        items = read("/v1/alerts" + query)["items"]
    except (requests.RequestException, ValueError):
        st.error("The alert queue is unavailable. The view will retry.")
        return

    st.subheader("Alerts")
    if items:
        st.dataframe(items, hide_index=True, column_config={
            "alert_id": "Alert", "host_id": "Host", "event_time": "Replay time",
            "score": st.column_config.NumberColumn("Score", format="%.3f"),
            "run_id": None, "flow_id": None, "model_version": None,
        })
    else:
        st.info("No alerts in this replay so far.")

    investigation_panel(base_url, investigation_token, current, items)
    if is_analyst:
        analyst_panel(base_url, current, items, subject)


replay_panel()
