import os
from uuid import uuid4

import requests
import streamlit as st

from pipeline.analyst_auth import subjects
from ui.analyst import adaptation_panel, analyst_client, audit_panel, dashboard_subject, review_alert
from ui.investigation import investigation_panel
from ui.traffic import alert_queue, traffic_timeline, utc_time

st.set_page_config(page_title="Moat", layout="wide")

base_url = os.environ["ENDPOINT_BASE_URL"]
read_headers = {"X-Moat-Read-Token": os.environ["MOAT_READ_TOKEN"]}
replay_token = os.environ.get("MOAT_REPLAY_TOKEN")
investigation_token = os.environ.get("MOAT_INVESTIGATION_TOKEN")
auth_mode = os.environ.get("MOAT_AUTH_MODE", "local")


def read(path, **params):
    response = requests.get(base_url + path, headers=read_headers, params=params, timeout=(2, 3))
    response.raise_for_status()
    return response.json()


def control(subject, action, run_id=None):
    key = f"command:{subject}:{action}:{run_id}"
    request_id = st.session_state.setdefault(key, str(uuid4()))
    response = requests.post(
        base_url + ("/v1/replays" if run_id is None else f"/v1/replays/{run_id}/commands"),
        headers={"X-Moat-Replay-Token": replay_token},
        json={"request_id": request_id, **({"action": action} if run_id else {})}, timeout=(2, 3),
    )
    response.raise_for_status()
    del st.session_state[key]


@st.fragment(run_every="2s")
def replay_panel(subject, can_control):
    if dashboard_subject(auth_mode, controls=False) != subject:
        st.rerun()
    try:
        current = read("/v1/replays/current")
        model = read("/v1/model/status")
    except (requests.RequestException, ValueError):
        st.session_state["replay-offline"] = True
        st.warning("The replay service is unavailable. Reconnecting automatically.")
        return

    snapshot = st.session_state.get("replay-snapshot")
    current_id = current and current["run_id"]
    snapshot_id = snapshot and snapshot["run_id"]
    no_selection = not st.session_state.get(f"selected:{subject}:{current_id}")
    advanced = current and no_selection and current["processed"] != (snapshot or {}).get("processed")
    recovering = st.session_state.pop("replay-offline", False)
    if current_id != snapshot_id or advanced or recovering:
        st.session_state["replay-snapshot"] = current
        st.rerun()

    with st.container(border=True):
        status, controls = st.columns([3, 2], vertical_alignment="center")
        with status:
            st.caption(f"{model['dataset']} · Random Forest · {model['model_version']}")
            if current:
                st.progress(current["processed"] / current["total_flows"],
                            text=f"{current['status'].title()} · {current['processed']} of {current['total_flows']} flows")
                if current["observed_at"]:
                    st.caption(f"Replay clock {display_time(current['observed_at'])}")
            else:
                st.caption("Replay ready")
        with controls, st.container(horizontal=True, horizontal_alignment="right"):
            try:
                if can_control and replay_token:
                    replay_buttons(subject, current)
                if current and st.button("Refresh queue", icon=":material/refresh:"):
                    st.session_state["replay-snapshot"] = current
                    st.rerun()
            except requests.RequestException:
                st.warning("Could not confirm the replay command. Retry the same action.")


def replay_buttons(subject, current):
    if current is None:
        if st.button("Start replay", type="primary", icon=":material/play_arrow:"):
            control(subject, "start")
            st.rerun()
        return
    run_id = current["run_id"]
    if current["status"] == "running" and st.button("Pause replay", icon=":material/pause:"):
        control(subject, "pause", run_id)
        st.rerun()
    if current["status"] == "paused" and st.button("Resume replay", icon=":material/play_arrow:"):
        control(subject, "resume", run_id)
        st.rerun()
    if st.button("Reset replay", icon=":material/restart_alt:"):
        control(subject, "reset", run_id)
        st.rerun()


def display_time(value):
    return utc_time(value).strftime("%d %b %H:%M:%S UTC")


def triage_panel(snapshot, subject, analyst):
    if snapshot is None:
        st.info("Start a replay to populate the alert queue and traffic timeline.")
        return
    if not snapshot["observed_at"]:
        st.info("Waiting for the first replay flows.")
        return

    queue, case = st.columns([4, 6], gap="large")
    with queue:
        selected = alert_queue(read, snapshot, subject)
        traffic_timeline(read, snapshot, selected)
    with case, st.container(border=True):
        if selected is None:
            st.subheader("Case review")
            st.caption("Select an alert in the queue to inspect its evidence and record a decision.")
            return

        st.subheader(selected["host_id"], anchor=False)
        st.caption(f"{selected['severity'].title()} severity · Score {selected['score']:.3f} · {display_time(selected['event_time'])}")
        st.caption(f"Alert {selected['alert_id']} · Detector {selected['model_version']}")
        view_names = ["Investigation", "Decisions"] if analyst else ["Investigation"]
        views = st.tabs(view_names, key=f"case-view:{subject}:{snapshot['run_id']}", on_change="rerun")
        with views[0]:
            if views[0].open:
                investigation_panel(base_url, investigation_token, snapshot, selected, subject, read)
        if analyst:
            with views[1]:
                if views[1].open:
                    try:
                        review_alert(analyst, subject, snapshot, selected)
                    except (requests.RequestException, ValueError) as exc:
                        analyst_error(exc)


def analyst_error(error):
    st.warning(str(error) if type(error) is ValueError else "The analyst store is unavailable. Retry the same action to confirm it.")


@st.fragment(run_every="3s")
def detector_candidates(analyst, subject):
    if dashboard_subject(auth_mode, controls=False) != subject:
        return
    try:
        adaptation_panel(analyst, subject)
    except (requests.RequestException, ValueError) as exc:
        analyst_error(exc)


def dashboard():
    st.title("Moat", anchor=False)
    subject = dashboard_subject(auth_mode)
    if subject is None:
        return

    is_analyst = subject in subjects(auth_mode)
    analyst = analyst_client(base_url, subject) if is_analyst else None
    replay_panel(subject, is_analyst)
    snapshot = st.session_state.get("replay-snapshot")
    if st.session_state.get("replay-offline") and snapshot is None:
        return
    names = ["Triage", "Detector", "Audit"] if analyst else ["Triage", "Detector"]
    tabs = st.tabs(names, key=f"workspace:{subject}", on_change="rerun")
    with tabs[0]:
        if tabs[0].open:
            triage_panel(snapshot, subject, analyst)
    with tabs[1]:
        if tabs[1].open:
            try:
                model = read("/v1/model/status")
                with st.container(border=True):
                    st.subheader("Active detector")
                    st.caption(model["dataset"])
                    st.text(model["model_version"])
                    if model["threshold"] is not None:
                        st.metric("Alert threshold", f"{model['threshold']:.4f}")
            except (requests.RequestException, ValueError) as exc:
                analyst_error(exc)
            if analyst:
                detector_candidates(analyst, subject)
    if analyst:
        with tabs[2]:
            if tabs[2].open:
                try:
                    audit_panel(analyst, snapshot)
                except (requests.RequestException, ValueError) as exc:
                    analyst_error(exc)


dashboard()
