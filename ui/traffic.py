from datetime import UTC, datetime

import altair as alt
import requests
import streamlit as st


def alert_queue(read, snapshot, subject):
    run_id = snapshot["run_id"]
    identity = f"{subject}:{run_id}"
    selected_key = f"selected:{identity}"
    offset_key = f"queue-offset:{identity}"
    severity_key = f"queue-severity:{identity}"
    selected_id = st.session_state.get(selected_key)

    def reset_page():
        st.session_state[offset_key] = 0

    st.subheader("Alert queue", anchor=False)
    severity = st.selectbox("Severity filter", ["All severities", "High", "Medium", "Low"],
                            key=severity_key, on_change=reset_page)
    offset = st.session_state.get(offset_key, 0)
    params = {"run_id": run_id, "through": snapshot["observed_at"], "limit": 12, "offset": offset}
    if severity != "All severities":
        params["severity"] = severity.lower()
    try:
        page = read("/v1/alerts", **params)
        rows = page["items"]
        queue = {row["alert_id"]: row for row in rows}
        selected = queue.get(selected_id)
        if selected_id and selected is None:
            selected = read(f"/v1/alerts/{selected_id}", run_id=run_id, through=snapshot["observed_at"])
    except (requests.RequestException, ValueError):
        st.warning("The alert queue is unavailable. Use Refresh queue to retry.")
        return None

    row_ids = tuple(queue)
    if rows:
        table_key = f"queue-table:{identity}:{hash(row_ids)}:{selected_id}"

        def select_row():
            selection = st.session_state[table_key]["selection"]["rows"]
            if selection and 0 <= selection[0] < len(row_ids):
                st.session_state[selected_key] = row_ids[selection[0]]
            elif not selection and selected_id in row_ids:
                st.session_state.pop(selected_key, None)

        st.dataframe([
            {"Host": row["host_id"], "Severity": row["severity"].title(), "Score": row["score"],
             "Time (UTC)": utc_time(row["event_time"]).strftime("%d %b %H:%M:%S")} for row in rows
        ], hide_index=True, height=min(335, 36 * (len(rows) + 1)), row_height=36, key=table_key,
            column_config={"Score": st.column_config.NumberColumn(format="%.3f")},
            on_select=select_row, selection_mode="single-row",
            selection_default={"selection": {"rows": [row_ids.index(selected_id)] if selected_id in queue else []}},
            alt="Ranked alert queue ordered by severity and replay time")
    else:
        st.info("No alerts match this view.")

    if selected and selected_id not in queue:
        queue[selected_id] = selected

    ids = list(queue)
    if ids:
        picker_key = f"alert-picker:{identity}:{selected_id}"

        def select_alert():
            st.session_state[selected_key] = st.session_state[picker_key]

        st.selectbox("Select alert", ids, index=ids.index(selected_id) if selected_id in ids else None,
                     placeholder="Choose an alert by host or severity", key=picker_key, on_change=select_alert,
                     format_func=lambda key: f"{queue[key]['host_id']} · {queue[key]['severity'].title()} · {key[-8:]}")

    next_offset = page.get("next_offset")
    if offset or next_offset is not None:
        with st.container(horizontal=True):
            st.button("Previous alerts", disabled=offset == 0, key=f"prev:{identity}", on_click=set_offset,
                      args=(offset_key, max(0, offset - params["limit"])))
            st.button("Next alerts", disabled=next_offset is None, key=f"next:{identity}", on_click=set_offset,
                      args=(offset_key, next_offset))
    return selected


def set_offset(key, value):
    st.session_state[key] = value


def utc_time(value):
    return datetime.fromisoformat(value).astimezone(UTC)


def traffic_timeline(read, snapshot, selected):
    st.subheader("Traffic timeline", anchor=False)
    try:
        params = {"through": snapshot["observed_at"]}
        if selected:
            params["host_id"] = selected["host_id"]
        buckets = read(f"/v1/replays/{snapshot['run_id']}/timeline", **params)
    except (requests.RequestException, ValueError):
        st.warning("The traffic timeline is unavailable. Use Refresh queue to retry.")
        return
    if not buckets:
        st.info("No flows are visible in this time window.")
        return

    cutoff = utc_time(snapshot["observed_at"])
    st.caption(f"{selected['host_id'] if selected else 'All hosts'} · Through {cutoff:%d %b %H:%M:%S} UTC")
    span = utc_time(buckets[-1]["end_at"]) - utc_time(buckets[0]["start_at"])
    axis_format = "%d %b" if span.days else "%H:%M:%S"
    chart = alt.Chart(alt.Data(values=buckets)).mark_bar(color="#64DDB8", opacity=0.85, cornerRadiusEnd=2).encode(
        x=alt.X("start_at:T", title="Replay time (UTC)", scale=alt.Scale(type="utc"),
                axis=alt.Axis(format=axis_format, tickCount=4)),
        x2=alt.X2("end_at:T"),
        y=alt.Y("flows:Q", title="Flows", axis=alt.Axis(tickMinStep=1)),
        tooltip=[
            alt.Tooltip("start_at:T", title="From (UTC)", format="%d %b %H:%M", timeUnit="utcyearmonthdatehoursminutes"),
            alt.Tooltip("end_at:T", title="Until (UTC)", format="%d %b %H:%M", timeUnit="utcyearmonthdatehoursminutes"),
            alt.Tooltip("flows:Q", title="Flows"),
            alt.Tooltip("alerts:Q", title="Alerts"),
        ],
    ).properties(height=204, description="Archived flow counts in replay-time bins. Missing intervals have no recorded flows.")
    st.altair_chart(chart, width="stretch")
    with st.expander("Timeline data"):
        st.dataframe([{
            "From (UTC)": utc_time(row["start_at"]).strftime("%d %b %H:%M:%S"),
            "Until (UTC)": utc_time(row["end_at"]).strftime("%d %b %H:%M:%S"),
            "Flows": row["flows"], "Alerts": row["alerts"],
        } for row in buckets], hide_index=True)
