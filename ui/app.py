import os

import requests
import streamlit as st

st.set_page_config(page_title="Moat")
st.title("Moat")

try:
    response = requests.get(
        f"{os.environ['ENDPOINT_BASE_URL']}/v1/alerts",
        headers={"X-Moat-Read-Token": os.environ["MOAT_READ_TOKEN"]},
        timeout=(2, 3),
    )
    response.raise_for_status()
    st.dataframe(response.json()["items"], hide_index=True)
except (requests.RequestException, ValueError):
    st.error("The fixture alert queue is unavailable. Reload to retry.")
