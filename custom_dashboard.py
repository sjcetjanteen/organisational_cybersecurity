import re
import sqlite3
import time
from pathlib import Path
import pandas as pd
import streamlit as st
from passwordlab.config import DB_PATH
from passwordlab.graph import build_graph

BASE_DIR = Path(__file__).resolve().parent
LIVE_DB = BASE_DIR / "data" / "live_attacks.db"

st.set_page_config(page_title="PasswordLab Dashboard", layout="wide")
st.title("PasswordLab — Attack & Defence Dashboard")

# 1. Natural-Language Task Runner
st.subheader("Dashboard")
prompt = st.text_input("Task instruction:", value="Run dictionary attack with 100 attempts")
confirmed = st.checkbox("Confirm execution against local synthetic lab (127.0.0.1:8000)")

if st.button("Run Task"):
    if not confirmed:
        st.warning("Confirm execution first.")
    else:
        lower = prompt.lower()
        mode = "brute_force" if any(k in lower for k in ["brute", "bruteforce", "brute-force"]) else "dictionary"
        match = re.search(r"(\d+)\s*(?:attempt|attempts|tries)?", lower)
        max_attempts = int(match.group(1)) if match else 100

        graph = build_graph()
        state = graph.invoke({"mode": mode, "max_attempts": max_attempts, "confirm": True})
        st.success(f"Completed `{mode}` (max attempts: {max_attempts}).")
        if state.get("report"):
            st.code(state["report"], language="text")

st.divider()

# 2. Live Incoming Attacks from Kali Linux
st.subheader("Live API attacks (Kali Linux)")
col_btn, col_auto = st.columns([1, 3])
with col_btn:
    if st.button("Refresh live log"):
        st.rerun()
with col_auto:
    auto_refresh = st.checkbox("Auto-refresh every 2s")

if LIVE_DB.exists():
    with sqlite3.connect(LIVE_DB) as conn:
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
        live_df = (
            pd.read_sql_query("SELECT * FROM api_attempts ORDER BY id DESC LIMIT 200", conn)
            if "api_attempts" in tables
            else pd.DataFrame()
        )

    if not live_df.empty:
        m1, m2, m3 = st.columns(3)
        m1.metric("Live API requests", len(live_df))
        m2.metric("Successful logins", int(live_df["success"].sum()))
        m3.metric("Source IPs", live_df["source_ip"].nunique())
        st.dataframe(live_df, width="stretch", hide_index=True)
    else:
        st.info("No live API attacks logged yet.")
else:
    st.info("Live log will appear after a POST /login request hits server.py.")

st.divider()

# 3. Experiment History
st.subheader("Experiment history")
if Path(DB_PATH).exists():
    with sqlite3.connect(DB_PATH) as conn:
        exp_df = pd.read_sql_query("SELECT * FROM experiments ORDER BY id DESC", conn)

    if not exp_df.empty:
        e1, e2, e3 = st.columns(3)
        e1.metric("Experiments", len(exp_df))
        e2.metric("Total attempts", int(exp_df["attempts"].sum()))
        e3.metric("Successful authentications", int(exp_df["successes"].sum()))
        st.dataframe(exp_df, width="stretch", hide_index=True)
    else:
        st.info("No experiment records found.")
else:
    st.info("No experiments recorded yet.")

st.divider()

# 4. Defensive Notes
st.subheader("Defensive notes")
st.markdown(
    "- Weak or reused passwords are exposed quickly in dictionary or targeted runs.\n"
    "- Longer passwords and larger search spaces increase brute-force cost.\n"
    "- Use MFA, rate limiting/lockouts, monitoring, and strong password hashing.\n"
    "- Synthetic lab metrics do not reflect production environments."
)

if auto_refresh:
    time.sleep(2)
    st.rerun()