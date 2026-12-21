import pandas as pd
import streamlit as st

import api
from components import level_badge, metric_row, risk_bar, status_badge
from config import DEFAULT_ADMIN_KEY


def _key():
    with st.sidebar:
        st.subheader("Admin access")
        return st.text_input("Admin API key", type="password", value=st.session_state.get("admin_key", DEFAULT_ADMIN_KEY), key="admin_key")


def _series(d, name):
    if not d:
        return None
    return pd.Series(d, name=name)


def _overview(key):
    hours = st.select_slider("Time window", options=[1, 6, 24, 72, 168, 720], value=168, format_func=lambda h: f"{h} h" if h < 24 else f"{h // 24} d")
    ok, s = api.get_dashboard(key, hours)
    if not ok:
        st.error(s)
        return
    metric_row([("Total requests", s["total_requests"]), ("Blocked", s["blocked"]), ("Flagged", s["flagged"]),
                ("PII sanitized", s["sanitized"]), ("Block rate", f"{s['block_rate']}%")])
    metric_row([("Avg risk score", s["avg_risk_score"]), ("Avg gateway latency", f"{s['avg_latency_ms']} ms"),
                ("Replies caught by output guard", s["output_flagged"]), ("Invalid inputs", s["invalid"]),
                ("Chat messages stored", s["chat_messages"])])
    st.divider()

    c1, c2 = st.columns(2)
    with c1:
        st.subheader("Attack types")
        ser = _series(s["attack_types"], "events")
        st.bar_chart(ser) if ser is not None else st.info("No attacks recorded yet.")
        st.subheader("Rule categories that fired")
        ser = _series(s["detectors"], "hits")
        st.bar_chart(ser) if ser is not None else st.caption("None yet.")
    with c2:
        st.subheader("Risk levels")
        ser = _series(s["risk_levels"], "events")
        st.bar_chart(ser) if ser is not None else st.info("No data yet.")
        st.subheader("PII types detected")
        ser = _series(s["pii_types"], "events")
        st.bar_chart(ser) if ser is not None else st.caption("None yet.")

    st.subheader("Last 24 hours")
    tl = pd.DataFrame(s["timeline"]).set_index("hour")
    st.line_chart(tl[["requests", "blocked"]])

    c3, c4 = st.columns([1, 2])
    with c3:
        st.subheader("Top offending IPs")
        st.dataframe(pd.DataFrame(s["top_offending_ips"]) if s["top_offending_ips"] else pd.DataFrame({"ip": [], "blocked": []}), hide_index=True)
    with c4:
        st.subheader("Recent events")
        st.dataframe(pd.DataFrame(s["recent_events"]), hide_index=True, width="stretch")


def _log_explorer(key):
    c1, c2, c3, c4 = st.columns(4)
    status = c1.selectbox("Status", ["", "SAFE", "SANITIZED", "FLAGGED", "BLOCKED", "INVALID"])
    level = c2.selectbox("Risk level", ["", "LOW", "MEDIUM", "HIGH", "CRITICAL"])
    attack = c3.text_input("Attack contains")
    page_size = c4.selectbox("Rows per page", [25, 50, 100], index=1)
    page = st.number_input("Page", min_value=1, value=1, step=1)

    ok, data = api.get_logs(key, page_size, (page - 1) * page_size, status, level, attack)
    if not ok:
        st.error(data)
        return
    st.caption(f"{data['total']} matching events - messages are stored sanitized (PII masked)")
    df = pd.DataFrame(data["items"])
    if df.empty:
        st.info("No events match.")
        return
    cols = ["created_at", "user_ip", "status", "risk_score", "risk_level", "detected_attack", "pii_types", "ml_probability", "latency_ms", "user_message"]
    st.dataframe(df[[c for c in cols if c in df.columns]], hide_index=True, width="stretch")
    st.download_button("⬇ Download this page (CSV)", df.to_csv(index=False).encode("utf-8"), "security_events.csv", "text/csv")


def _playground(key):
    st.write("Test any message against the gateway. **Nothing is sent to the AI and nothing is logged.**")
    text = st.text_area("Message", height=120, placeholder="Paste a prompt to analyse...")
    if st.button("Inspect") and text.strip():
        ok, r = api.inspect_message(text, key)
        if not ok:
            st.error(r)
            return
        st.markdown(status_badge(r["status"]) + " &nbsp; " + level_badge(r["risk_level"]) + f" &nbsp; decision: **{r['decision']}**", unsafe_allow_html=True)
        risk_bar(r["risk_score"], r["risk_level"])
        ml = r.get("ml_probability")
        metric_row([("Injection score", r["breakdown"].get("injection_score", "-")), ("PII score", r["breakdown"].get("pii_score", "-")),
                    ("ML probability", "n/a" if ml is None else f"{ml:.0%}"), ("Rule confidence", f"{r.get('rule_confidence', 0):.0%}")])
        st.write("**Rules matched:**", ", ".join(r.get("rules_matched") or []) or "none")
        st.write("**Sanitized text sent to the model:**")
        st.code(r["clean_message"] or "(none)", language=None)


def _model_tab(key):
    ok, rep = api.get_model_report(key)
    if not ok:
        st.warning(rep)
        return
    meta = rep.get("model", {})
    if meta:
        st.write(f"**Model:** {meta.get('model')}  \n**Training samples:** {meta.get('train_samples')}  |  **Generated:** {rep.get('generated')}")
    for sp in rep["splits"]:
        st.subheader(f"{sp['split'].upper()} set - {sp['attacks']} attacks, {sp['benign']} benign")
        rows = []
        for cfg, d in sp["configs"].items():
            m = d["block_only"]
            rows.append({"configuration": cfg, "precision": m["precision"], "recall": m["recall"], "F1": m["f1"],
                         "false-positive rate": m["false_positive_rate"], "TP": m["tp"], "FP": m["fp"], "FN": m["fn"], "TN": m["tn"]})
        st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
        h = sp["configs"].get("hybrid")
        if h:
            c1, c2 = st.columns(2)
            c1.write("**Missed attacks**")
            c1.write(h["missed_attacks_block_only"] or "none")
            c2.write("**False alarms**")
            c2.write(h["false_alarms_block_only"] or "none")
        p = sp["pii"]
        st.write(f"**PII detection:** exact match {p['exact_match']}/{p['cases']}; sanitisation leaks: {p['sanitization_leaks']}")
    st.caption("Hand-written cases by the project author. Indicative only - extend with public benchmarks for stronger claims.")


def admin_dashboard():
    st.title("🛡 Security Operations Dashboard")
    key = _key()
    if not key:
        st.info("Enter the admin API key in the sidebar to view security events.")
        return
    tabs = st.tabs(["Overview", "Event log", "Playground", "Model performance"])
    with tabs[0]:
        _overview(key)
    with tabs[1]:
        _log_explorer(key)
    with tabs[2]:
        _playground(key)
    with tabs[3]:
        _model_tab(key)
