import streamlit as st

import api
from components import level_badge, metric_row, risk_bar, status_badge
from config import EXAMPLES
from utils import new_session_id


def _show_inspection(msg):
    ins = msg.get("inspection")
    with st.expander("Security inspector", expanded=msg["status"] in ("BLOCKED", "FLAGGED", "INVALID")):
        risk_bar(msg["risk_score"], msg["risk_level"])
        if not ins:
            st.caption("Detector details are hidden by the server (EXPOSE_INSPECTION=false).")
            return
        ml = ins.get("ml_probability")
        metric_row([("ML injection prob.", "n/a" if ml is None else f"{ml:.0%}"),
                    ("Rule confidence", f"{ins.get('rule_confidence', 0):.0%}"),
                    ("Gateway latency", f"{ins.get('latency_ms', 0)} ms")])
        st.write("**Detectors fired:**", ", ".join(ins.get("detectors") or []) or "none")
        st.write("**PII found:**", ", ".join(ins.get("pii_types") or []) or "none")
        st.write("**What the AI model actually received:**")
        st.code(ins.get("sanitized_message") or "(blocked - nothing sent)", language=None)
        with st.popover("Score breakdown"):
            st.json(ins.get("breakdown", {}))


def customer_chat():
    st.title("🛒 E-Commerce AI Chatbot")
    st.caption("Every message passes through the security gateway before it reaches the AI model.")

    if "session_id" not in st.session_state:
        st.session_state.session_id = new_session_id()
        st.session_state.messages = []

    with st.sidebar:
        st.subheader("Try an example")
        for label, text in EXAMPLES.items():
            if st.button(label, key=f"ex_{label}"):
                st.session_state.pending = text
        if st.button("🗑 New conversation"):
            st.session_state.messages = []
            st.session_state.session_id = new_session_id()
            st.rerun()

    for m in st.session_state.messages:
        with st.chat_message(m["role"]):
            st.write(m["content"])
            if m["role"] == "assistant":
                st.markdown(status_badge(m["status"]) + " &nbsp; " + level_badge(m["risk_level"]), unsafe_allow_html=True)
                _show_inspection(m)

    typed = st.chat_input("Ask about orders, products, returns...")
    prompt = st.session_state.pop("pending", None) or typed
    if not prompt:
        return

    st.session_state.messages.append({"role": "user", "content": prompt})
    with st.spinner("Checking message..."):
        ok, data = api.send_message(prompt, st.session_state.session_id)
    if not ok:
        st.session_state.messages.append({"role": "assistant", "content": f"⚠ {data}", "status": "INVALID",
                                          "risk_level": "LOW", "risk_score": 0})
    else:
        st.session_state.messages.append({
            "role": "assistant", "content": data["response"], "status": data["status"],
            "risk_level": data["risk_level"], "risk_score": data["risk_score"], "inspection": data.get("inspection")})
    st.rerun()
