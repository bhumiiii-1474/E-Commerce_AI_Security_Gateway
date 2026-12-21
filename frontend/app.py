import streamlit as st

st.set_page_config(page_title="AI Security Gateway", page_icon="🛡", layout="wide")   # must be the first Streamlit call

from admin_dashboard import admin_dashboard   # noqa: E402
from customer_chat import customer_chat       # noqa: E402
from styles import load_css                   # noqa: E402
import api                                    # noqa: E402

load_css()
st.sidebar.title("Navigation")
page = st.sidebar.radio("Select page", ["Customer Chat", "Admin Dashboard"])

ok, h = api.health()
if ok:
    st.sidebar.success(f"Backend: {h['detection_mode']}")
else:
    st.sidebar.error("Backend offline")

if page == "Customer Chat":
    customer_chat()
else:
    admin_dashboard()
