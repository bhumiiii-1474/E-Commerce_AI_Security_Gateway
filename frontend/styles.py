import streamlit as st


def load_css():
    st.markdown("""
    <style>
      .stButton>button { width:100%; border-radius:8px; }
      .badge { display:inline-block; padding:2px 10px; border-radius:12px; color:#fff; font-size:12px; font-weight:600; letter-spacing:.3px; }
      .small-muted { color:#6b7280; font-size:12px; }
      div[data-testid="stMetricValue"] { font-size:26px; }
    </style>
    """, unsafe_allow_html=True)
