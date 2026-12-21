import streamlit as st

from config import LEVEL_COLORS, STATUS_COLORS


def badge(text, color):
    return f'<span class="badge" style="background:{color}">{text}</span>'


def status_badge(status):
    return badge(status, STATUS_COLORS.get(status, "#6b7280"))


def level_badge(level):
    return badge(level, LEVEL_COLORS.get(level, "#6b7280"))


def risk_bar(score, level):
    st.progress(min(max(int(score), 0), 100) / 100, text=f"Risk score {score}/100 ({level})")


def metric_row(items):
    cols = st.columns(len(items))
    for col, (label, value) in zip(cols, items):
        col.metric(label, value)
