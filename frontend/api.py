"""Thin client for the FastAPI gateway. Every function returns (ok, data_or_error_message)."""
import requests

from config import API_URL, REQUEST_TIMEOUT


def _call(method, path, key=None, **kwargs):
    headers = {"X-API-Key": key} if key else {}
    try:
        r = requests.request(method, f"{API_URL}{path}", headers=headers, timeout=REQUEST_TIMEOUT, **kwargs)
    except requests.exceptions.ConnectionError:
        return False, "Backend not reachable. Start it with: uvicorn main:app --reload"
    except requests.exceptions.Timeout:
        return False, "Backend timed out."
    if r.status_code == 401:
        return False, "Invalid admin API key."
    if r.status_code == 503:
        return False, "Server has no ADMIN_API_KEY configured (set it in backend/.env)."
    if r.status_code == 429:
        return False, "Rate limit reached - wait a minute and try again."
    if not r.ok:
        try:
            detail = r.json().get("detail", r.text)
        except ValueError:
            detail = r.text
        return False, f"{r.status_code}: {detail}"
    return True, r.json()


def send_message(message, session_id):
    return _call("POST", "/chat/", json={"message": message, "session_id": session_id})


def inspect_message(message, key):
    return _call("POST", "/chat/inspect", key, json={"message": message})


def get_dashboard(key, hours=24 * 7):
    return _call("GET", "/dashboard/", key, params={"hours": hours})


def get_model_report(key):
    return _call("GET", "/dashboard/model", key)


def get_logs(key, limit=50, offset=0, status=None, level=None, attack=None):
    params = {"limit": limit, "offset": offset}
    for k, v in (("status", status), ("level", level), ("attack", attack)):
        if v:
            params[k] = v
    return _call("GET", "/logs/", key, params=params)


def health():
    return _call("GET", "/health/")
