import uuid
from datetime import datetime


def new_session_id():
    return uuid.uuid4().hex[:12]


def current_time():
    return datetime.now().strftime("%d-%m-%Y %H:%M:%S")
