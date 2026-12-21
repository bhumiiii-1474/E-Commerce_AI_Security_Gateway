from datetime import datetime, timezone


def utcnow():
    """Naive UTC timestamp - matches the TIMESTAMP (no tz) columns in the schema."""
    return datetime.now(timezone.utc).replace(tzinfo=None)
