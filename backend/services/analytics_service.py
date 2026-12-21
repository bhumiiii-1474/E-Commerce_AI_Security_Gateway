"""Dashboard statistics computed from the audit log (portable: grouping is done in Python)."""
from collections import Counter
from datetime import timedelta

from models.chat_history import ChatHistory
from models.security_log import SecurityLog
from utils.helpers import utcnow


def get_dashboard_stats(db, hours: int = 24 * 7) -> dict:
    since = utcnow() - timedelta(hours=hours)
    rows = (
        db.query(SecurityLog)
        .filter(SecurityLog.created_at >= since)
        .order_by(SecurityLog.created_at.desc())
        .limit(20000)
        .all()
    )
    total = len(rows)
    status = Counter(r.status for r in rows)
    levels = Counter(r.risk_level for r in rows)
    attacks = Counter()
    pii = Counter()
    detectors = Counter()
    ips = Counter()
    for r in rows:
        if r.detected_attack:
            for part in r.detected_attack.split(" + "):
                attacks[part] += 1
        for t in filter(None, (r.pii_types or "").split(",")):
            pii[t] += 1
        for d in filter(None, (r.detectors or "").split(",")):
            detectors[d] += 1
        if r.status in ("BLOCKED", "INVALID"):
            ips[r.user_ip or "unknown"] += 1

    timeline = Counter()
    now = utcnow().replace(minute=0, second=0, microsecond=0)
    buckets = [now - timedelta(hours=i) for i in range(23, -1, -1)]
    for r in rows:
        if r.created_at >= buckets[0]:
            timeline[(r.created_at.replace(minute=0, second=0, microsecond=0), r.status == "BLOCKED")] += 1

    latencies = [r.latency_ms for r in rows if r.latency_ms is not None]
    ml = [r.ml_probability for r in rows if r.ml_probability is not None]
    blocked = status.get("BLOCKED", 0)

    return {
        "window_hours": hours,
        "total_requests": total,
        "blocked": blocked,
        "flagged": status.get("FLAGGED", 0),
        "sanitized": status.get("SANITIZED", 0),
        "safe": status.get("SAFE", 0),
        "invalid": status.get("INVALID", 0),
        "block_rate": round(100 * blocked / total, 1) if total else 0.0,
        "avg_risk_score": round(sum(r.risk_score or 0 for r in rows) / total, 1) if total else 0.0,
        "avg_latency_ms": round(sum(latencies) / len(latencies), 1) if latencies else 0.0,
        "avg_ml_probability": round(sum(ml) / len(ml), 3) if ml else None,
        "output_flagged": sum(1 for r in rows if r.output_flagged),
        "chat_messages": db.query(ChatHistory).count(),
        "status_counts": dict(status),
        "risk_levels": dict(levels),
        "attack_types": dict(attacks.most_common()),
        "pii_types": dict(pii.most_common()),
        "detectors": dict(detectors.most_common()),
        "top_offending_ips": [{"ip": ip, "blocked": n} for ip, n in ips.most_common(5)],
        "timeline": [
            {"hour": b.strftime("%Y-%m-%d %H:00"), "requests": timeline[(b, False)] + timeline[(b, True)], "blocked": timeline[(b, True)]}
            for b in buckets
        ],
        "recent_events": [
            {"time": r.created_at.strftime("%Y-%m-%d %H:%M:%S"), "ip": r.user_ip, "status": r.status,
             "risk_score": r.risk_score, "attack": r.detected_attack, "message": (r.user_message or "")[:120]}
            for r in rows[:10]
        ],
    }
