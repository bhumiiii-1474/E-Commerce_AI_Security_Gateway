"""Dynamic risk scoring.

injection_score = noisy-OR of rule confidence and ML probability (0-100)
pii_score       = strongest PII severity + 5 per extra PII type (cap 70)
history_bonus   = +5 per BLOCKED event from the same IP in the recent window (cap 15),
                  applied only when the message ITSELF already looks suspicious
                  (injection score >= FLAG_THRESHOLD). Kept small on purpose: many real
                  customers share one IP (NAT / office / mobile carrier), so history must
                  nudge a borderline message, never turn a normal one into a block.
final_score     = max(inj, pii) + 25% of the smaller one + history bonus (cap 100)
"""
from config import FLAG_THRESHOLD
from security.pii_detector import PII_SEVERITY


def level_for(score: float) -> str:
    if score >= 80:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 30:
        return "MEDIUM"
    return "LOW"


def calculate_risk(rule_conf: float, ml_prob, pii_findings, recent_blocks: int = 0) -> dict:
    ml = ml_prob or 0.0
    injection = 100 * (1 - (1 - rule_conf) * (1 - ml))

    types = {f.type for f in pii_findings}
    if types:
        pii = min(70, max(PII_SEVERITY[t] for t in types) + 5 * (len(types) - 1))
    else:
        pii = 0

    base = max(injection, pii) + 0.25 * min(injection, pii)
    history = min(15, 5 * recent_blocks) if injection >= FLAG_THRESHOLD else 0
    final = min(100, round(base + history))

    return {
        "injection_score": round(injection, 1),
        "effective_injection_score": round(min(100, injection + history), 1),
        "pii_score": pii,
        "history_bonus": history,
        "risk_score": int(final),
        "risk_level": level_for(final),
    }
