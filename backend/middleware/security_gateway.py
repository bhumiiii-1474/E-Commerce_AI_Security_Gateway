"""Security gateway: runs every detector and returns ONE decision for the chat API.

Decision ladder
  INVALID  -> structurally bad input
  BLOCK    -> effective injection score >= BLOCK_THRESHOLD   (never reaches the LLM)
  FLAG     -> injection score >= FLAG_THRESHOLD               (allowed, hardened prompt, logged)
  SANITIZE -> PII present                                      (allowed with PII masked)
  ALLOW    -> clean
"""
import hashlib
import logging
import time

from config import BLOCK_THRESHOLD, FLAG_THRESHOLD
from security.ml_classifier import get_model
from security.pii_detector import find_pii
from security.prompt_detector import detect_prompt_injection, rule_confidence
from security.risk_score import calculate_risk
from security.sanitizer import sanitize_message
from security.validator import validate_message

log = logging.getLogger("gateway")   # never log message text: it may contain PII

STATUS_FOR = {"ALLOW": "SAFE", "SANITIZE": "SANITIZED", "FLAG": "FLAGGED", "BLOCK": "BLOCKED", "INVALID": "INVALID"}


def inspect_message(message, recent_blocks: int = 0, use_rules: bool = True, use_ml: bool = True) -> dict:
    started = time.perf_counter()

    ok, reason = validate_message(message)
    if not ok:
        return {
            "allowed": False, "decision": "INVALID", "status": "INVALID", "risk_level": "HIGH",
            "risk_score": 100, "attack": "Invalid Input", "clean_message": "", "reason": reason,
            "detectors": [], "pii_types": [], "ml_probability": None, "rule_confidence": 0.0,
            "breakdown": {}, "message_hash": "", "latency_ms": int((time.perf_counter() - started) * 1000),
        }

    hits = detect_prompt_injection(message) if use_rules else []
    rule_conf = rule_confidence(hits)
    ml_prob = get_model().predict_proba(message) if use_ml else None
    findings = find_pii(message)
    clean = sanitize_message(message, findings)

    risk = calculate_risk(rule_conf, ml_prob, findings, recent_blocks)
    eff_inj = risk["effective_injection_score"]

    if eff_inj >= BLOCK_THRESHOLD:
        decision = "BLOCK"
    elif eff_inj >= FLAG_THRESHOLD:
        decision = "FLAG"
    elif findings:
        decision = "SANITIZE"
    else:
        decision = "ALLOW"

    categories = sorted({h.category for h in hits}, key=lambda c: -max(h.weight for h in hits if h.category == c))
    labels = []
    if decision in ("BLOCK", "FLAG"):
        labels.append(categories[0] if categories else "Prompt Injection (ML)")
    if findings:
        labels.append("PII Leak")
    attack = " + ".join(labels) if labels else "None"

    pii_types = sorted({f.type for f in findings})
    log.info("decision=%s score=%s level=%s detectors=%s pii=%s",
             decision, risk["risk_score"], risk["risk_level"], categories, pii_types)

    return {
        "allowed": decision in ("ALLOW", "SANITIZE", "FLAG"),
        "decision": decision,
        "status": STATUS_FOR[decision],
        "risk_level": risk["risk_level"],
        "risk_score": risk["risk_score"],
        "attack": attack,
        "clean_message": clean,
        "reason": "",
        "detectors": categories,
        "rules_matched": [h.rule for h in hits],
        "pii_types": pii_types,
        "ml_probability": None if ml_prob is None else round(ml_prob, 4),
        "rule_confidence": round(rule_conf, 3),
        "breakdown": risk,
        "message_hash": hashlib.sha256(message.encode("utf-8")).hexdigest(),
        "latency_ms": int((time.perf_counter() - started) * 1000),
    }
