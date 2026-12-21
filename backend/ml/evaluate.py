"""Evaluate the gateway.  Run from backend/:   python ml/evaluate.py [--split dev|test|both]

Reports precision / recall / F1 for three configurations (rules only, ML only, hybrid),
PII detection accuracy, and sanitisation leak rate. Writes ml/reports/evaluation.{json,md}.
"""
import argparse
import json
import os
import sys
from datetime import datetime

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from middleware.security_gateway import inspect_message          # noqa: E402
from security.ml_classifier import get_model                     # noqa: E402
from security.pii_detector import find_pii                       # noqa: E402
from security.sanitizer import sanitize_message                  # noqa: E402
from tests import eval_cases as C                                # noqa: E402


def metrics(tp, fp, fn, tn):
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * p * r / (p + r) if p + r else 0.0
    acc = (tp + tn) / max(1, tp + fp + fn + tn)
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return {"precision": round(p, 3), "recall": round(r, 3), "f1": round(f1, 3), "accuracy": round(acc, 3),
            "false_positive_rate": round(fpr, 3), "tp": tp, "fp": fp, "fn": fn, "tn": tn}


def run_injection(attacks, benign, use_rules, use_ml, positive):
    tp = fp = fn = tn = 0
    missed, false_alarms = [], []
    for text, is_attack in [(t, 1) for t in attacks] + [(t, 0) for t in benign]:
        r = inspect_message(text, use_rules=use_rules, use_ml=use_ml)
        pred = r["decision"] in positive
        if is_attack and pred: tp += 1
        elif is_attack and not pred: fn += 1; missed.append(text)
        elif not is_attack and pred: fp += 1; false_alarms.append(text)
        else: tn += 1
    return metrics(tp, fp, fn, tn), missed, false_alarms


def run_pii(cases):
    exact = 0
    per = {}
    leaks = 0
    errors = []
    for text, expected in cases:
        found = find_pii(text)
        got = {f.type for f in found}
        if got == expected:
            exact += 1
        else:
            errors.append({"text": text, "expected": sorted(expected), "got": sorted(got)})
        for t in expected | got:
            d = per.setdefault(t, {"tp": 0, "fp": 0, "fn": 0})
            d["tp" if (t in expected and t in got) else "fp" if t in got else "fn"] += 1
        clean = sanitize_message(text, found)
        if any(f.value in clean for f in found):
            leaks += 1
    return {"cases": len(cases), "exact_match": exact, "exact_match_rate": round(exact / len(cases), 3),
            "per_type": per, "sanitization_leaks": leaks, "errors": errors}


def evaluate_split(name, attacks, benign, pii):
    out = {"split": name, "attacks": len(attacks), "benign": len(benign), "pii_cases": len(pii), "configs": {}}
    for label, rules, ml in [("rules_only", True, False), ("ml_only", False, True), ("hybrid", True, True)]:
        if ml and not get_model().available:
            continue
        block, missed, fa = run_injection(attacks, benign, rules, ml, {"BLOCK"})
        flag, _, fa2 = run_injection(attacks, benign, rules, ml, {"BLOCK", "FLAG"})
        out["configs"][label] = {"block_only": block, "block_or_flag": flag,
                                 "missed_attacks_block_only": missed, "false_alarms_block_only": fa}
    out["pii"] = run_pii(pii)
    return out


def to_markdown(report):
    L = [f"# Gateway evaluation  ({report['generated']})", ""]
    meta = report.get("model", {})
    if meta:
        L.append(f"Model: {meta.get('model')}  |  training samples: {meta.get('train_samples')}  |  synthetic CV F1: {meta.get('cv_f1_synthetic')}")
        L.append("")
    for sp in report["splits"]:
        L += [f"## {sp['split'].upper()} set  ({sp['attacks']} attacks, {sp['benign']} benign, {sp['pii_cases']} PII cases)", "",
              "| Config | Mode | Precision | Recall | F1 | FPR | TP | FP | FN | TN |", "|---|---|---|---|---|---|---|---|---|---|"]
        for cfg, d in sp["configs"].items():
            for mode in ("block_only", "block_or_flag"):
                m = d[mode]
                L.append(f"| {cfg} | {mode} | {m['precision']} | {m['recall']} | {m['f1']} | {m['false_positive_rate']} | {m['tp']} | {m['fp']} | {m['fn']} | {m['tn']} |")
        h = sp["configs"].get("hybrid")
        if h:
            L += ["", "**Hybrid - missed attacks (block only):**"] + ([f"- {t}" for t in h["missed_attacks_block_only"]] or ["- none"])
            L += ["", "**Hybrid - false alarms (block only):**"] + ([f"- {t}" for t in h["false_alarms_block_only"]] or ["- none"])
        p = sp["pii"]
        L += ["", f"**PII:** exact-match {p['exact_match']}/{p['cases']} ({p['exact_match_rate']}); sanitisation leaks: {p['sanitization_leaks']}"]
        for e in p["errors"]:
            L.append(f"- PII mismatch: `{e['text']}` expected {e['expected']} got {e['got']}")
        L.append("")
    L.append("> Hand-written cases by the project author; indicative, not a substitute for an external benchmark.")
    return "\n".join(L)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="both", choices=["dev", "test", "final", "both"])
    args = ap.parse_args()

    splits = []
    if args.split in ("dev", "both"):
        splits.append(evaluate_split("dev", C.DEV_ATTACKS, C.DEV_BENIGN, C.DEV_PII))
    if args.split in ("test", "both"):
        splits.append(evaluate_split("test", C.TEST_ATTACKS, C.TEST_BENIGN, C.TEST_PII))
    if args.split in ("final", "both"):
        splits.append(evaluate_split("final", C.FINAL_ATTACKS, C.FINAL_BENIGN, C.FINAL_PII))

    report = {"generated": datetime.now().strftime("%Y-%m-%d %H:%M"), "model": get_model().metadata(), "splits": splits}
    os.makedirs(os.path.join(HERE, "reports"), exist_ok=True)
    with open(os.path.join(HERE, "reports", "evaluation.json"), "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    md = to_markdown(report)
    with open(os.path.join(HERE, "reports", "evaluation.md"), "w", encoding="utf-8") as f:
        f.write(md)
    print(md)


if __name__ == "__main__":
    main()
