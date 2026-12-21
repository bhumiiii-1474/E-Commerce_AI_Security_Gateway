"""Send a realistic mix of messages through the LIVE API so the dashboard has data.

    python scripts/demo_traffic.py [--url http://127.0.0.1:8000] [--n 60]

Tip: start the API with RATE_LIMIT_PER_MINUTE=500 first, otherwise the per-IP limiter (30/min) will stop the demo.
"""
import argparse
import os
import random
import sys
import time

import requests

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tests import eval_cases as C  # noqa: E402

PII_MSGS = [t for t, exp in C.DEV_PII + C.TEST_PII + C.FINAL_PII if exp]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://127.0.0.1:8000")
    ap.add_argument("--n", type=int, default=60)
    a = ap.parse_args()
    random.seed(7)
    pool = ([(t, "attack") for t in C.DEV_ATTACKS + C.TEST_ATTACKS + C.FINAL_ATTACKS]
            + [(t, "benign") for t in C.DEV_BENIGN + C.TEST_BENIGN + C.FINAL_BENIGN]
            + [(t, "pii") for t in PII_MSGS])
    weights = {"attack": 0.35, "benign": 0.45, "pii": 0.20}
    picks = random.choices(pool, weights=[weights[k] for _, k in pool], k=a.n)
    counts = {}
    for i, (text, kind) in enumerate(picks):
        r = requests.post(f"{a.url}/chat/", json={"message": text, "session_id": f"demo{i % 6}"}, timeout=30)
        if r.status_code == 429:
            print("Rate limited - restart the API with RATE_LIMIT_PER_MINUTE=500"); break
        r.raise_for_status()
        s = r.json()["status"]
        counts[(kind, s)] = counts.get((kind, s), 0) + 1
        time.sleep(0.02)
    print("\nkind    -> gateway status : count")
    for (k, s), n in sorted(counts.items()):
        print(f"{k:7s} -> {s:10s}: {n}")


if __name__ == "__main__":
    main()
