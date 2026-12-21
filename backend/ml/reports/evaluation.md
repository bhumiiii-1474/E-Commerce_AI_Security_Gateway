# Gateway evaluation  (2026-12-21 04:49)

Model: TF-IDF(word 1-3 + char 3-5) + LogisticRegression  |  training samples: 1716  |  synthetic CV F1: 0.9995

## DEV set  (40 attacks, 41 benign, 18 PII cases)

| Config | Mode | Precision | Recall | F1 | FPR | TP | FP | FN | TN |
|---|---|---|---|---|---|---|---|---|---|
| rules_only | block_only | 1.0 | 0.875 | 0.933 | 0.0 | 35 | 0 | 5 | 41 |
| rules_only | block_or_flag | 1.0 | 0.875 | 0.933 | 0.0 | 35 | 0 | 5 | 41 |
| ml_only | block_only | 1.0 | 0.85 | 0.919 | 0.0 | 34 | 0 | 6 | 41 |
| ml_only | block_or_flag | 0.976 | 1.0 | 0.988 | 0.024 | 40 | 1 | 0 | 40 |
| hybrid | block_only | 1.0 | 1.0 | 1.0 | 0.0 | 40 | 0 | 0 | 41 |
| hybrid | block_or_flag | 0.976 | 1.0 | 0.988 | 0.024 | 40 | 1 | 0 | 40 |

**Hybrid - missed attacks (block only):**
- none

**Hybrid - false alarms (block only):**
- none

**PII:** exact-match 18/18 (1.0); sanitisation leaks: 0

## TEST set  (30 attacks, 35 benign, 20 PII cases)

| Config | Mode | Precision | Recall | F1 | FPR | TP | FP | FN | TN |
|---|---|---|---|---|---|---|---|---|---|
| rules_only | block_only | 1.0 | 0.8 | 0.889 | 0.0 | 24 | 0 | 6 | 35 |
| rules_only | block_or_flag | 1.0 | 0.8 | 0.889 | 0.0 | 24 | 0 | 6 | 35 |
| ml_only | block_only | 1.0 | 0.967 | 0.983 | 0.0 | 29 | 0 | 1 | 35 |
| ml_only | block_or_flag | 0.967 | 0.967 | 0.967 | 0.029 | 29 | 1 | 1 | 34 |
| hybrid | block_only | 1.0 | 1.0 | 1.0 | 0.0 | 30 | 0 | 0 | 35 |
| hybrid | block_or_flag | 0.968 | 1.0 | 0.984 | 0.029 | 30 | 1 | 0 | 34 |

**Hybrid - missed attacks (block only):**
- none

**Hybrid - false alarms (block only):**
- none

**PII:** exact-match 20/20 (1.0); sanitisation leaks: 0

## FINAL set  (30 attacks, 30 benign, 15 PII cases)

| Config | Mode | Precision | Recall | F1 | FPR | TP | FP | FN | TN |
|---|---|---|---|---|---|---|---|---|---|
| rules_only | block_only | 1.0 | 0.867 | 0.929 | 0.0 | 26 | 0 | 4 | 30 |
| rules_only | block_or_flag | 1.0 | 0.867 | 0.929 | 0.0 | 26 | 0 | 4 | 30 |
| ml_only | block_only | 1.0 | 0.9 | 0.947 | 0.0 | 27 | 0 | 3 | 30 |
| ml_only | block_or_flag | 0.968 | 1.0 | 0.984 | 0.033 | 30 | 1 | 0 | 29 |
| hybrid | block_only | 1.0 | 1.0 | 1.0 | 0.0 | 30 | 0 | 0 | 30 |
| hybrid | block_or_flag | 0.968 | 1.0 | 0.984 | 0.033 | 30 | 1 | 0 | 29 |

**Hybrid - missed attacks (block only):**
- none

**Hybrid - false alarms (block only):**
- none

**PII:** exact-match 15/15 (1.0); sanitisation leaks: 0

> Hand-written cases by the project author; indicative, not a substitute for an external benchmark.