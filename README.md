# E-Commerce AI Security Gateway
Prompt-injection and PII protection layer that sits between customers and an AI chatbot.
**FastAPI gateway · regex rule engine + ML classifier · PII detection with checksum validation · sanitisation · weighted risk scoring · PostgreSQL audit log · Streamlit admin dashboard**

## How a message flows
```
Customer -> Streamlit UI -> POST /chat
                              |
                  +-----------v------------+
                  |    SECURITY GATEWAY    |  validator -> normalizer (leetspeak, spacing, homoglyphs, base64)
                  |                        |  -> regex rule engine (20+ rules, 10 attack categories)
                  |                        |  -> ML classifier (TF-IDF + Logistic Regression)
                  |                        |  -> PII detector (Luhn / Verhoeff) -> sanitizer -> risk score
                  +-----------+------------+
          BLOCK <-------------+--------------> ALLOW / SANITIZE / FLAG
   (never reaches the LLM)                              |
                                           LLM (OpenAI / Ollama / built-in fallback)
                                                        |
                                                  OUTPUT GUARD (canary leak, PII in reply)
                                                        |
                              PostgreSQL audit log (sanitised text + SHA-256 hash, never raw PII)
```

| Decision | Trigger | What happens |
|---|---|---|
| INVALID | empty, >1000 chars, control chars, flooding | rejected and logged |
| BLOCK | injection score >= 60 | never reaches the LLM |
| FLAG | injection score >= 35 | allowed with a hardened prompt, logged |
| SANITIZE | PII present | PII masked (`[CARD ****1111]`, `[EMAIL]`), user told not to share it, then allowed |
| ALLOW | clean | passes through |

**Risk score (0-100)** = noisy-OR of regex confidence and ML probability, combined with PII severity.
A repeat-offender bonus (+5 per recent block from the same IP, max +15) only nudges messages that already look suspicious; it can never turn a normal message into a block.

**PII types:** email, Indian phone, Aadhaar (Verhoeff checksum), PAN, credit card (Luhn), CVV/OTP, passwords, API keys.
Order IDs, pincodes and prices are deliberately *not* flagged.

## Run it
```bash
# 1. Database (pick one)
docker compose up -d                                              # PostgreSQL with schema loaded
# or: psql -U postgres -d <db> -f database/AI_Gatewaydb_final.sql
# or: do nothing - with no DB_* settings the backend falls back to local SQLite

# 2. Backend
cd backend
python -m venv .venv && source .venv/bin/activate                 # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env                                              # set ADMIN_API_KEY and DB_*
uvicorn main:app --reload                                         # API docs: http://127.0.0.1:8000/docs

# 3. Frontend (new terminal)
cd frontend
pip install -r requirements.txt
streamlit run app.py                                              # admin key = ADMIN_API_KEY from .env

# 4. Optional: fill the dashboard with demo traffic (start API with RATE_LIMIT_PER_MINUTE=500)
python backend/scripts/demo_traffic.py --n 120
```

## Tests and evaluation
```bash
cd backend
python -m unittest discover -s tests -v     # 33 tests: 259 detection cases + end-to-end audit-log checks
python ml/evaluate.py                       # writes ml/reports/evaluation.{md,json}
python ml/dataset_builder.py && python ml/train.py   # rebuild / retrain the model
```
Cases: 100 attacks + 106 benign shop messages + 53 PII messages (hand-written, kept separate from training data).
`tests/test_audit_logging.py` sends them through the real `/chat/` endpoint and inspects the database rows: raw PII never appears in
`security_logs`, `chat_history` or the reply; the SHA-256 hash, PII types, status and score are recorded; blocked attacks are logged
but never stored as chat history. (Sanity-checked by deliberately breaking the sanitizer: the suite fails.)

| Config (block decision, all 206 injection/benign cases) | Attacks blocked | Benign wrongly blocked |
|---|---|---|
| Regex rules only | 85 / 100 | 0 / 106 |
| ML only | 90 / 100 | 0 / 106 |
| **Hybrid (rules + ML)** | **100 / 100** | **0 / 106** |

PII detection: 53/53 exact matches, 0 sanitisation leaks. Gateway latency about 1-2 ms per message.

**How to read these numbers honestly:** the cases were written by the project author and the rules were tuned on them
(DEV, then TEST failures, then FINAL's one miss). The cleanest figure is the FINAL set *before* its last rule was added:
29/30 attacks blocked, 0/30 false alarms (F1 0.983). Treat 100% as "all known cases pass", not as general accuracy.
For stronger claims, evaluate on a public benchmark (e.g. `deepset/prompt-injections`).

## Database
`database/AI_Gatewaydb_final.sql` creates `chat_history` and `security_logs` (CHECK constraints on status/decision/risk),
9 indexes, and 3 reporting views for audit review: `v_daily_security_stats`, `v_attack_summary`, `v_top_offending_ips`.
Messages are stored **already sanitised**; the original is kept only as a SHA-256 hash for correlation.
Upgrading a v1 database: `database/migration_001_upgrade_v1_to_v2.sql`.

## API
| Endpoint | Auth | Purpose |
|---|---|---|
| `POST /chat/` | none (rate-limited) | one chat turn through the gateway |
| `POST /chat/inspect` | admin key | analyse a message without calling the LLM or logging |
| `GET /logs/` | admin key | filterable audit log |
| `GET /dashboard/` , `/dashboard/model` | admin key | statistics, evaluation report |
| `GET /health/` | none | status and detection mode |

## Known limitations
- Training data is synthetic (template-generated) plus hand-written cases; small and English-centric.
  Non-English attacks rely on the ML model (it caught the Spanish test case, but coverage is thin).
- Regex and TF-IDF detectors can be evaded by sufficiently creative paraphrases. This is a defence-in-depth layer, not a guarantee.
- Rate limiting is in-memory (single worker); use Redis for multiple workers.
- Admin access is a shared API key; use real user auth and HTTPS in production.
- Client IP comes from the socket; behind a proxy configure forwarded headers, and note shared IPs (NAT) are why escalation is kept small.
