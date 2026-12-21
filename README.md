# E-Commerce AI Security Gateway

A security middleware layer designed to protect AI-powered e-commerce chatbots from **prompt injection attacks and personally identifiable information (PII) exposure**.

The system combines a FastAPI security gateway, regex-based detection, machine-learning classification, PII detection, input sanitization, risk scoring, PostgreSQL audit logging and a Streamlit administrative dashboard.

## Project Overview

AI-powered e-commerce chatbots can be exposed to malicious prompts and sensitive information shared by users. The E-Commerce AI Security Gateway acts as an intermediate security layer between customers and an AI chatbot.

It analyses incoming messages before they reach the language model, identifies potentially malicious inputs, detects sensitive information and applies appropriate security decisions.

The gateway also validates AI-generated responses, records security events and provides an administrative dashboard for monitoring system activity.

## Key Features

- Prompt injection detection using 20+ regex rules across 10 attack categories.
- Machine-learning classification using TF-IDF and Logistic Regression.
- Input normalization to identify common obfuscation techniques.
- PII detection with Luhn and Verhoeff checksum validation.
- Automatic masking and sanitization of sensitive information.
- Weighted risk scoring with repeat-offender adjustment.
- Security decisions: ALLOW, SANITIZE, FLAG, BLOCK and INVALID.
- Output guard for detecting potential PII and canary leakage.
- PostgreSQL audit logging with SHA-256 message hashes.
- Streamlit dashboard for monitoring security events and statistics.
- REST API endpoints for chat, inspection, logs and dashboard data.
- Automated unit and integration tests.

## Technology Stack

| Category | Technologies |
|---|---|
| Programming Languages | Python, SQL |
| Backend Framework | FastAPI |
| Frontend Framework | Streamlit |
| Machine Learning | Scikit-learn, TF-IDF, Logistic Regression |
| Database | PostgreSQL, SQLite |
| API | REST API, Uvicorn |
| Security | Regex Detection, PII Detection, Input Sanitization, Risk Scoring |
| Testing | Python unittest |
| Version Control | Git, GitHub |
| Containerization | Docker Compose (optional) |
| Configuration | YAML, Environment Variables |

## System Architecture

The gateway follows a multi-stage security pipeline.

```text
Customer
   |
   v
Streamlit Customer Interface
   |
   v
POST /chat/
   |
   v
+--------------------------------------+
|          SECURITY GATEWAY            |
|                                      |
|  1. Input Validator                  |
|  2. Input Normalizer                 |
|  3. Regex Rule Engine                |
|  4. ML Classifier                    |
|  5. PII Detector                     |
|  6. Input Sanitizer                  |
|  7. Weighted Risk Scoring            |
+--------------------------------------+
   |
   +---------- BLOCK / INVALID
   |           Request rejected
   |
   +---------- ALLOW / SANITIZE / FLAG
               |
               v
          AI Response Layer
       OpenAI / Ollama / Fallback
               |
               v
          Output Guard
               |
               v
        PostgreSQL Audit Log
               |
               v
       Streamlit Admin Dashboard
```

## How a Message Flows

1. **Input Validation:** Checks empty messages, excessive length, control characters and flooding.
2. **Normalization:** Detects common obfuscation techniques such as leetspeak, unusual spacing, homoglyphs and Base64 encoding.
3. **Regex Detection:** Scans messages using more than 20 detection rules covering 10 attack categories.
4. **ML Classification:** Uses TF-IDF feature extraction and Logistic Regression to classify potentially malicious messages.
5. **PII Detection:** Identifies sensitive information and validates supported formats using checksum algorithms.
6. **Sanitization:** Masks detected sensitive information before processing.
7. **Risk Scoring:** Combines detection signals and PII severity to determine the security decision.
8. **Output Guard:** Checks generated responses for potential canary leakage and PII exposure.
9. **Audit Logging:** Stores sanitized information and security metadata for monitoring.

## Security Decision Logic

| Decision | Trigger | Action |
|---|---|---|
| INVALID | Empty input, more than 1000 characters, control characters or flooding | Rejected and logged |
| BLOCK | Injection score >= 60 | Rejected before reaching the LLM |
| FLAG | Injection score >= 35 | Allowed with a hardened prompt and logged |
| SANITIZE | PII detected | Sensitive information masked before processing |
| ALLOW | Clean input | Passed through the gateway |

### Risk Scoring

The risk score ranges from 0 to 100.

It combines regex confidence and ML probability using a noisy-OR approach, with additional consideration for PII severity.

A repeat-offender adjustment adds 5 points per recent block from the same IP, up to a maximum of 15 points. This adjustment only influences messages that already show suspicious signals; it cannot independently turn a normal message into a block.

## PII Detection and Protection

The gateway identifies the following sensitive information:

| PII Type | Detection Method |
|---|---|
| Email addresses | Pattern-based detection |
| Indian phone numbers | Pattern-based detection |
| Aadhaar numbers | Verhoeff checksum validation |
| PAN numbers | Format validation |
| Credit card numbers | Luhn checksum validation |
| CVV and OTP | Pattern-based detection |
| Passwords | Pattern-based detection |
| API keys | Pattern-based detection |

Detected information is masked before it is stored or passed through the relevant processing flow.

Examples:

- Credit card: `[CARD ****1111]`
- Email: `[EMAIL]`

Order IDs, pincodes and prices are deliberately excluded from PII detection to reduce unnecessary false positives.

## Programming and Natural Language Support

### Programming Languages

- **Python:** Backend development, security detection, machine-learning implementation and Streamlit interfaces.
- **SQL:** Database schema, queries, indexes and reporting views.
- **YAML:** Docker Compose configuration.

### Natural Language Support

- English: Primary language for detection and evaluation.
- Spanish: Limited test coverage.
- Other languages: Not comprehensively evaluated.

The current regex rules and TF-IDF model are primarily designed for English-language inputs. Multilingual detection is a potential future enhancement.

## Installation and Setup

### Prerequisites

- Python 3.10 or later.
- PostgreSQL (optional if using SQLite fallback).
- Git.
- Docker Desktop (optional, for Docker-based PostgreSQL setup).

### 1. Clone the Repository

```bash
git clone https://github.com/bhumiiii-1474/E-Commerce_AI_Security_Gateway.git

cd E-Commerce_AI_Security_Gateway
```

### 2. Configure the Database

**Option A: PostgreSQL using Docker Compose**

```bash
docker compose up -d
```

This starts PostgreSQL and loads the project schema when the database volume is initialized for the first time.

**Option B: Existing PostgreSQL installation**

Create the database named `AI_Gateway` and execute:

```bash
psql -U postgres -d AI_Gateway -f database/AI_Gatewaydb_final.sql
```

Alternatively, import the SQL file using pgAdmin.

**Option C: SQLite fallback**

The backend can use local SQLite when PostgreSQL `DB_*` environment variables are not configured.

### 3. Configure the Backend

Open a terminal:

```bash
cd backend
```

Create and activate a virtual environment.

**Windows PowerShell:**

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

**Linux / macOS:**

```bash
python -m venv .venv
source .venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Create the environment file:

**Windows:**

```powershell
Copy-Item .env.example .env
```

**Linux / macOS:**

```bash
cp .env.example .env
```

Configure the required environment variables in `.env`, including your admin API key and database settings when using PostgreSQL.

Never commit your actual `.env` file or credentials to GitHub.

### 4. Start the Backend

From the `backend` directory:

```bash
uvicorn main:app --reload
```

The API will be available at:

`http://127.0.0.1:8000`

Swagger API documentation:

`http://127.0.0.1:8000/docs`

### 5. Start the Frontend

Open a new terminal from the project root:

```bash
cd frontend
```

Install the dependencies:

```bash
pip install -r requirements.txt
```

Start Streamlit:

```bash
streamlit run app.py
```

The customer interface and administrative dashboard can be accessed through the Streamlit application.

The admin key must match the `ADMIN_API_KEY` configured in the backend environment file.

### 6. Generate Demo Traffic (Optional)

Start the backend with an appropriately increased `RATE_LIMIT_PER_MINUTE` setting for the demo.

From the project root:

```bash
python backend/scripts/demo_traffic.py --n 120
```

This generates sample traffic for dashboard and audit-log testing.

## Tests and Evaluation

The project includes automated unit and integration tests.

### Run the Test Suite

From the project root:

```bash
cd backend

python -m unittest discover -s tests -v
```

The test suite contains 33 tests covering 259 detection cases and end-to-end audit-log checks.

### Run Model Evaluation

```bash
python ml/evaluate.py
```

The evaluation reports are generated in:

```text
backend/ml/reports/
```

### Rebuild the Dataset and Retrain the Model

```bash
python ml/dataset_builder.py

python ml/train.py
```

### Evaluation Dataset

The evaluation cases include:

- 100 prompt-injection attack cases.
- 106 benign e-commerce messages.
- 53 PII detection cases.

The hand-written evaluation cases are kept separate from the training data.

### Detection Results

| Configuration | Attacks Blocked | Benign Messages Wrongly Blocked |
|---|---:|---:|
| Regex rules only | 85 / 100 | 0 / 106 |
| ML only | 90 / 100 | 0 / 106 |
| **Hybrid (Rules + ML)** | **100 / 100** | **0 / 106** |

PII detection achieved 53/53 exact matches with zero observed sanitization leaks in the evaluation cases.

The gateway's measured processing latency was approximately 1–2 ms per message under the project's test conditions.

### Understanding the Results

These results should be interpreted carefully.

The evaluation cases were created by the project author, and detection rules were tuned using development and test failures.

The cleanest figure from the FINAL evaluation set before the last rule was added was:

- 29/30 attacks blocked.
- 0/30 false alarms.
- F1 score: 0.983.

The 100% result therefore means that all known evaluation cases passed. It does not establish 100% general detection accuracy.

Further evaluation against independent public benchmarks, such as `deepset/prompt-injections`, would provide stronger evidence of generalization.

## Database Design

The project supports PostgreSQL and SQLite.

The PostgreSQL schema creates two primary tables:

- `chat_history`: Stores sanitized chat history.
- `security_logs`: Stores security events and detection metadata.

The database also includes:

- CHECK constraints for status, decision and risk values.
- Nine indexes for query performance.
- Three reporting views:
  - `v_daily_security_stats`
  - `v_attack_summary`
  - `v_top_offending_ips`

The original message is not stored as raw text in the audit logs. Sanitized information and a SHA-256 hash are used for security review and correlation.

### Database Files

| File | Purpose |
|---|---|
| `database/AI_Gatewaydb_final.sql` | Current database schema |
| `database/migration_001_upgrade_v1_to_v2.sql` | Migration from the earlier v1 schema |
| `AI_Gatewaydb.sql` | Additional SQL file retained in the repository |

## API Documentation

| Endpoint | Authentication | Purpose |
|---|---|---|
| `POST /chat/` | None (rate-limited) | Processes a chat message through the gateway |
| `POST /chat/inspect` | Admin API key | Analyses a message without calling the LLM or logging |
| `GET /logs/` | Admin API key | Retrieves filterable security audit logs |
| `GET /dashboard/` | Admin API key | Retrieves dashboard statistics |
| `GET /dashboard/model` | Admin API key | Retrieves model evaluation information |
| `GET /health/` | None | Checks service status and detection mode |

Interactive API documentation is available through Swagger UI at `/docs`.

## Project Structure

```text
E-Commerce_AI_Security_Gateway/
│
├── backend/
│   ├── api/
│   ├── database/
│   ├── middleware/
│   ├── ml/
│   │   ├── data/
│   │   └── reports/
│   ├── models/
│   ├── schemas/
│   ├── scripts/
│   ├── security/
│   ├── services/
│   ├── tests/
│   ├── utils/
│   ├── config.py
│   ├── main.py
│   └── requirements.txt
│
├── frontend/
│   ├── admin_dashboard.py
│   ├── api.py
│   ├── app.py
│   ├── components.py
│   ├── customer_chat.py
│   └── requirements.txt
│
├── database/
│   ├── AI_Gatewaydb_final.sql
│   └── migration_001_upgrade_v1_to_v2.sql
│
├── AI_Gatewaydb.sql
├── docker-compose.yml
├── .gitignore
└── README.md
```

## Known Limitations

- The training dataset is synthetic and template-generated, along with hand-written evaluation cases.
- The current dataset is small and English-centric.
- Regex and TF-IDF-based detection can be bypassed by sufficiently creative paraphrasing.
- Multilingual prompt-injection detection has limited coverage.
- Rate limiting is in-memory and intended for a single-worker setup; Redis would be more suitable for multiple workers.
- Admin access currently uses a shared API key. Production deployments should use proper user authentication and HTTPS.
- Client IP addresses are obtained from the socket. Deployments behind reverse proxies require appropriate forwarded-header configuration.
- Shared IP addresses and NAT can affect repeat-offender tracking.

This project is a defence-in-depth security layer, not a guarantee that all malicious inputs or data leaks can be prevented.

## Future Enhancements

- Expand multilingual prompt-injection detection.
- Evaluate against independent public security benchmarks.
- Improve detection of obfuscated and paraphrased attacks.
- Introduce Redis-based rate limiting for multi-worker deployments.
- Implement role-based admin authentication.
- Add more advanced monitoring and security analytics.
- Extend testing across additional LLM providers and deployment environments.

## Author

**Bhumika Shetty**

GitHub: [bhumiiii-1474](https://github.com/bhumiiii-1474)

---

*This project was developed as an implementation of a layered security approach for AI-powered e-commerce chatbot applications.*
