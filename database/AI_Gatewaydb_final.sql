
-- ==========================================
-- E-COMMERCE AI SECURITY GATEWAY
-- DATABASE TIMEZONE: IST
-- ==========================================

-- 1. Set database timezone to IST
ALTER DATABASE "AI_Gateway"
SET timezone TO 'Asia/Kolkata';


-- 2. CHAT HISTORY TABLE
CREATE TABLE IF NOT EXISTS chat_history (
    id              SERIAL PRIMARY KEY,
    session_id      VARCHAR(64),
    user_message    TEXT NOT NULL,
    ai_response     TEXT NOT NULL,
    response_status VARCHAR(20) DEFAULT 'SAFE',
    created_at      TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);


-- 3. SECURITY LOGS TABLE
CREATE TABLE IF NOT EXISTS security_logs (
    id              SERIAL PRIMARY KEY,
    user_ip         VARCHAR(50),
    session_id      VARCHAR(64),
    user_message    TEXT NOT NULL,
    message_hash    VARCHAR(64),
    detected_attack VARCHAR(100),
    detectors       VARCHAR(255),
    pii_types       VARCHAR(120),
    risk_score      INTEGER CHECK (risk_score BETWEEN 0 AND 100),
    risk_level      VARCHAR(10)
                    CHECK (risk_level IN ('LOW','MEDIUM','HIGH','CRITICAL')),
    decision        VARCHAR(12)
                    CHECK (decision IN ('ALLOW','SANITIZE','FLAG','BLOCK','INVALID')),
    status          VARCHAR(20)
                    CHECK (status IN ('SAFE','SANITIZED','FLAGGED','BLOCKED','INVALID')),
    ml_probability  DOUBLE PRECISION,
    rule_confidence DOUBLE PRECISION,
    latency_ms      INTEGER,
    output_flagged  BOOLEAN DEFAULT FALSE,
    ai_response     TEXT,
    created_at      TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);


-- 4. INDEXES
CREATE INDEX IF NOT EXISTS idx_chat_created_at
ON chat_history(created_at);

CREATE INDEX IF NOT EXISTS idx_chat_session
ON chat_history(session_id);

CREATE INDEX IF NOT EXISTS idx_security_created_at
ON security_logs(created_at);

CREATE INDEX IF NOT EXISTS idx_attack_type
ON security_logs(detected_attack);

CREATE INDEX IF NOT EXISTS idx_status
ON security_logs(status);

CREATE INDEX IF NOT EXISTS idx_decision
ON security_logs(decision);

CREATE INDEX IF NOT EXISTS idx_risk_level
ON security_logs(risk_level);

CREATE INDEX IF NOT EXISTS idx_user_ip_created
ON security_logs(user_ip, created_at);

CREATE INDEX IF NOT EXISTS idx_security_session
ON security_logs(session_id);


-- 5. DAILY SECURITY STATISTICS (IST)
CREATE OR REPLACE VIEW v_daily_security_stats AS
SELECT
    (created_at AT TIME ZONE 'Asia/Kolkata')::date AS day_ist,
    COUNT(*) AS total_requests,
    COUNT(*) FILTER (WHERE status = 'BLOCKED') AS blocked,
    COUNT(*) FILTER (WHERE status = 'SANITIZED') AS sanitized,
    COUNT(*) FILTER (WHERE status = 'FLAGGED') AS flagged,
    COUNT(*) FILTER (WHERE status = 'INVALID') AS invalid,
    ROUND(AVG(risk_score)::numeric, 1) AS avg_risk_score,
    ROUND(AVG(latency_ms)::numeric, 1) AS avg_latency_ms
FROM security_logs
GROUP BY 1
ORDER BY 1 DESC;


-- 6. ATTACK SUMMARY
CREATE OR REPLACE VIEW v_attack_summary AS
SELECT
    COALESCE(detected_attack, 'None') AS attack_type,
    COUNT(*) AS events,
    MAX(risk_score) AS max_risk,
    ROUND(AVG(risk_score)::numeric, 1) AS avg_risk
FROM security_logs
GROUP BY COALESCE(detected_attack, 'None')
ORDER BY events DESC;


-- 7. TOP OFFENDING IP ADDRESSES (IST)
CREATE OR REPLACE VIEW v_top_offending_ips AS
SELECT
    user_ip,
    COUNT(*) AS blocked_events,
    MAX(created_at) AS last_seen_ist
FROM security_logs
WHERE status IN ('BLOCKED', 'INVALID')
GROUP BY user_ip
ORDER BY blocked_events DESC;


-- 8. VERIFY TIMEZONE
SHOW timezone;


-- 9. VERIFY TABLES
SELECT table_name, column_name, data_type
FROM information_schema.columns
WHERE table_schema = 'public'
AND table_name IN ('chat_history', 'security_logs')
AND column_name = 'created_at'
ORDER BY table_name;


-- 10. VERIFY VIEWS
SELECT table_name
FROM information_schema.views
WHERE table_schema = 'public'
AND table_name IN (
    'v_daily_security_stats',
    'v_attack_summary',
    'v_top_offending_ips'
);
