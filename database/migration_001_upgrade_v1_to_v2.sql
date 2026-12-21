-- ==========================================================
-- Upgrade an EXISTING v1 database to v2 without losing tables.
-- Run once:  psql -U postgres -d <your_db> -f migration_001_upgrade_v1_to_v2.sql
-- ==========================================================
BEGIN;

ALTER TABLE chat_history
    ADD COLUMN IF NOT EXISTS session_id VARCHAR(64);

ALTER TABLE security_logs
    ADD COLUMN IF NOT EXISTS session_id      VARCHAR(64),
    ADD COLUMN IF NOT EXISTS message_hash    VARCHAR(64),
    ADD COLUMN IF NOT EXISTS detectors       VARCHAR(255),
    ADD COLUMN IF NOT EXISTS pii_types       VARCHAR(120),
    ADD COLUMN IF NOT EXISTS risk_level      VARCHAR(10),
    ADD COLUMN IF NOT EXISTS decision        VARCHAR(12),
    ADD COLUMN IF NOT EXISTS ml_probability  DOUBLE PRECISION,
    ADD COLUMN IF NOT EXISTS rule_confidence DOUBLE PRECISION,
    ADD COLUMN IF NOT EXISTS latency_ms      INTEGER,
    ADD COLUMN IF NOT EXISTS output_flagged  BOOLEAN DEFAULT FALSE;

-- Back-fill the new columns for old rows
UPDATE security_logs SET
    risk_level = CASE WHEN risk_score >= 80 THEN 'CRITICAL' WHEN risk_score >= 60 THEN 'HIGH'
                      WHEN risk_score >= 30 THEN 'MEDIUM' ELSE 'LOW' END,
    decision   = CASE status WHEN 'BLOCKED' THEN 'BLOCK' ELSE 'ALLOW' END
WHERE risk_level IS NULL;

-- PRIVACY: v1 stored the ORIGINAL message, which may contain raw card numbers, emails, etc.
-- Pick ONE of the two options below (Option A is the safest):
--   A) delete old rows that contained PII
DELETE FROM security_logs WHERE detected_attack ILIKE '%PII%';
DELETE FROM chat_history  WHERE user_message ~* '(\d[ -]?){13,19}|[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}';
--   B) keep them and mask manually before sharing the database

CREATE INDEX IF NOT EXISTS idx_chat_session        ON chat_history(session_id);
CREATE INDEX IF NOT EXISTS idx_decision            ON security_logs(decision);
CREATE INDEX IF NOT EXISTS idx_risk_level          ON security_logs(risk_level);
CREATE INDEX IF NOT EXISTS idx_user_ip_created     ON security_logs(user_ip, created_at);
CREATE INDEX IF NOT EXISTS idx_security_session    ON security_logs(session_id);

COMMIT;
