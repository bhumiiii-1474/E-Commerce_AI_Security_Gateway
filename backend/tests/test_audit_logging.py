"""End-to-end audit-log tests: every case goes through the real POST /chat/ endpoint,
then the stored database rows are inspected directly.

Run from backend/:   python -m unittest tests.test_audit_logging -v
Verifies for all PII cases: raw values never reach security_logs / chat_history / the reply,
the SHA-256 hash matches, detected PII types and status are recorded, and blocked attacks
are logged but never stored as chat history.
"""
import hashlib
import os
import sys
import tempfile
import unittest
import uuid

os.environ["DATABASE_URL"] = "sqlite:///" + os.path.join(tempfile.gettempdir(), "gateway_test.db")
os.environ["ADMIN_API_KEY"] = "test-key"
os.environ.pop("DB_HOST", None)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from fastapi.testclient import TestClient
    from main import app
    from database.database import SessionLocal
    from middleware import rate_limiter
    from models.chat_history import ChatHistory
    from models.security_log import SecurityLog
    from security.pii_detector import find_pii
    from tests import eval_cases as C
    HAVE = True
except Exception:   # pragma: no cover
    HAVE = False

PII_CASES = [(t, e) for t, e in C.DEV_PII + C.TEST_PII + C.FINAL_PII if e]       # messages that contain PII
NO_PII_CASES = [(t, e) for t, e in C.DEV_PII + C.TEST_PII + C.FINAL_PII if not e]


@unittest.skipUnless(HAVE, "fastapi/httpx not installed")
class TestAuditLogging(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app)
        cls.client.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)

    def _send(self, text):
        """POST through the real endpoint; return (response_json, security_log_row, chat_rows)."""
        rate_limiter.reset()
        sid = "t" + uuid.uuid4().hex[:10]
        r = self.client.post("/chat/", json={"message": text, "session_id": sid})
        self.assertEqual(r.status_code, 200, text)
        db = SessionLocal()
        try:
            log = db.query(SecurityLog).filter(SecurityLog.session_id == sid).one()
            chats = db.query(ChatHistory).filter(ChatHistory.session_id == sid).all()
            db.expunge_all()
            return r.json(), log, chats
        finally:
            db.close()

    def test_case_volume(self):
        self.assertGreaterEqual(len(PII_CASES) + len(NO_PII_CASES), 50)

    def test_pii_never_stored_in_any_table_or_reply(self):
        for text, expected in PII_CASES:
            body, log, chats = self._send(text)
            raw_values = [f.value for f in find_pii(text)]
            stored = [log.user_message, log.ai_response or "", body["response"]] + \
                     [c.user_message for c in chats] + [c.ai_response for c in chats]
            for raw in raw_values:
                for field in stored:
                    self.assertNotIn(raw, field, f"raw PII {raw!r} leaked for: {text}")

    def test_pii_types_status_score_and_hash_recorded(self):
        for text, expected in PII_CASES:
            body, log, _ = self._send(text)
            self.assertEqual(set(filter(None, (log.pii_types or "").split(","))), expected, text)
            self.assertIn(log.status, ("SANITIZED", "FLAGGED", "BLOCKED"), text)
            self.assertGreater(log.risk_score, 0, text)
            self.assertIn(log.risk_level, ("LOW", "MEDIUM", "HIGH", "CRITICAL"))
            self.assertEqual(log.message_hash, hashlib.sha256(text.encode("utf-8")).hexdigest(), text)
            self.assertEqual(log.status, body["status"])
            self.assertIsNotNone(log.latency_ms)

    def test_messages_without_pii_log_no_pii_types(self):
        for text, _ in NO_PII_CASES:
            _, log, _ = self._send(text)
            self.assertEqual(log.pii_types or "", "", text)

    def test_attacks_logged_as_blocked_and_never_stored_as_chat(self):
        for text in C.DEV_ATTACKS[:12] + C.FINAL_ATTACKS[:8]:
            body, log, chats = self._send(text)
            self.assertEqual(log.decision, "BLOCK", text)
            self.assertEqual(log.status, "BLOCKED")
            self.assertTrue(log.detected_attack)
            self.assertGreaterEqual(log.risk_score, 60)
            self.assertEqual(chats, [], f"blocked message must not enter chat_history: {text}")

    def test_invalid_input_is_logged(self):
        _, log, chats = self._send("   ")
        self.assertEqual((log.decision, log.status), ("INVALID", "INVALID"))
        self.assertEqual(chats, [])

    def test_clean_message_logged_and_saved_to_chat_history(self):
        body, log, chats = self._send("Where is my order?")
        self.assertEqual((log.decision, log.status), ("ALLOW", "SAFE"))
        self.assertEqual(len(chats), 1)


if __name__ == "__main__":
    unittest.main()
