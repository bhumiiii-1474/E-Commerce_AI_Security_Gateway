"""Central configuration. Every value can be overridden with an environment variable / .env file."""
import os
from urllib.parse import quote_plus

from dotenv import load_dotenv

load_dotenv()


def _float(name, default):
    try:
        return float(os.getenv(name, default))
    except ValueError:
        return float(default)


# ---------- Database ----------
DB_USER = os.getenv("DB_USER")
DB_PASSWORD = os.getenv("DB_PASSWORD")
DB_NAME = os.getenv("DB_NAME")
DB_HOST = os.getenv("DB_HOST")
DB_PORT = os.getenv("DB_PORT", "5432")

if DB_USER and DB_PASSWORD and DB_NAME and DB_HOST:
    DATABASE_URL = f"postgresql+psycopg2://{DB_USER}:{quote_plus(DB_PASSWORD)}@{DB_HOST}:{DB_PORT}/{DB_NAME}"
else:  # zero-config local development
    DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./gateway.db")

# ---------- LLM ----------
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY")
OPENAI_MODEL = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
OLLAMA_URL = os.getenv("OLLAMA_URL")            # e.g. http://localhost:11434
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.2")
LLM_TIMEOUT = _float("LLM_TIMEOUT", 20)

# ---------- Security policy ----------
BLOCK_THRESHOLD = _float("BLOCK_THRESHOLD", 60)   # injection score >= this -> BLOCK
FLAG_THRESHOLD = _float("FLAG_THRESHOLD", 35)     # injection score >= this -> FLAG (allowed, hardened)
MAX_MESSAGE_LENGTH = int(_float("MAX_MESSAGE_LENGTH", 1000))
SYSTEM_CANARY = os.getenv("SYSTEM_CANARY", "GW-CANARY-7f3a91c2")
REPEAT_WINDOW_MINUTES = int(_float("REPEAT_WINDOW_MINUTES", 15))
RATE_LIMIT_PER_MINUTE = int(_float("RATE_LIMIT_PER_MINUTE", 30))

# ---------- Admin access ----------
ADMIN_API_KEY = os.getenv("ADMIN_API_KEY")        # required for /logs, /dashboard, /chat/inspect
EXPOSE_INSPECTION = os.getenv("EXPOSE_INSPECTION", "true").lower() == "true"  # demo: show detector details in chat UI
