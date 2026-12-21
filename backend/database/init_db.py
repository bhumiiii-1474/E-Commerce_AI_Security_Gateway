from database.database import Base, engine
from models.chat_history import ChatHistory      # noqa: F401  (registers the table)
from models.security_log import SecurityLog      # noqa: F401


def create_tables():
    Base.metadata.create_all(bind=engine)
    print("Database tables created successfully.")


if __name__ == "__main__":
    create_tables()
