"""Create missing tables for a fresh local development database."""

from app import models  # noqa: F401 - registers the SQLAlchemy table metadata
from app.core.config import settings
from app.core.database import Base, engine


def main() -> None:
    if settings.environment != "development":
        raise SystemExit("Database initialization is restricted to development.")
    try:
        Base.metadata.create_all(bind=engine)
        print("Development database tables are ready.")
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
