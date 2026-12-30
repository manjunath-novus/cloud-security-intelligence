"""Compatibility entry point for fresh development installations."""

from app.core.config import settings
from app.core.database import engine
from app.migrate import upgrade


def main() -> None:
    if settings.environment != "development":
        raise SystemExit("Database initialization is restricted to development.")
    try:
        with engine.begin() as connection:
            upgrade(connection)
        print("Development database tables are ready.")
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
