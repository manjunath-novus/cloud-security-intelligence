from sqlalchemy import create_mock_engine

from app.core.database import Base


def test_postgresql_schema_creates_native_enum_types():
    statements = []

    def capture(statement, *args, **kwargs):
        statements.append(str(statement.compile(dialect=engine.dialect)))

    engine = create_mock_engine("postgresql+psycopg://", capture)
    Base.metadata.create_all(engine, checkfirst=False)

    create_types = [sql for sql in statements if sql.startswith("CREATE TYPE ")]
    names = {sql.split('"')[1] for sql in create_types}
    assert names == {
        "UserStatus",
        "OrganizationStatus",
        "OrganizationRole",
        "SecuritySeverity",
        "FindingStatus",
        "PrincipalType",
        "RemediationStatus",
    }
    assert len(create_types) == len(names)
    assert statements.index(create_types[0]) < next(
        index for index, sql in enumerate(statements) if "CREATE TABLE" in sql
    )
