"""Apply ordered PostgreSQL revisions in one transaction, separately from API startup."""
import argparse
import hashlib
import re
from pathlib import Path

from sqlalchemy import Boolean, DateTime, Enum, String, inspect, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.engine import Connection
from sqlalchemy.exc import ProgrammingError

from app import models  # noqa: F401 - register the current application contract
from app.core.database import Base, engine

VERSIONS = Path(__file__).resolve().parents[1] / "migrations" / "versions"
HISTORY = "cloudsec_migrations"
LEGACY_TABLES = {
    "_prisma_migrations", "OrganizationInvitation", "CloudRoleDefinition",
    "IamRemediationApproval", "IamRemediationVerification", "IamRiskScan",
}


class MigrationError(RuntimeError):
    """A migration prerequisite failed. Do not proceed with the upgrade."""


def revisions():
    files = sorted(VERSIONS.glob("*.sql"))
    if not files or files[0].name != "0001_baseline.sql":
        raise MigrationError("Missing baseline revision")
    for number, path in enumerate(files, 1):
        if not re.fullmatch(rf"{number:04d}_[a-z0-9_]+\.sql", path.name):
            raise MigrationError(f"Unexpected revision order at {path.name}")
        # Normalize checkout line endings before hashing on Windows.
        sql = path.read_text(encoding="utf-8")
        yield path.stem, hashlib.sha256(sql.encode()).hexdigest(), sql


def _compatible(column, actual, legacy):
    expected = column.type
    if isinstance(expected, Enum):
        return isinstance(actual, Enum) and set(expected.enums) <= set(actual.enums)
    if isinstance(expected, String):
        if isinstance(actual, Enum):
            return (legacy and column.table.name == "SecurityFindingEvent"
                    and column.name == "actorType" and {"USER", "SYSTEM"} <= set(actual.enums))
        return isinstance(actual, String) and actual.length is None
    if isinstance(expected, DateTime):
        return isinstance(actual, DateTime) and (legacy or actual.timezone)
    return any(isinstance(expected, t) and isinstance(actual, t) for t in (Boolean, JSONB))


def validate_schema(conn: Connection, schema: str):
    """Check the API's write contract before accepting the resulting schema."""
    inspector = inspect(conn)
    tables = Base.metadata.tables
    names = set(inspector.get_table_names(schema))
    legacy = "_prisma_migrations" in names
    extras = names - tables.keys() - {HISTORY}
    if legacy:
        extras -= LEGACY_TABLES
    if extras or tables.keys() - names:
        raise MigrationError(f"Unexpected tables {sorted(extras)}, missing {sorted(tables.keys() - names)}")

    options = dict(schema=schema, filter_names=list(tables))
    columns = inspector.get_multi_columns(**options)
    primary = inspector.get_multi_pk_constraint(**options)
    references = inspector.get_multi_foreign_keys(**options)
    # Ignore partial, expression and invalid indexes. Prisma names can differ.
    indexes = conn.execute(text("""
        SELECT t.relname, i.indisunique, array_agg(a.attname ORDER BY k.ord)
        FROM pg_index i
        JOIN pg_class t ON t.oid = i.indrelid
        JOIN pg_namespace n ON n.oid = t.relnamespace
        CROSS JOIN LATERAL unnest(i.indkey) WITH ORDINALITY k(num, ord)
        JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum = k.num
        WHERE n.nspname = :schema AND i.indisvalid AND i.indisready
          AND i.indpred IS NULL AND i.indexprs IS NULL AND k.ord <= i.indnkeyatts
        GROUP BY t.relname, i.indexrelid, i.indisunique
    """), {"schema": schema}).all()
    for name, table in tables.items():
        key = (schema, name)
        actual = {c["name"]: c for c in columns[key]}
        if primary[key]["constrained_columns"] != ["id"]:
            raise MigrationError(f"Invalid primary key on {name}")
        for col in table.columns:
            field = actual.pop(col.name, None)
            if field is None:
                raise MigrationError(f"Missing {name}.{col.name}. Check the legacy IAM upgrade instructions.")
            if (not _compatible(col, field["type"], legacy)
                    or field["nullable"] != col.nullable
                    or (col.server_default is not None and field["default"] is None)):
                raise MigrationError(f"Incompatible column {name}.{col.name}")
        for extra in actual.values():
            if not legacy or (not extra["nullable"] and extra["default"] is None):
                raise MigrationError(f"Unexpected column {name}.{extra['name']}")
        for fk in table.foreign_keys:
            if not any(
                ref["constrained_columns"] == [fk.parent.name]
                and ref["referred_schema"] in (schema, None)
                and ref["referred_table"] == fk.column.table.name
                and ref["referred_columns"] == [fk.column.name]
                for ref in references[key]
            ):
                raise MigrationError(f"Missing reference on {name}.{fk.parent.name}")
        required = [([c.name], True) for c in table.columns if c.unique]
        required.extend(([c.name for c in idx.columns], idx.unique) for idx in table.indexes)
        for fields, unique in required:
            if not any(
                target == name and cols == fields and (is_unique or not unique)
                for target, is_unique, cols in indexes
            ):
                kind = "unique key" if unique else "index"
                raise MigrationError(f"Missing {kind} on {name} {fields}")


def upgrade(conn: Connection, *, adopt: bool = False) -> list[str]:
    """Run inside the caller's transaction. The caller must roll back on any error."""
    if conn.dialect.name != "postgresql":
        raise MigrationError("Migrations require PostgreSQL")
    steps = list(revisions())
    run = conn.exec_driver_sql
    run("SET LOCAL lock_timeout = '5s'")
    schema = run("SELECT current_schema()").scalar_one()
    if not schema:
        raise MigrationError("Select an existing target schema")
    run("SELECT set_config('search_path', quote_ident(current_schema()), true)")
    run("SELECT pg_advisory_xact_lock(126119, hashtext(current_schema()::text))")
    inspector = inspect(conn)
    tables = set(inspector.get_table_names(schema))
    adopting = HISTORY not in tables and bool(tables)
    if adopting and not adopt:
        raise MigrationError("Unversioned tables found. Rehearse --adopt on a restored copy first.")
    if inspector.get_view_names(schema) or inspector.get_materialized_view_names(schema):
        raise MigrationError("Unexpected views in the target schema")
    if not tables and (adopt or inspector.get_enums(schema)):
        raise MigrationError("Expected an empty schema for installation or existing tables for adoption")
    if HISTORY not in tables:
        run("""CREATE TABLE cloudsec_migrations (
            revision text PRIMARY KEY, checksum text NOT NULL,
            applied_at timestamptz NOT NULL DEFAULT now()
        )""")
    history = run("SELECT revision, checksum FROM cloudsec_migrations ORDER BY revision").all()
    if (tables and not adopting and not history) or history != [s[:2] for s in steps[:len(history)]]:
        raise MigrationError("Unknown or modified migration history")

    applied = []
    for revision, checksum, sql in steps[len(history):]:
        if not (adopting and revision == "0001_baseline"):
            try:
                run(sql, execution_options={"no_parameters": True})
            except ProgrammingError as exc:
                if getattr(exc.orig, "sqlstate", None) not in {"42P01", "42703"}:
                    raise
                raise MigrationError(
                    f"{revision} requires a missing table or column. Check the legacy IAM upgrade instructions."
                ) from exc
        conn.execute(text("INSERT INTO cloudsec_migrations (revision, checksum) VALUES (:rev, :digest)"),
                     {"rev": revision, "digest": checksum})
        applied.append(revision)
    validate_schema(conn, schema)
    return applied


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adopt", action="store_true", help="Accept a compatible unversioned installation")
    parser.add_argument("--rehearse", action="store_true", help="Roll back all changes after verification")
    args = parser.parse_args()
    try:
        with engine.begin() as conn:
            applied = upgrade(conn, adopt=args.adopt)
            if args.rehearse:
                conn.rollback()
        print("Rehearsal rolled back." if args.rehearse else "Schema verified.",
              ", ".join(applied) or "No pending migrations.")
    except MigrationError as exc:
        raise SystemExit(str(exc)) from exc
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
