"""Simple database migration system."""
from cyberops.core.database import db


MIGRATIONS = {
    1: """
        -- Initial schema created in Database._create_tables
        -- This migration just marks version 1 as applied
    """,
}


def run_migrations():
    """Run pending migrations."""
    with db.connection() as conn:
        cursor = conn.execute("SELECT MAX(version) FROM schema_version")
        current = cursor.fetchone()[0] or 0

        for version, sql in sorted(MIGRATIONS.items()):
            if version > current:
                conn.executescript(sql)
                conn.execute("INSERT INTO schema_version (version) VALUES (?)", (version,))
                print(f"Applied migration {version}")
