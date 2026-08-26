"""
Creates the database tables defined in db/models.py, if they don't already
exist. Run this once after setting up PostgreSQL (and again any time you add
a new table/column to models.py, though for real schema changes later a
migration tool like Alembic would be the proper approach — not needed yet
at this project's size).

Usage (from project root):
    python -m db.init_db
"""

from db.database import Base, engine
from db import models  # noqa: F401  (import registers the models with Base)


def init_db():
    Base.metadata.create_all(bind=engine)
    print("Tables created (or already existed): predictions, drift_metrics")


if __name__ == "__main__":
    init_db()
