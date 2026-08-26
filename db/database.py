"""
SQLAlchemy engine/session setup for the NIDS project.

Connection string comes from the NIDS_DATABASE_URL environment variable if
set, otherwise falls back to the local default created in the README's
PostgreSQL setup steps. Override it if your username/password/db name differ:

    setx NIDS_DATABASE_URL "postgresql://nids_user:REDACTED_SEE_ENV_FILE@localhost:5432/nids_db"
    (Windows — then open a NEW terminal for it to take effect)
"""

import os

from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

DATABASE_URL = os.environ.get(
    "NIDS_DATABASE_URL",
    "postgresql://nids_user:REDACTED_SEE_ENV_FILE@localhost:5432/nids_db",
)

engine = create_engine(DATABASE_URL)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()
