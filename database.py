import os
from sqlalchemy import create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.orm import declarative_base, sessionmaker

# Legge 'DATABASE_URL' (impostata su Render), altrimenti usa SQLite locale per i test sul PC.
DATABASE_URL = os.getenv("DATABASE_URL")

if not DATABASE_URL:
    if os.getenv("RENDER"):
        # In produzione un fallback silenzioso su SQLite farebbe perdere i dati a ogni deploy.
        raise RuntimeError("Manca DATABASE_URL.")
    DATABASE_URL = "sqlite:///./univeride.db"

# Compatibilità per stringhe PostgreSQL + driver psycopg2
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)
if DATABASE_URL.startswith("postgresql://"):
    DATABASE_URL = DATABASE_URL.replace("postgresql://", "postgresql+psycopg2://", 1)

if DATABASE_URL.startswith("sqlite"):
    engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
else:
    url = make_url(DATABASE_URL)
    connect_args = {}
    # Connessione al database SEMPRE cifrata (TLS), salvo database locale o sslmode già scelto nell'URL.
    if "sslmode" not in url.query and url.host not in (None, "", "localhost", "127.0.0.1", "::1"):
        connect_args["sslmode"] = "require"
    engine = create_engine(DATABASE_URL, pool_pre_ping=True, connect_args=connect_args)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
