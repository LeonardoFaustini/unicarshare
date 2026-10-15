import os
from sqlalchemy import create_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker

# Legge la variabile d'ambiente 'DATABASE_URL' impostata su Render, 
# altrimenti usa SQLite locale per i test sul tuo PC.
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./univeride.db")

# Correzione di compatibilità per alcune stringhe di connessione PostgreSQL
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)

# Configuriamo l'engine in base al tipo di database (PostgreSQL o SQLite)
if DATABASE_URL.startswith("sqlite"):
    engine = create_engine(
        DATABASE_URL, connect_args={"check_same_thread": False}
    )
else:
    engine = create_engine(DATABASE_URL)

# La SessionLocal sarà la "porta" che useremo per fare le query
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

# Base sarà la classe da cui erediteranno le nostre tabelle
Base = declarative_base()

def get_db():
    """Funzione di utilità per aprire e chiudere la connessione al database in sicurezza."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
