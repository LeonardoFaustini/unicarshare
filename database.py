from sqlalchemy import create_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker

# Creiamo un database locale chiamato "univeride.db" nella cartella del progetto
SQLALCHEMY_DATABASE_URL = "sqlite:///./univeride.db"

# L'engine gestisce la connessione fisica al database
# (check_same_thread=False serve solo per SQLite in ambiente Python)
engine = create_engine(
    SQLALCHEMY_DATABASE_URL, connect_args={"check_same_thread": False}
)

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