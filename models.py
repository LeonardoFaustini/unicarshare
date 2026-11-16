import datetime
from sqlalchemy import Column, Integer, String, Boolean, DateTime
from database import Base

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    telegram_id = Column(String, unique=True, index=True, nullable=False)
    telegram_username = Column(String, nullable=True)
    full_name = Column(String, nullable=False)
    university = Column(String, nullable=False)
    university_email = Column(String, unique=True, index=True, nullable=False)

    home_city = Column(String, nullable=True)
    study_city = Column(String, nullable=True)

    # Valore di default impostato su "Contanti"
    preferred_payment = Column(String, default="Contanti", server_default="Contanti", nullable=False)

    is_verified = Column(Boolean, default=False)
    otp_code = Column(String, nullable=True)
    otp_expires_at = Column(DateTime, nullable=True)
    otp_sent_at = Column(DateTime, nullable=True)                                      # NUOVO: cooldown tra un invio e l'altro
    otp_attempts = Column(Integer, default=0, server_default="0", nullable=False)      # NUOVO: tentativi OTP errati

    # NUOVO: avvisi dal bot. Giorni della settimana (0=lunedì ... 6=domenica) separati da virgola, es. "0,3".
    # Stringa vuota = avvisi spenti per quella direzione.
    notify_outbound_days = Column(String, default="", server_default="", nullable=False)   # andata  -> città di studio
    notify_return_days = Column(String, default="", server_default="", nullable=False)     # ritorno -> città di partenza abituale
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

class Ride(Base):
    __tablename__ = "rides"

    id = Column(Integer, primary_key=True, index=True)
    driver_id = Column(Integer, nullable=False)
    departure_city = Column(String, nullable=False)
    departure_province = Column(String, nullable=False)
    destination_city = Column(String, nullable=False)
    destination_province = Column(String, nullable=False)
    departure_time = Column(DateTime, nullable=False)
    available_seats = Column(Integer, nullable=False)

    # Metodo di pagamento specifico per questo passaggio
    payment_method = Column(String, default="Contanti", server_default="Contanti", nullable=False)
