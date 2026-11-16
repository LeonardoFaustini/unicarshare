import datetime
from sqlalchemy import Column, Integer, String, Boolean, DateTime, UniqueConstraint, false
from database import Base


def _utcnow():
    """UTC naive: formato delle colonne DateTime."""
    return datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    telegram_id = Column(String, unique=True, index=True, nullable=False)
    telegram_username = Column(String, nullable=True)
    full_name = Column(String, nullable=False)          # ricavato dall'email istituzionale
    university = Column(String, nullable=False)         # ricavato dal dominio dell'email
    university_email = Column(String, unique=True, index=True, nullable=False)

    home_city = Column(String, nullable=True)
    study_city = Column(String, nullable=True)

    # Valore di default impostato su "Contanti"
    preferred_payment = Column(String, default="Contanti", server_default="Contanti", nullable=False)

    is_verified = Column(Boolean, default=False)
    otp_code = Column(String, nullable=True)            # solo hash HMAC del codice, mai il codice in chiaro
    otp_expires_at = Column(DateTime, nullable=True)
    otp_sent_at = Column(DateTime, nullable=True)                                      # cooldown tra un invio e l'altro
    otp_attempts = Column(Integer, default=0, server_default="0", nullable=False)      # tentativi OTP errati

    # Avvisi dal bot. Giorni della settimana (0=lunedì ... 6=domenica) separati da virgola, es. "0,3".
    # Stringa vuota = avvisi spenti per quella direzione.
    notify_outbound_days = Column(String, default="", server_default="", nullable=False)   # andata  -> città di studio
    notify_return_days = Column(String, default="", server_default="", nullable=False)     # ritorno -> città di partenza abituale

    created_at = Column(DateTime, default=_utcnow)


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

    # NUOVO: il conducente può segnare il passaggio come pieno (sparisce dalla ricerca)
    is_full = Column(Boolean, default=False, server_default=false(), nullable=False)


class Report(Base):
    """Segnalazione di un utente (a partire da un suo passaggio). Visibile solo al gestore."""
    __tablename__ = "reports"
    __table_args__ = (UniqueConstraint("reporter_id", "reported_id", name="uq_report_pair"),)

    id = Column(Integer, primary_key=True, index=True)
    reporter_id = Column(Integer, nullable=False, index=True)
    reported_id = Column(Integer, nullable=False, index=True)
    ride_id = Column(Integer, nullable=True)
    reason = Column(String, nullable=False)
    note = Column(String, nullable=False, default="", server_default="")
    created_at = Column(DateTime, default=_utcnow, nullable=False)
