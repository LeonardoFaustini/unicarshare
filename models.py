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
    
    # Nuovo campo: metodo di pagamento specifico per questo passaggio
    payment_method = Column(String, default="Contanti", server_default="Contanti", nullable=False)

class OTPVerification(Base):
    __tablename__ = "otp_verifications"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String, index=True, nullable=False)
    code = Column(String(6), nullable=False)
    expires_at = Column(DateTime, nullable=False)
    is_used = Column(Boolean, default=False)
