import os
import random
import datetime
import smtplib
from email.message import EmailMessage

from fastapi import FastAPI, Depends, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

import models, database

# Crea le tabelle nel database se non esistono
models.Base.metadata.create_all(bind=database.engine)

app = FastAPI()

# Montiamo la cartella static per servire la Mini App
app.mount("/static", StaticFiles(directory="static"), name="static")

def get_db():
    db = database.SessionLocal()
    try:
        yield db
    finally:
        db.close()

# Funzione per invio email tramite SMTP standard (es. Gmail)
def send_email_otp(to_email: str, otp_code: str):
    smtp_server = os.getenv("SMTP_SERVER", "smtp.gmail.com")
    smtp_port = int(os.getenv("SMTP_PORT", "587"))
    smtp_user = os.getenv("SMTP_USER")
    smtp_pass = os.getenv("SMTP_PASS")

    # Fallback su log se le credenziali non sono presenti
    if not smtp_user or not smtp_pass:
        print(f"[OTP DEV MODE] Nessun account SMTP configurato. Codice per {to_email}: {otp_code}")
        return False

    msg = EmailMessage()
    msg["Subject"] = "Il tuo codice di verifica UniCarShare"
    msg["From"] = f"UniCarShare <{smtp_user}>"
    msg["To"] = to_email
    msg.set_content(
        f"Ciao!\n\n"
        f"Il tuo codice di verifica monouso è: {otp_code}\n\n"
        f"Il codice è valido per 10 minuti. Non condividerlo con nessuno.\n\n"
        f"Team UniCarShare"
    )

    try:
        with smtplib.SMTP(smtp_server, smtp_port, timeout=10) as server:
            server.starttls()
            server.login(smtp_user, smtp_pass)
            server.send_message(msg)
        return True
    except Exception as e:
        print(f"[ERRORE SMTP] Impossibile inviare email a {to_email}: {e}")
        return False

# Gestisce sia GET che HEAD per superare l'health check di Render
@app.api_route("/", methods=["GET", "HEAD"])
def read_root():
    return FileResponse("static/index.html")

@app.api_route("/healthz", methods=["GET", "HEAD"])
def health_check():
    return {"status": "ok"}

@app.get("/api/check-user/{telegram_id}")
def check_user(telegram_id: str, db: Session = Depends(get_db)):
    user = db.query(models.User).filter(models.User.telegram_id == telegram_id).first()
    if user:
        return {
            "registered": True, 
            "verified": user.is_verified,
            "full_name": user.full_name, 
            "university": user.university,
            "home_city": user.home_city or "",
            "study_city": user.study_city or "",
            "preferred_payment": user.preferred_payment or "Contanti"
        }
    return {"registered": False}

@app.post("/api/register")
def register_user(
    telegram_id: str, 
    full_name: str, 
    university: str, 
    email: str, 
    telegram_username: str = None, 
    db: Session = Depends(get_db)
):
    if not email.endswith(("@studenti.unitn.it", "@unitn.it", "@studenti.univr.it", "@univr.it", "@studenti.unipd.it", "@unipd.it")) and not email.startswith("test_"):
        raise HTTPException(status_code=400, detail="Dominio email non valido o non istituzionale.")

    existing_user = db.query(models.User).filter(models.User.telegram_id == telegram_id).first()
    
    otp_code = f"{random.randint(100000, 999999)}"
    otp_expires = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=10)

    print(f"\n==========================================")
    print(f" [OTP CODE] Per {email} -> CODICE: {otp_code}")
    print(f"==========================================\n")

    if existing_user:
        existing_user.full_name = full_name
        existing_user.university = university
        existing_user.university_email = email
        existing_user.telegram_username = telegram_username
        existing_user.otp_code = otp_code
        existing_user.otp_expires_at = otp_expires
        existing_user.is_verified = False
    else:
        new_user = models.User(
            telegram_id=telegram_id,
            telegram_username=telegram_username,
            full_name=full_name,
            university=university,
            university_email=email,
            otp_code=otp_code,
            otp_expires_at=otp_expires,
            is_verified=False
        )
        db.add(new_user)
    
    db.commit()

    email_sent = send_email_otp(email, otp_code)
    
    msg_feedback = "Codice inviato alla tua email universitaria!" if email_sent else "Codice OTP generato (controlla i log)."
    return {"message": msg_feedback}

@app.post("/api/verify-otp")
def verify_otp(telegram_id: str, otp: str, db: Session = Depends(get_db)):
    user = db.query(models.User).filter(models.User.telegram_id == telegram_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="Utente non trovato.")
    
    if not user.otp_code or user.otp_code != otp:
        raise HTTPException(status_code=400, detail="Codice OTP errato.")
    
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    user_exp = user.otp_expires_at
    if user_exp and user_exp.tzinfo is None:
        user_exp = user_exp.replace(tzinfo=datetime.timezone.utc)

    if user_exp and now_utc > user_exp:
        raise HTTPException(status_code=400, detail="Codice OTP scaduto.")

    user.is_verified = True
    user.otp_code = None
    user.otp_expires_at = None
    db.commit()
    return {"success": True, "message": "Account verificato con successo!"}

@app.post("/api/update-profile")
def update_profile(
    telegram_id: str, 
    home_city: str, 
    study_city: str, 
    preferred_payment: str, 
    db: Session = Depends(get_db)
):
    user = db.query(models.User).filter(models.User.telegram_id == telegram_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="Utente non trovato.")
    
    user.home_city = home_city
    user.study_city = study_city
    user.preferred_payment = preferred_payment
    db.commit()
    return {"success": True, "message": "Profilo aggiornato con successo!"}

@app.post("/api/create-ride")
def create_ride(
    telegram_id: str, 
    departure_city: str, 
    departure_province: str, 
    destination_city: str, 
    destination_province: str, 
    departure_time: str, 
    available_seats: int, 
    db: Session = Depends(get_db)
):
    user = db.query(models.User).filter(models.User.telegram_id == telegram_id).first()
    if not user or not user.is_verified:
        raise HTTPException(status_code=403, detail="Utente non autorizzato o non verificato.")
    
    new_ride = models.Ride(
        driver_id=user.id,
        departure_city=departure_city,
        departure_province=departure_province.upper(),
        destination_city=destination_city,
        destination_province=destination_province.upper(),
        departure_time=datetime.datetime.fromisoformat(departure_time),
        available_seats=available_seats
    )
    db.add(new_ride)
    db.commit()
    return {"success": True, "message": "Passaggio pubblicato con successo!"}

@app.get("/api/search-rides")
def search_rides(
    departure_prov: str = None, 
    destination_prov: str = None, 
    db: Session = Depends(get_db)
):
    query = db.query(models.Ride)
    
    if departure_prov:
        query = query.filter(models.Ride.departure_province.ilike(f"%{departure_prov.strip()}%"))
    if destination_prov:
        query = query.filter(models.Ride.destination_province.ilike(f"%{destination_prov.strip()}%"))
    
    rides = query.all()
    
    results = []
    for r in rides:
        driver = db.query(models.User).filter(models.User.id == r.driver_id).first()
        
        safe_name = "Studente Uni"
        if driver and driver.full_name:
            parts = driver.full_name.split()
            if len(parts) > 1:
                safe_name = f"{parts[0]} {parts[1][0]}."
            else:
                safe_name = parts[0]

        results.append({
            "id": r.id,
            "departure_city": r.departure_city,
            "departure_province": r.departure_province,
            "destination_city": r.destination_city,
            "destination_province": r.destination_province,
            "departure_time": r.departure_time.strftime("%d/%m/%Y alle %H:%M"),
            "available_seats": r.available_seats,
            "driver_name": safe_name,
            "driver_university": driver.university if driver else "",
            "driver_payment": driver.preferred_payment if driver else "Contanti",
            "driver_telegram": driver.telegram_username if driver and driver.telegram_username else None
        })
        
    return results
