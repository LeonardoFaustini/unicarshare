import os
import random
import datetime
import json
import urllib.request
import urllib.error

from fastapi import FastAPI, Depends, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

import models, database

# Crea le tabelle nel database se non esistono
models.Base.metadata.create_all(bind=database.engine)

app = FastAPI()

# Serviamo la cartella static per la Mini App
app.mount("/static", StaticFiles(directory="static"), name="static")

def get_db():
    db = database.SessionLocal()
    try:
        yield db
    finally:
        db.close()

# Invio email tramite API REST HTTPS di Brevo (porta 443, mai bloccata da Render)
def send_email_otp(to_email: str, otp_code: str):
    api_key = os.getenv("BREVO_API_KEY")
    sender_email = os.getenv("BREVO_SENDER")

    if not api_key or not sender_email:
        print(f"[OTP DEV MODE] Brevo non configurato (manca BREVO_API_KEY o BREVO_SENDER). Codice per {to_email}: {otp_code}")
        return False

    url = "https://api.brevo.com/v3/smtp/email"
    headers = {
        "accept": "application/json",
        "api-key": api_key.strip(),
        "content-type": "application/json"
    }
    payload = {
        "sender": {"name": "UniCarShare", "email": sender_email.strip()},
        "to": [{"email": to_email.strip()}],
        "subject": "Il tuo codice di verifica UniCarShare",
        "htmlContent": (
            f"<html><body style='font-family: Arial, sans-serif; padding: 20px; color: #333;'>"
            f"<h2>Benvenuto in UniCarShare! 🚗</h2>"
            f"<p>Ecco il tuo codice di verifica temporaneo per completare la registrazione:</p>"
            f"<div style='font-size: 28px; font-weight: bold; letter-spacing: 5px; color: #007bff; margin: 20px 0;'>"
            f"{otp_code}"
            f"</div>"
            f"<p>Questo codice scade tra <b>10 minuti</b>.</p>"
            f"<p style='color: #888; font-size: 12px; margin-top: 30px;'>Se non hai richiesto tu questo codice, puoi ignorare questo messaggio.</p>"
            f"</body></html>"
        )
    }

    try:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=10) as response:
            return response.status in (200, 201)
    except urllib.error.HTTPError as e:
        error_body = e.read().decode()
        print(f"[ERRORE BREVO HTTP {e.code}] {error_body}")
        return False
    except Exception as e:
        print(f"[ERRORE BREVO] {e}")
        return False

# Gestione GET e HEAD per l'health check di Render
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
    valid_domains = ("@studenti.unitn.it", "@unitn.it", "@studenti.univr.it", "@univr.it", "@studenti.unipd.it", "@unipd.it")
    if not email.endswith(valid_domains) and not email.startswith("test_"):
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
@app.post("/api/create-ride")
def create_ride(
    telegram_id: str, 
    departure_city: str, 
    departure_province: str, 
    destination_city: str, 
    destination_province: str, 
    departure_time: str, 
    available_seats: int, 
    payment_method: str = "Contanti", # <-- Parametro con default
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
        available_seats=available_seats,
        payment_method=payment_method or "Contanti" # <-- Salvato nel passaggio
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
            "payment_method": r.payment_method or "Contanti", # <-- Usa il metodo specifico del passaggio
            "driver_telegram": driver.telegram_username if driver and driver.telegram_username else None
        })
        
    return results
