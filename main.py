import os
import re
import json
import hmac
import time
import hashlib
import secrets
import datetime
import unicodedata
import threading
import collections
import urllib.request
import urllib.error
from typing import Literal
from urllib.parse import parse_qsl
from zoneinfo import ZoneInfo

from fastapi import FastAPI, Depends, HTTPException, Header, Query, BackgroundTasks
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy import func, inspect, or_, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

import models, database

# --------------------------------------------------------------------------
# CONFIGURAZIONE
# --------------------------------------------------------------------------
# DEV_MODE=1 SOLO sul tuo PC: salta la validazione Telegram e stampa l'OTP in console.
DEV_MODE = os.getenv("DEV_MODE") == "1"
BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")

if DEV_MODE and os.getenv("RENDER"):
    raise RuntimeError("DEV_MODE non può essere attivo su Render.")
if not DEV_MODE and not BOT_TOKEN:
    raise RuntimeError("Manca la variabile d'ambiente TELEGRAM_BOT_TOKEN (token del bot da BotFather).")

ROME = ZoneInfo("Europe/Rome")

# Allowlist università (dominio base -> nome). Vale anche per i sottodomini (studenti., student., stud., mail. ...):
# "studenti.unitn.it" passa perché finisce con ".unitn.it"; "evil-unitn.it" o "unitn.it.evil.com" NO.
UNIVERSITIES = {
    "unitn.it": "Università di Trento",
    "univr.it": "Università di Verona",
    "unipd.it": "Università di Padova",
    "unife.it": "Università di Ferrara",
    "units.it": "Università di Trieste",
    "unibo.it": "Università di Bologna",
    "unimi.it": "Università di Milano",
    "polimi.it": "Politecnico di Milano",
    "unimib.it": "Università di Milano-Bicocca",
    "unipv.it": "Università di Pavia",
    "unibs.it": "Università di Brescia",
    "unibg.it": "Università di Bergamo",
    "unive.it": "Università Ca' Foscari Venezia",
    "iuav.it": "Università IUAV di Venezia",
    "uniud.it": "Università di Udine",
    "unipr.it": "Università di Parma",
    "unimore.it": "Università di Modena e Reggio Emilia",
    "unito.it": "Università di Torino",
    "polito.it": "Politecnico di Torino",
    "unige.it": "Università di Genova",
    "unibz.it": "Libera Università di Bolzano",
    "unicatt.it": "Università Cattolica del Sacro Cuore",
    "unibocconi.it": "Università Bocconi",
    "uninsubria.it": "Università dell'Insubria",
    "sissa.it": "SISSA Trieste",
}
PAYMENT_METHODS = {
    "Contanti", "Revolut", "Satispay", "PayPal",
    "Bonifico", "Bonifico Bancario", "Da concordare in chat",
}

OTP_TTL = datetime.timedelta(minutes=10)
OTP_RESEND_COOLDOWN = datetime.timedelta(seconds=60)
OTP_MAX_ATTEMPTS = 5
INITDATA_MAX_AGE = 24 * 3600          # secondi: initData più vecchi di 24h vengono rifiutati
MAX_ACTIVE_RIDES_PER_USER = 10
MAX_RESULTS = 50
MAX_NOTIFY_PER_RIDE = 200             # tetto di destinatari per ogni nuovo passaggio
SEARCH_LIMIT = (30, 60)               # max 30 ricerche ogni 60 secondi per utente
REGISTER_EMAIL_LIMIT = (3, 3600)      # max 3 codici all'ora verso la stessa casella
MAX_REPORTS_PER_DAY = 5
REPORT_REASONS = ("Comportamento scorretto", "Non si è presentato", "Profilo falso o sospetto", "Altro")
# (facoltativo) il tuo ID Telegram numerico: riceverai un messaggio per ogni segnalazione.
ADMIN_TELEGRAM_ID = os.getenv("ADMIN_TELEGRAM_ID", "").strip()

# URL pubblico della Mini App (es. https://unicarshare.onrender.com): se impostato, la notifica
# contiene il pulsante "Apri UniCarShare".
PUBLIC_URL = os.getenv("PUBLIC_URL", "")

DAYS_IT = ["Lunedì", "Martedì", "Mercoledì", "Giovedì", "Venerdì", "Sabato", "Domenica"]

# Whitelist di caratteri: lettere (anche accentate), cifre, spazio, punto, apostrofo, trattino.
# Niente < > " & ecc. => niente HTML dentro nomi e città.
CITY_RE = re.compile(r"^[\w .'’\-]{1,60}$")
PROV_RE = re.compile(r"^[A-Za-z]{2}$")
LOCAL_RAW_RE = re.compile(r"^[a-z0-9._+\-]{1,64}$")          # parte prima della @, come scritta
LOCAL_RE = re.compile(r"^[a-z0-9][a-z0-9._\-]{0,63}$")        # dopo aver tolto +alias
LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?$")
TG_USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{5,32}$")


def utcnow() -> datetime.datetime:
    """UTC naive: è il formato con cui lavorano le colonne DateTime del DB."""
    return datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)


def now_rome() -> datetime.datetime:
    return datetime.datetime.now(ROME).replace(tzinfo=None)


def norm_city(s: str) -> str:
    """Normalizza un comune per il confronto: 'Trento ', 'TRENTO', 'Trentò' -> 'trento'."""
    s = unicodedata.normalize("NFKD", s or "")
    s = "".join(ch for ch in s if not unicodedata.combining(ch)).casefold()
    s = re.sub(r"[’'\-.]", " ", s)
    return " ".join(s.split())


def days_to_list(csv: str) -> list:
    return [int(d) for d in (csv or "").split(",") if d.strip().isdigit()]


def university_for(domain: str):
    for base, name in UNIVERSITIES.items():
        if domain == base or domain.endswith("." + base):
            return name
    return None


def normalize_email(raw: str):
    """Valida con whitelist RIGIDA e normalizza. Ritorna (email_canonica, università, nome_da_email).
    Solo ASCII; la parte locale ammette solo [a-z0-9._+-]; l'eventuale +alias viene tolto (una casella = un account);
    il dominio deve essere nell'allowlist. Qualunque altro carattere (apici, <, >, spazi, virgolette...) => rifiutato."""
    v = (raw or "").strip()
    if not v.isascii() or len(v) > 254 or v.count("@") != 1:   # isascii PRIMA di lower(): es. U+212A diventa 'k'
        raise ValueError("Email non valida.")
    v = v.lower()
    local_raw, domain = v.split("@")
    if not LOCAL_RAW_RE.match(local_raw):
        raise ValueError("Email non valida.")
    local = local_raw.split("+", 1)[0]
    if not LOCAL_RE.match(local) or ".." in local:
        raise ValueError("Email non valida.")
    labels = domain.split(".")
    if len(domain) > 190 or len(labels) < 2 or not all(LABEL_RE.match(l) for l in labels):
        raise ValueError("Email non valida.")
    if DEV_MODE and local.startswith("test_"):
        return f"{local}@{domain}", "Università di test (DEV)", name_from_local(local)
    uni = university_for(domain)
    if not uni:
        raise ValueError("Usa la tua email universitaria di un ateneo supportato.")
    return f"{local}@{domain}", uni, name_from_local(local)


def name_from_local(local: str) -> str:
    """mario.rossi -> 'Mario Rossi' (solo lettere, parole di almeno 2 caratteri)."""
    toks = []
    for t in re.split(r"[._\-]+", local):
        t = re.sub(r"[^a-z]", "", t)
        if len(t) >= 2:
            toks.append(t.capitalize())
    return " ".join(toks)[:80] or "Studente"


def display_name(full_name: str) -> str:
    """Quello che vedono gli altri utenti: nome + iniziale del cognome ('Mario R.')."""
    parts = (full_name or "").split()
    if len(parts) > 1:
        return f"{parts[0]} {parts[-1][0]}."
    return parts[0] if parts else "Studente"


def otp_hash(telegram_id: str, code: str) -> str:
    """Nel DB non c'è mai il codice in chiaro, solo questo HMAC."""
    key = (BOT_TOKEN or "dev-only-key").encode()
    return hmac.new(key, f"{telegram_id}:{code}".encode(), hashlib.sha256).hexdigest()


# Rate limit in memoria (finestra scorrevole). Con un solo worker (Render free) basta.
_rl_lock = threading.Lock()
_rl_hits: dict = {}


def rate_limit(key: str, limit: int, window: int):
    now = time.monotonic()
    with _rl_lock:
        dq = _rl_hits.setdefault(key, collections.deque())
        while dq and now - dq[0] > window:
            dq.popleft()
        if len(dq) >= limit:
            retry = int(window - (now - dq[0])) + 1
            raise HTTPException(status_code=429, detail="Troppe richieste. Riprova tra poco.",
                                headers={"Retry-After": str(retry)})
        dq.append(now)
        if len(_rl_hits) > 5000:   # pulizia chiavi vecchie
            for k in [k for k, d in _rl_hits.items() if not d or now - d[-1] > 86400]:
                _rl_hits.pop(k, None)


# --------------------------------------------------------------------------
# DATABASE
# --------------------------------------------------------------------------
models.Base.metadata.create_all(bind=database.engine)


def ensure_columns():
    """create_all non aggiunge colonne a tabelle già esistenti: lo facciamo qui (SQL statico, nessun input utente)."""
    existing = {c["name"] for c in inspect(database.engine).get_columns("users")}
    with database.engine.begin() as conn:
        if "otp_attempts" not in existing:
            conn.execute(text("ALTER TABLE users ADD COLUMN otp_attempts INTEGER NOT NULL DEFAULT 0"))
        if "otp_sent_at" not in existing:
            conn.execute(text("ALTER TABLE users ADD COLUMN otp_sent_at TIMESTAMP"))
        if "notify_outbound_days" not in existing:
            conn.execute(text("ALTER TABLE users ADD COLUMN notify_outbound_days VARCHAR NOT NULL DEFAULT ''"))
        if "notify_return_days" not in existing:
            conn.execute(text("ALTER TABLE users ADD COLUMN notify_return_days VARCHAR NOT NULL DEFAULT ''"))
        ride_cols = {c["name"] for c in inspect(database.engine).get_columns("rides")}
        if "is_full" not in ride_cols:
            conn.execute(text("ALTER TABLE rides ADD COLUMN is_full BOOLEAN NOT NULL DEFAULT FALSE"))


ensure_columns()

# --------------------------------------------------------------------------
# APP
# --------------------------------------------------------------------------
app = FastAPI(
    docs_url="/docs" if DEV_MODE else None,
    redoc_url=None,
    openapi_url="/openapi.json" if DEV_MODE else None,
)
app.mount("/static", StaticFiles(directory="static"), name="static")


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Strict-Transport-Security"] = "max-age=31536000"
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


# --------------------------------------------------------------------------
# AUTENTICAZIONE: validazione firmata dei dati Telegram (initData)
# https://core.telegram.org/bots/webapps#validating-data-received-via-the-mini-app
# --------------------------------------------------------------------------
def _unauthorized() -> HTTPException:
    return HTTPException(status_code=401, detail="Autenticazione non valida. Apri UniCarShare da Telegram.")


def verify_init_data(init_data: str) -> dict:
    try:
        fields = dict(parse_qsl(init_data, keep_blank_values=True, strict_parsing=True))
    except ValueError:
        raise _unauthorized()

    received_hash = fields.pop("hash", None)
    if not received_hash:
        raise _unauthorized()

    check_string = "\n".join(f"{k}={v}" for k, v in sorted(fields.items()))
    secret_key = hmac.new(b"WebAppData", BOT_TOKEN.encode(), hashlib.sha256).digest()
    expected = hmac.new(secret_key, check_string.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected.encode(), received_hash.encode()):
        raise _unauthorized()

    try:
        age = time.time() - int(fields["auth_date"])
        user = json.loads(fields["user"])
        user_id = int(user["id"])
    except (KeyError, ValueError, TypeError):
        raise _unauthorized()
    if age > INITDATA_MAX_AGE:
        raise _unauthorized()

    username = user.get("username")
    if not (isinstance(username, str) and TG_USERNAME_RE.match(username)):
        username = None
    return {"id": str(user_id), "username": username}


def tg_identity(x_telegram_init_data: str = Header(default="")) -> dict:
    """Identità dell'utente, ricavata SOLO da dati firmati da Telegram (mai da parametri liberi)."""
    if DEV_MODE and not x_telegram_init_data:
        return {"id": "pc_user_test", "username": "test_user"}
    return verify_init_data(x_telegram_init_data)


def get_verified_user(
    identity: dict = Depends(tg_identity),
    db: Session = Depends(database.get_db),
) -> models.User:
    user = db.query(models.User).filter(models.User.telegram_id == identity["id"]).first()
    if not user or not user.is_verified:
        raise HTTPException(status_code=403, detail="Utente non autorizzato o non verificato.")
    # Lo username viene sempre dal dato firmato: resta aggiornato e non è falsificabile.
    if user.telegram_username != identity["username"]:
        user.telegram_username = identity["username"]
        db.commit()
    return user


# --------------------------------------------------------------------------
# VALIDAZIONE INPUT (Pydantic)
# --------------------------------------------------------------------------
def _clean_city(v: str, required: bool) -> str:
    v = " ".join(v.split())
    if not v and not required:
        return v
    if not CITY_RE.match(v):
        raise ValueError("Nome città non valido.")
    return v


def _clean_payments(v: list) -> list:
    if any(m not in PAYMENT_METHODS for m in v):
        raise ValueError("Metodo di pagamento non valido.")
    return list(dict.fromkeys(v))  # senza duplicati, ordine mantenuto


class RegisterIn(BaseModel):
    email: str

    @field_validator("email")
    @classmethod
    def _email(cls, v):
        return normalize_email(v)[0]


class OtpIn(BaseModel):
    otp: str = Field(pattern=r"^\d{6}$")


class ProfileIn(BaseModel):
    home_city: str = ""
    study_city: str = ""
    payment_methods: list[str] = Field(min_length=1, max_length=7)
    # Avvisi dal bot: giorni (0=lunedì ... 6=domenica) in cui ti serve il passaggio.
    notify_outbound_days: list[int] = Field(default_factory=list, max_length=7)   # andata  -> città di studio
    notify_return_days: list[int] = Field(default_factory=list, max_length=7)     # ritorno -> città di partenza

    @field_validator("home_city", "study_city")
    @classmethod
    def _city(cls, v):
        return _clean_city(v, required=False)

    @field_validator("payment_methods")
    @classmethod
    def _pay(cls, v):
        return _clean_payments(v)

    @field_validator("notify_outbound_days", "notify_return_days")
    @classmethod
    def _days(cls, v):
        if any(d < 0 or d > 6 for d in v):
            raise ValueError("Giorno non valido.")
        return sorted(set(v))

    @model_validator(mode="after")
    def _need_cities(self):
        if self.notify_outbound_days and not self.study_city:
            raise ValueError("Imposta la città di studio / arrivo per ricevere gli avvisi di andata.")
        if self.notify_return_days and not self.home_city:
            raise ValueError("Imposta la città di partenza abituale per ricevere gli avvisi di ritorno.")
        return self


class RideIn(BaseModel):
    departure_city: str
    departure_province: str
    destination_city: str
    destination_province: str
    departure_time: datetime.datetime
    available_seats: int = Field(ge=1, le=8)
    payment_methods: list[str] = Field(default=["Contanti"], min_length=1, max_length=7)

    @field_validator("departure_city", "destination_city")
    @classmethod
    def _city(cls, v):
        return _clean_city(v, required=True)

    @field_validator("departure_province", "destination_province")
    @classmethod
    def _prov(cls, v):
        v = v.strip()
        if not PROV_RE.match(v):
            raise ValueError("Provincia non valida (2 lettere).")
        return v.upper()

    @field_validator("departure_time")
    @classmethod
    def _when(cls, v):
        if v.tzinfo is not None:
            v = v.astimezone(ROME).replace(tzinfo=None)
        now = now_rome()
        if v < now - datetime.timedelta(minutes=5) or v > now + datetime.timedelta(days=365):
            raise ValueError("Data di partenza non valida.")
        return v

    @field_validator("payment_methods")
    @classmethod
    def _pay(cls, v):
        return _clean_payments(v)


class FullIn(BaseModel):
    full: bool


class ReportIn(BaseModel):
    ride_id: int = Field(ge=1)
    reason: Literal["Comportamento scorretto", "Non si è presentato", "Profilo falso o sospetto", "Altro"]
    note: str = Field(default="", max_length=600)

    @field_validator("note")
    @classmethod
    def _note(cls, v):
        v = " ".join("".join(ch for ch in v if ch.isprintable()).split())
        return v[:300]


class DeleteAccountIn(BaseModel):
    confirm: Literal[True]


# --------------------------------------------------------------------------
# EMAIL (Brevo)
# --------------------------------------------------------------------------
def send_email_otp(to_email: str, otp_code: str) -> bool:
    if DEV_MODE:
        print(f"[DEV] OTP per {to_email}: {otp_code}")
        return True

    api_key = os.getenv("BREVO_API_KEY")
    sender_email = os.getenv("BREVO_SENDER")
    if not api_key or not sender_email:
        print("[ERRORE] Brevo non configurato (BREVO_API_KEY / BREVO_SENDER).")
        return False

    payload = {
        "sender": {"name": "UniCarShare", "email": sender_email.strip()},
        "to": [{"email": to_email}],
        "subject": "Il tuo codice di verifica UniCarShare",
        "htmlContent": (
            "<html><body style='font-family: Arial, sans-serif; padding: 20px; color: #333;'>"
            "<h2>Benvenuto in UniCarShare! 🚗</h2>"
            "<p>Ecco il tuo codice di verifica temporaneo per completare la registrazione:</p>"
            "<div style='font-size: 28px; font-weight: bold; letter-spacing: 5px; color: #007bff; margin: 20px 0;'>"
            f"{otp_code}"
            "</div>"
            "<p>Questo codice scade tra <b>10 minuti</b>.</p>"
            "<p style='color: #888; font-size: 12px; margin-top: 30px;'>Se non hai richiesto tu questo codice, puoi ignorare questo messaggio.</p>"
            "</body></html>"
        ),
    }
    req = urllib.request.Request(
        "https://api.brevo.com/v3/smtp/email",
        data=json.dumps(payload).encode("utf-8"),
        headers={"accept": "application/json", "api-key": api_key.strip(), "content-type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as response:
            return response.status in (200, 201)
    except urllib.error.HTTPError as e:
        print(f"[ERRORE BREVO HTTP {e.code}] {e.read().decode(errors='replace')}")
        return False
    except Exception as e:
        print(f"[ERRORE BREVO] {e}")
        return False


# --------------------------------------------------------------------------
# NOTIFICHE DAL BOT TELEGRAM
# --------------------------------------------------------------------------
def send_telegram_message(chat_id: str, message: str) -> int:
    """Invia un messaggio dal bot (testo semplice, niente HTML).
    Ritorna 200 se ok, 403 se l'utente non è raggiungibile (bot mai avviato / bloccato), altro in caso di errore."""
    if DEV_MODE:
        print(f"[DEV] Notifica a {chat_id}:\n{message}")
        return 200

    payload = {"chat_id": chat_id, "text": message, "disable_web_page_preview": True}
    if PUBLIC_URL.startswith("https://"):
        payload["reply_markup"] = {"inline_keyboard": [[{"text": "Apri UniCarShare", "web_app": {"url": PUBLIC_URL}}]]}

    req = urllib.request.Request(
        f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage",
        data=json.dumps(payload).encode("utf-8"),
        headers={"content-type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as response:
            return response.status
    except urllib.error.HTTPError as e:
        body = e.read().decode(errors="replace")
        # NB: non stampiamo mai l'URL della richiesta: contiene il token del bot.
        print(f"[ERRORE TELEGRAM {e.code}] {body[:200]}")
        if e.code == 400 and "chat not found" in body.lower():
            return 403
        return e.code
    except Exception as e:
        print(f"[ERRORE TELEGRAM] {type(e).__name__}")
        return 0


def notify_new_ride(ride: dict, driver_id: int):
    """Avvisa chi ha come tratta preferita questa destinazione nel giorno del passaggio.
    Si confronta SOLO la destinazione (la partenza è ignorata) e il giorno della settimana.
    Gira in background con una sessione DB propria."""
    db = database.SessionLocal()
    try:
        dest = norm_city(ride["destination_city"])
        when = ride["departure_time"]
        weekday = when.weekday()

        def wants(city, days_csv):
            return bool(city) and str(weekday) in (days_csv or "").split(",") and norm_city(city) == dest

        candidates = db.query(models.User).filter(
            models.User.is_verified == True,  # noqa: E712
            models.User.id != driver_id,
            or_(models.User.notify_outbound_days != "", models.User.notify_return_days != ""),
        ).all()
        recipients = [
            u for u in candidates
            if wants(u.study_city, u.notify_outbound_days) or wants(u.home_city, u.notify_return_days)
        ]

        message = (
            f"🚗 Nuovo passaggio per {ride['destination_city']}!\n"
            f"{ride['departure_city']} ({ride['departure_province']}) ➔ {ride['destination_city']} ({ride['destination_province']})\n"
            f"📅 {DAYS_IT[weekday]} {when:%d/%m/%Y} alle {when:%H:%M}\n"
            f"💺 {ride['available_seats']} posti · 💳 {ride['payment_method']}\n\n"
            "Apri UniCarShare per i dettagli e per contattare il conducente."
        )

        for u in recipients[:MAX_NOTIFY_PER_RIDE]:
            if send_telegram_message(u.telegram_id, message) == 403:
                # Il bot non può scrivere a questo utente: spegniamo gli avvisi, li riattiva dal profilo.
                u.notify_outbound_days = ""
                u.notify_return_days = ""
                db.commit()
    except Exception as e:
        print(f"[ERRORE NOTIFICHE] {type(e).__name__}")
    finally:
        db.close()


# --------------------------------------------------------------------------
# ROUTE
# --------------------------------------------------------------------------
@app.api_route("/", methods=["GET", "HEAD"])
def read_root():
    return FileResponse("static/index.html")


@app.api_route("/healthz", methods=["GET", "HEAD"])
def health_check():
    return {"status": "ok"}


@app.api_route("/keepalive", methods=["GET", "HEAD"])
def keepalive(db: Session = Depends(database.get_db)):
    """Tocca davvero il database (SELECT 1): chiamato ogni giorno da GitHub Actions evita la pausa di Supabase."""
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        raise HTTPException(status_code=503, detail="db non raggiungibile")
    return {"status": "ok"}


def _ride_payload(r: models.Ride) -> dict:
    return {
        "id": r.id,
        "departure_city": r.departure_city,
        "departure_province": r.departure_province,
        "destination_city": r.destination_city,
        "destination_province": r.destination_province,
        "departure_time": r.departure_time.strftime("%d/%m/%Y alle %H:%M"),
        "available_seats": r.available_seats,
        "payment_method": r.payment_method or "Contanti",
    }


def _own_ride(db: Session, user: models.User, ride_id: int) -> models.Ride:
    """Passaggio dell'utente loggato. Se non esiste O non è suo: stesso 404 (non si rivela l'esistenza)."""
    ride = db.query(models.Ride).filter(models.Ride.id == ride_id, models.Ride.driver_id == user.id).first()
    if not ride:
        raise HTTPException(status_code=404, detail="Passaggio non trovato.")
    return ride


@app.get("/api/me")
def me(identity: dict = Depends(tg_identity), db: Session = Depends(database.get_db)):
    user = db.query(models.User).filter(models.User.telegram_id == identity["id"]).first()
    if not user:
        return {"registered": False}
    return {
        "registered": True,
        "verified": bool(user.is_verified),
        "full_name": user.full_name,
        "email": user.university_email,
        "university": user.university,
        "home_city": user.home_city or "",
        "study_city": user.study_city or "",
        "preferred_payment": user.preferred_payment or "Contanti",
        "notify_outbound_days": days_to_list(user.notify_outbound_days),
        "notify_return_days": days_to_list(user.notify_return_days),
    }


@app.post("/api/register")
def register_user(
    data: RegisterIn,
    identity: dict = Depends(tg_identity),
    db: Session = Depends(database.get_db),
):
    now = utcnow()
    email, university, name = normalize_email(data.email)   # già validata dal modello: qui si ricavano i dati
    user = db.query(models.User).filter(models.User.telegram_id == identity["id"]).first()

    if user and user.is_verified:
        raise HTTPException(status_code=409, detail="Sei già registrato.")

    # Anti-spam: un solo invio di codice al minuto per utente, max 3/ora verso la stessa casella.
    if user and user.otp_sent_at and now - user.otp_sent_at < OTP_RESEND_COOLDOWN:
        raise HTTPException(status_code=429, detail="Attendi un minuto prima di richiedere un nuovo codice.")
    rate_limit(f"reg-email:{email}", *REGISTER_EMAIL_LIMIT)

    # Email già usata da un altro account?
    other = db.query(models.User).filter(
        models.User.university_email == email,
        models.User.telegram_id != identity["id"],
    ).first()
    if other:
        if other.is_verified:
            raise HTTPException(status_code=409, detail="Questa email è già associata a un altro account.")
        db.delete(other)  # prenotazione mai verificata: la liberiamo (evita il "squatting" dell'email altrui)
        db.flush()

    otp_code = f"{secrets.randbelow(900000) + 100000}"  # CSPRNG, 6 cifre
    values = dict(
        full_name=name,
        university=university,
        university_email=email,
        telegram_username=identity["username"],
        otp_code=otp_hash(identity["id"], otp_code),
        otp_expires_at=now + OTP_TTL,
        otp_sent_at=now,
        otp_attempts=0,
        is_verified=False,
    )
    if user:
        for k, v in values.items():
            setattr(user, k, v)
    else:
        db.add(models.User(telegram_id=identity["id"], **values))

    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Registrazione non riuscita: email già in uso.")

    if not send_email_otp(email, otp_code):
        raise HTTPException(status_code=503, detail="Impossibile inviare l'email di verifica. Riprova più tardi.")
    return {"message": "Codice inviato alla tua email universitaria!"}


@app.post("/api/verify-otp")
def verify_otp(
    data: OtpIn,
    identity: dict = Depends(tg_identity),
    db: Session = Depends(database.get_db),
):
    user = db.query(models.User).filter(models.User.telegram_id == identity["id"]).first()
    if not user:
        raise HTTPException(status_code=404, detail="Utente non trovato.")

    # Incremento ATOMICO del contatore tentativi: regge anche richieste parallele.
    updated = db.query(models.User).filter(
        models.User.id == user.id,
        models.User.otp_attempts < OTP_MAX_ATTEMPTS,
    ).update({models.User.otp_attempts: models.User.otp_attempts + 1}, synchronize_session=False)
    db.commit()
    if not updated:
        raise HTTPException(status_code=429, detail="Troppi tentativi. Richiedi un nuovo codice.")

    db.refresh(user)
    if not user.otp_code or not user.otp_expires_at:
        raise HTTPException(status_code=400, detail="Nessun codice attivo: richiedine uno nuovo.")
    if utcnow() > user.otp_expires_at:
        raise HTTPException(status_code=400, detail="Codice OTP scaduto.")
    if not hmac.compare_digest(user.otp_code.encode(), otp_hash(user.telegram_id, data.otp).encode()):
        raise HTTPException(status_code=400, detail="Codice OTP errato.")

    user.is_verified = True
    user.otp_code = None
    user.otp_expires_at = None
    user.otp_attempts = 0
    db.commit()
    return {"success": True, "message": "Account verificato con successo!"}


@app.post("/api/update-profile")
def update_profile(
    data: ProfileIn,
    user: models.User = Depends(get_verified_user),
    db: Session = Depends(database.get_db),
):
    user.home_city = data.home_city
    user.study_city = data.study_city
    user.preferred_payment = ", ".join(data.payment_methods)
    user.notify_outbound_days = ",".join(str(d) for d in data.notify_outbound_days)
    user.notify_return_days = ",".join(str(d) for d in data.notify_return_days)
    db.commit()
    return {"success": True, "message": "Profilo aggiornato con successo!"}


@app.post("/api/delete-account")
def delete_account(
    data: DeleteAccountIn,
    user: models.User = Depends(get_verified_user),
    db: Session = Depends(database.get_db),
):
    """Cancella l'account e tutti i dati collegati (passaggi e segnalazioni che lo riguardano)."""
    uid = user.id
    db.query(models.Ride).filter(models.Ride.driver_id == uid).delete(synchronize_session=False)
    db.query(models.Report).filter(
        or_(models.Report.reporter_id == uid, models.Report.reported_id == uid)
    ).delete(synchronize_session=False)
    db.query(models.User).filter(models.User.id == uid).delete(synchronize_session=False)
    db.commit()
    return {"success": True, "message": "Account eliminato."}


@app.post("/api/create-ride")
def create_ride(
    data: RideIn,
    background: BackgroundTasks,
    user: models.User = Depends(get_verified_user),
    db: Session = Depends(database.get_db),
):
    driver_id = user.id
    active = db.query(func.count(models.Ride.id)).filter(
        models.Ride.driver_id == user.id,
        models.Ride.departure_time >= now_rome(),
    ).scalar()
    if active >= MAX_ACTIVE_RIDES_PER_USER:
        raise HTTPException(status_code=429, detail="Hai raggiunto il limite di passaggi attivi.")

    db.add(models.Ride(
        driver_id=user.id,
        departure_city=data.departure_city,
        departure_province=data.departure_province,
        destination_city=data.destination_city,
        destination_province=data.destination_province,
        departure_time=data.departure_time,
        available_seats=data.available_seats,
        payment_method=", ".join(data.payment_methods),
    ))
    db.commit()

    # Avvisi dal bot, dopo aver risposto all'autista (non lo fanno aspettare).
    background.add_task(notify_new_ride, {
        "departure_city": data.departure_city,
        "departure_province": data.departure_province,
        "destination_city": data.destination_city,
        "destination_province": data.destination_province,
        "departure_time": data.departure_time,
        "available_seats": data.available_seats,
        "payment_method": ", ".join(data.payment_methods),
    }, driver_id)
    return {"success": True, "message": "Passaggio pubblicato con successo!"}


@app.get("/api/my-rides")
def my_rides(user: models.User = Depends(get_verified_user), db: Session = Depends(database.get_db)):
    rows = (
        db.query(models.Ride)
        .filter(models.Ride.driver_id == user.id, models.Ride.departure_time >= now_rome())
        .order_by(models.Ride.departure_time)
        .limit(MAX_ACTIVE_RIDES_PER_USER * 3)
        .all()
    )
    out = []
    for r in rows:
        d = _ride_payload(r)
        d["is_full"] = bool(r.is_full)
        d["departure_iso"] = r.departure_time.strftime("%Y-%m-%dT%H:%M")   # per il form di modifica
        d["payment_methods"] = [m.strip() for m in (r.payment_method or "Contanti").split(",") if m.strip()]
        out.append(d)
    return out


@app.put("/api/rides/{ride_id}")
def update_ride(
    ride_id: int,
    data: RideIn,
    user: models.User = Depends(get_verified_user),
    db: Session = Depends(database.get_db),
):
    ride = _own_ride(db, user, ride_id)
    ride.departure_city = data.departure_city
    ride.departure_province = data.departure_province
    ride.destination_city = data.destination_city
    ride.destination_province = data.destination_province
    ride.departure_time = data.departure_time
    ride.available_seats = data.available_seats
    ride.payment_method = ", ".join(data.payment_methods)
    db.commit()
    return {"success": True, "message": "Passaggio aggiornato!"}


@app.delete("/api/rides/{ride_id}")
def delete_ride(ride_id: int, user: models.User = Depends(get_verified_user), db: Session = Depends(database.get_db)):
    ride = _own_ride(db, user, ride_id)
    db.delete(ride)
    db.commit()
    return {"success": True, "message": "Passaggio eliminato."}


@app.post("/api/rides/{ride_id}/full")
def set_ride_full(
    ride_id: int,
    data: FullIn,
    user: models.User = Depends(get_verified_user),
    db: Session = Depends(database.get_db),
):
    ride = _own_ride(db, user, ride_id)
    ride.is_full = data.full
    db.commit()
    return {"success": True, "is_full": data.full,
            "message": "Passaggio segnato come pieno." if data.full else "Passaggio di nuovo disponibile."}


@app.get("/api/search-rides")
def search_rides(
    departure_prov: str = Query(pattern=r"^[A-Za-z]{2}$"),
    destination_prov: str = Query(pattern=r"^[A-Za-z]{2}$"),
    user: models.User = Depends(get_verified_user),
    db: Session = Depends(database.get_db),
):
    rate_limit(f"search:{user.id}", *SEARCH_LIMIT)
    # Confronto di uguaglianza su valori validati (niente LIKE con wildcard % _ controllate dall'utente).
    rows = (
        db.query(models.Ride, models.User)
        .join(models.User, models.User.id == models.Ride.driver_id)
        .filter(
            models.Ride.departure_province == departure_prov.upper(),
            models.Ride.destination_province == destination_prov.upper(),
            models.Ride.departure_time >= now_rome(),
            models.Ride.is_full == False,  # noqa: E712
        )
        .order_by(models.Ride.departure_time)
        .limit(MAX_RESULTS)
        .all()
    )

    results = []
    for r, driver in rows:
        tg_user = driver.telegram_username
        d = _ride_payload(r)
        d.update({
            "driver_name": display_name(driver.full_name),
            "driver_university": driver.university,
            "driver_telegram": tg_user if tg_user and TG_USERNAME_RE.match(tg_user) else None,
            "is_mine": driver.id == user.id,
        })
        results.append(d)
    return results


def notify_admin_report(text_msg: str):
    if ADMIN_TELEGRAM_ID:
        try:
            send_telegram_message(ADMIN_TELEGRAM_ID, text_msg)
        except Exception as e:
            print(f"[ERRORE NOTIFICA ADMIN] {type(e).__name__}")


@app.post("/api/report")
def report_user(
    data: ReportIn,
    background: BackgroundTasks,
    user: models.User = Depends(get_verified_user),
    db: Session = Depends(database.get_db),
):
    """Segnala il conducente di un passaggio (l'app non sa chi sale: si parte dal passaggio che hai visto)."""
    ride = db.query(models.Ride).filter(models.Ride.id == data.ride_id).first()
    if not ride:
        raise HTTPException(status_code=404, detail="Passaggio non trovato.")
    if ride.driver_id == user.id:
        raise HTTPException(status_code=400, detail="Non puoi segnalare te stesso.")

    since = utcnow() - datetime.timedelta(hours=24)
    recent = db.query(func.count(models.Report.id)).filter(
        models.Report.reporter_id == user.id, models.Report.created_at >= since).scalar()
    if recent >= MAX_REPORTS_PER_DAY:
        raise HTTPException(status_code=429, detail="Hai raggiunto il limite di segnalazioni giornaliere.")

    reported = db.query(models.User).filter(models.User.id == ride.driver_id).first()
    if not reported:
        raise HTTPException(status_code=404, detail="Passaggio non trovato.")
    dup = db.query(models.Report).filter(
        models.Report.reporter_id == user.id, models.Report.reported_id == reported.id).first()
    if dup:
        raise HTTPException(status_code=409, detail="Hai già segnalato questo utente.")

    db.add(models.Report(reporter_id=user.id, reported_id=reported.id, ride_id=ride.id,
                         reason=data.reason, note=data.note))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Hai già segnalato questo utente.")

    total = db.query(func.count(models.Report.id)).filter(models.Report.reported_id == reported.id).scalar()
    background.add_task(notify_admin_report, (
        f"⚠️ Nuova segnalazione\nUtente: {reported.full_name} · {reported.university_email}"
        f" · @{reported.telegram_username or '-'}\nMotivo: {data.reason}\nNota: {data.note or '-'}\n"
        f"Segnalazioni totali su di lui: {total}"
    ))
    return {"success": True, "message": "Segnalazione inviata. Grazie!"}
