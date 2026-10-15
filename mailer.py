import os
import smtplib
from email.message import EmailMessage

SMTP_SERVER = os.getenv("SMTP_SERVER", "smtp.gmail.com")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_USER = os.getenv("SMTP_USER")      # Es: la tua mail
SMTP_PASS = os.getenv("SMTP_PASS")      # Password per le app di Google

def send_otp_email(to_email: str, otp_code: str):
    if not SMTP_USER or not SMTP_PASS:
        # Se non hai ancora configurato l'SMTP, lo stampa nei log di Render
        print(f"[OTP DEBUG] Codice per {to_email}: {otp_code}")
        return True

    msg = EmailMessage()
    msg["Subject"] = "Il tuo codice di accesso UniCarShare"
    msg["From"] = f"UniCarShare <{SMTP_USER}>"
    msg["To"] = to_email
    msg.set_content(
        f"Ciao!\n\nIl tuo codice di verifica monouso è: {otp_code}\n"
        f"Il codice è valido per 10 minuti.\n\nSe non hai richiesto questo codice, ignora questa email."
    )

    with smtplib.SMTP(SMTP_SERVER, SMTP_PORT) as server:
        server.starttls()
        server.login(SMTP_USER, SMTP_PASS)
        server.send_message(msg)
    return True
