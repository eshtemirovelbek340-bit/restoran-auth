"""Email yuborish. SMTP sozlanmagan bo'lsa (dev) xat instance/mail_outbox.log ga yoziladi.

Eslatma: bu "pochta qutisi" simulyatsiyasi, audit jurnali EMAS - audit jurnaliga token yozilmaydi.
"""
import os
import smtplib
from email.message import EmailMessage

from flask import current_app

from .db import now_iso


def send_mail(to: str, subject: str, body: str):
    cfg = current_app.config
    if cfg.get("SMTP_HOST"):
        msg = EmailMessage()
        msg["From"] = cfg["MAIL_FROM"]
        msg["To"] = to
        msg["Subject"] = subject
        msg.set_content(body)
        with smtplib.SMTP(cfg["SMTP_HOST"], int(cfg.get("SMTP_PORT", 587)), timeout=10) as s:
            s.starttls()
            if cfg.get("SMTP_USER"):
                s.login(cfg["SMTP_USER"], cfg["SMTP_PASSWORD"])
            s.send_message(msg)
        return
    os.makedirs(current_app.instance_path, exist_ok=True)
    path = os.path.join(current_app.instance_path, "mail_outbox.log")
    with open(path, "a", encoding="utf-8") as f:
        f.write(f"===== {now_iso()} =====\nTo: {to}\nSubject: {subject}\n\n{body}\n\n")
    current_app.logger.info("Dev pochta: xat %s ga yozildi (instance/mail_outbox.log)", to)
