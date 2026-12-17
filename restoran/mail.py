"""Email yuborish. SMTP sozlanmagan bo'lsa (dev) xat instance/mail_outbox.log ga yoziladi.

Eslatma: bu "pochta qutisi" simulyatsiyasi, audit jurnali EMAS - audit jurnaliga token yozilmaydi.

SMTP orqali yuborish fon oqimida bajariladi:
  * javob vaqti xat yuborilgan-yuborilmaganiga bog'liq bo'lmaydi (email mavjudligi vaqt orqali sizmaydi);
  * SMTP xatosi foydalanuvchiga 500 bo'lib chiqmaydi - u ushlanadi, logga va audit jurnaliga yoziladi.
MAIL_SYNC=True (testlarda) bo'lsa, xat shu so'rov ichida yuboriladi.

Yuborish yo'li (birinchi sozlangani):
  1. BREVO_API_KEY  - Brevo HTTPS API (443-port). Render bepul tarifi SMTP portlarini (25/465/587)
                      bloklagani uchun saytda shu yo'l ishlatiladi.
  2. SMTP_HOST      - oddiy SMTP (masalan, lokal kompyuterda Gmail).
  3. hech biri      - instance/mail_outbox.log (dev rejim).
"""
import os
import smtplib
import threading
from email.message import EmailMessage
from email.utils import parseaddr

import requests

from flask import current_app, request

from .db import get_db, now_iso


def _record_failure(app, meta: dict, error: Exception):
    # Faqat xato turi yoziladi: xat matni (unda token bor) va SMTP paroli hech qachon yozilmaydi.
    app.logger.warning("Xat yuborilmadi (%s): %s", meta.get("resource"), type(error).__name__)
    try:
        with app.app_context():
            db = get_db()
            db.execute(
                "INSERT INTO audit_log(ts, user_id, email, ip, action, resource, result, details) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (now_iso(), meta.get("user_id"), meta.get("email"), meta.get("ip"), "mail_send",
                 meta.get("resource"), "failure", f"error:{type(error).__name__}"),
            )
            db.commit()
    except Exception:                                   # audit ham ishlamasa - faqat log
        app.logger.exception("Xat xatosini auditga yozib bo'lmadi")


def _smtp_send(app, msg: EmailMessage, meta: dict):
    cfg = app.config
    try:
        with smtplib.SMTP(cfg["SMTP_HOST"], int(cfg.get("SMTP_PORT", 587)), timeout=10) as s:
            s.starttls()
            if cfg.get("SMTP_USER"):
                s.login(cfg["SMTP_USER"], cfg["SMTP_PASSWORD"])
            s.send_message(msg)
    except (smtplib.SMTPException, OSError) as e:       # ulanish, autentifikatsiya, TLS, timeout
        _record_failure(app, meta, e)


BREVO_URL = "https://api.brevo.com/v3/smtp/email"


class MailApiError(Exception):
    """Brevo API xato holat kodi qaytardi."""


def _brevo_send(app, payload: dict, meta: dict):
    try:
        r = requests.post(BREVO_URL, json=payload, timeout=10,
                          headers={"api-key": app.config["BREVO_API_KEY"], "accept": "application/json"})
        if r.status_code >= 300:
            # Javob matni logga yozilmaydi (unda so'rov tafsilotlari bo'lishi mumkin) - faqat holat kodi
            raise MailApiError(f"HTTP {r.status_code}")
    except (requests.RequestException, MailApiError) as e:
        _record_failure(app, meta, e)


def _dispatch(target, args):
    if current_app.config.get("MAIL_SYNC"):
        target(*args)
    else:
        threading.Thread(target=target, args=args, daemon=True).start()


def send_mail(to: str, subject: str, body: str, user_id=None, resource: str | None = None):
    cfg = current_app.config
    meta = {"user_id": user_id, "email": to, "resource": resource,
            "ip": request.remote_addr if request else None}
    if cfg.get("BREVO_API_KEY"):
        name, addr = parseaddr(cfg["MAIL_FROM"])
        payload = {"sender": {"name": name or "Restoran buyurtma tizimi", "email": addr},
                   "to": [{"email": to}], "subject": subject, "textContent": body}
        _dispatch(_brevo_send, (current_app._get_current_object(), payload, meta))
        return
    if cfg.get("SMTP_HOST"):
        msg = EmailMessage()
        msg["From"] = cfg["MAIL_FROM"]
        msg["To"] = to
        msg["Subject"] = subject
        msg.set_content(body)
        _dispatch(_smtp_send, (current_app._get_current_object(), msg, meta))
        return
    os.makedirs(current_app.instance_path, exist_ok=True)
    path = os.path.join(current_app.instance_path, "mail_outbox.log")
    with open(path, "a", encoding="utf-8") as f:
        f.write(f"===== {now_iso()} =====\nTo: {to}\nSubject: {subject}\n\n{body}\n\n")
    current_app.logger.info("Dev pochta: xat %s ga yozildi (instance/mail_outbox.log)", to)
