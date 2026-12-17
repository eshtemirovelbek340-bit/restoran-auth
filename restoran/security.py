"""Parol xeshlash, parol siyosati, CSRF, audit, xavfsiz redirect, brute-force."""
import hashlib
import hmac
import secrets
from datetime import timedelta
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from flask import abort, current_app, g, request

from .db import get_db, now_iso, utcnow

# ---------------------------------------------------------------------------
# A2: Argon2id (argon2-cffi default turi = Argon2id). Salt avtomatik, har xesh uchun alohida.
# ---------------------------------------------------------------------------
_ph = PasswordHasher(time_cost=3, memory_cost=64 * 1024, parallelism=2, hash_len=32, salt_len=16)


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(stored_hash: str | None, password: str) -> bool:
    if not stored_hash:
        # Vaqt bo'yicha farqni kamaytirish uchun soxta tekshiruv (user enumeration'ga qarshi)
        try:
            _ph.verify(_DUMMY_HASH, password)
        except VerificationError:
            pass
        return False
    try:
        return _ph.verify(stored_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


_DUMMY_HASH = _ph.hash(secrets.token_hex(16))


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


# ---------------------------------------------------------------------------
# A3: parol siyosati
# ---------------------------------------------------------------------------
MIN_PASSWORD_LENGTH = 10


@lru_cache(maxsize=1)
def _common_passwords() -> frozenset:
    path = Path(__file__).with_name("common_passwords.txt")
    return frozenset(
        line.strip().lower() for line in path.read_text(encoding="utf-8").splitlines() if line.strip()
    )


def password_policy_errors(password: str, email: str = "") -> list[str]:
    errors = []
    if len(password) < MIN_PASSWORD_LENGTH:
        errors.append(f"Parol kamida {MIN_PASSWORD_LENGTH} belgidan iborat bo'lishi kerak.")
    if len(password) > 128:
        errors.append("Parol 128 belgidan oshmasligi kerak.")
    if password.lower() in _common_passwords():
        errors.append("Bu parol keng tarqalgan parollar ro'yxatida bor. Boshqasini tanlang.")
    local = email.split("@")[0].lower()
    if local and len(local) >= 4 and local in password.lower():
        errors.append("Parolda email nomi bo'lmasligi kerak.")
    if len(set(password)) < 4:
        errors.append("Parol juda bir xil belgilardan iborat.")
    return errors


# ---------------------------------------------------------------------------
# CSRF (sinxronizator token, sessiyaga bog'langan)
# ---------------------------------------------------------------------------
def csrf_token() -> str:
    sess = g.session
    tok = sess.data.get("csrf")
    if not tok:
        tok = secrets.token_urlsafe(32)
        sess.data["csrf"] = tok
        sess.modified = True
    return tok


def check_csrf():
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return
    sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", "")
    expected = g.session.data.get("csrf", "")
    if not expected or not hmac.compare_digest(sent, expected):
        audit("csrf_rejected", resource=request.path, result="denied")
        abort(400, description="CSRF token noto'g'ri yoki yo'q.")


# ---------------------------------------------------------------------------
# T10: open redirect'ga qarshi - faqat ichki nisbiy yo'llar
# ---------------------------------------------------------------------------
def safe_next(target: str | None, default: str = "/") -> str:
    if not target:
        return default
    target = target.strip().replace("\\", "/")
    parts = urlsplit(target)
    if parts.scheme or parts.netloc or not target.startswith("/") or target.startswith("//"):
        return default
    return target


# ---------------------------------------------------------------------------
# D1/D2: audit jurnali (parol, token, maxfiy kalit YOZILMAYDI)
# ---------------------------------------------------------------------------
_FORBIDDEN_KEYS = ("password", "token", "secret", "pin", "code", "otp")


def client_ip() -> str:
    # X-Forwarded-For ga to'g'ridan-to'g'ri ishonilmaydi. Hostingda ProxyFix (TRUST_PROXY=1)
    # faqat oxirgi proxy qo'shgan manzilni remote_addr ga yozadi.
    return request.remote_addr or "-"


def audit(action: str, resource: str | None = None, result: str = "success",
          details: str | None = None, user_id=None, email=None):
    if details:
        low = details.lower()
        for k in _FORBIDDEN_KEYS:
            if f"{k}=" in low:
                details = "[redacted]"
                break
    user = getattr(g, "user", None)
    if user_id is None and user is not None:
        user_id = user["id"]
    if email is None and user is not None:
        email = user["email"]
    db = get_db()
    db.execute(
        "INSERT INTO audit_log(ts, user_id, email, ip, action, resource, result, details) "
        "VALUES (?,?,?,?,?,?,?,?)",
        (now_iso(), user_id, email, client_ip(), action, resource, result, details),
    )
    db.commit()


# ---------------------------------------------------------------------------
# A8: brute-force himoyasi (akkaunt bo'yicha + IP bo'yicha)
# ---------------------------------------------------------------------------
MAX_FAILED = 5
LOCK_MINUTES = 15
IP_MAX_FAILED = 20
IP_WINDOW_MINUTES = 15


def _parse(ts: str | None):
    from datetime import datetime
    return datetime.fromisoformat(ts) if ts else None


def account_locked(user) -> bool:
    lu = _parse(user["locked_until"])
    return bool(lu and lu > utcnow())


def register_failed_login(user):
    db = get_db()
    failed = user["failed_logins"] + 1
    locked_until = None
    if failed >= MAX_FAILED:
        locked_until = (utcnow() + timedelta(minutes=LOCK_MINUTES)).isoformat(timespec="seconds")
        failed = 0
        audit("account_locked", resource=f"user:{user['id']}", result="failure",
              user_id=user["id"], email=user["email"])
    db.execute("UPDATE users SET failed_logins=?, locked_until=? WHERE id=?",
               (failed, locked_until, user["id"]))
    db.commit()


def reset_failed_login(user_id: int):
    db = get_db()
    db.execute("UPDATE users SET failed_logins=0, locked_until=NULL WHERE id=?", (user_id,))
    db.commit()


def ip_blocked(ip: str) -> bool:
    row = get_db().execute("SELECT * FROM login_attempts_ip WHERE ip=?", (ip,)).fetchone()
    if not row:
        return False
    if _parse(row["window_start"]) + timedelta(minutes=IP_WINDOW_MINUTES) < utcnow():
        return False
    return row["failures"] >= IP_MAX_FAILED


def register_ip_failure(ip: str):
    db = get_db()
    row = db.execute("SELECT * FROM login_attempts_ip WHERE ip=?", (ip,)).fetchone()
    if not row or _parse(row["window_start"]) + timedelta(minutes=IP_WINDOW_MINUTES) < utcnow():
        db.execute("INSERT OR REPLACE INTO login_attempts_ip(ip, failures, window_start) VALUES (?,?,?)",
                   (ip, 1, now_iso()))
    else:
        db.execute("UPDATE login_attempts_ip SET failures=failures+1 WHERE ip=?", (ip,))
    db.commit()


def constant_delay():
    """Muvaffaqiyatsiz urinishdan keyin kichik kechikish (brute-force tezligini pasaytiradi)."""
    import time
    if not current_app.config.get("TESTING"):
        time.sleep(0.5)
