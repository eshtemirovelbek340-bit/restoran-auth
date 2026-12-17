"""A9: TOTP (RFC 6238, Google Authenticator) va zaxira kodlar."""
import base64
import io
import secrets
import time

import pyotp
import qrcode

from .db import get_db, now_iso
from .security import hash_password, verify_password

ISSUER = "Restoran Buyurtma Tizimi"
BACKUP_CODE_COUNT = 10


def new_secret() -> str:
    return pyotp.random_base32()


def provisioning_qr_data_uri(secret: str, email: str) -> str:
    uri = pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=ISSUER)
    img = qrcode.make(uri)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()


def check_code(secret: str, code: str, last_step: int | None = None) -> int | None:
    """Kod to'g'ri bo'lsa ishlatilgan vaqt qadamini qaytaradi, aks holda None.
    ±1 qadam (30 s) soat farqiga ruxsat; avval ishlatilgan qadam qayta qabul qilinmaydi (replay)."""
    code = (code or "").strip().replace(" ", "")
    if not (code.isdigit() and len(code) == 6):
        return None
    totp = pyotp.TOTP(secret)
    now_step = int(time.time()) // 30
    for step in (now_step - 1, now_step, now_step + 1):
        if secrets.compare_digest(totp.at(step * 30), code):
            if last_step is not None and step <= last_step:
                return None
            return step
    return None


def verify_user_totp(user, code: str) -> bool:
    if not user["totp_secret"]:
        return False
    step = check_code(user["totp_secret"], code, user["totp_last_step"])
    if step is None:
        return False
    # Atomar "tekshir-va-belgila": bir xil kod bilan parallel ikki so'rovdan faqat bittasi o'tadi
    db = get_db()
    cur = db.execute("UPDATE users SET totp_last_step=? WHERE id=? "
                     "AND (totp_last_step IS NULL OR totp_last_step < ?)", (step, user["id"], step))
    db.commit()
    return cur.rowcount == 1


def generate_backup_codes(user_id: int) -> list[str]:
    db = get_db()
    db.execute("DELETE FROM backup_codes WHERE user_id=?", (user_id,))
    codes = []
    for _ in range(BACKUP_CODE_COUNT):
        raw = secrets.token_hex(5)  # 10 hex belgi
        code = f"{raw[:5]}-{raw[5:]}"
        codes.append(code)
        db.execute("INSERT INTO backup_codes(user_id, code_hash) VALUES (?,?)",
                   (user_id, hash_password(code)))
    db.commit()
    return codes


def normalize_backup_code(code: str) -> str | None:
    """'AB12C-D34EF', 'ab12cd34ef', 'ab12c d34ef' -> 'ab12c-d34ef'; boshqa ko'rinish -> None."""
    raw = "".join(ch for ch in (code or "").lower() if ch not in " -")
    if len(raw) != 10 or any(ch not in "0123456789abcdef" for ch in raw):
        return None
    return f"{raw[:5]}-{raw[5:]}"


def use_backup_code(user_id: int, code: str) -> bool:
    code = normalize_backup_code(code)
    if code is None:
        return False
    db = get_db()
    for row in db.execute("SELECT id, code_hash FROM backup_codes WHERE user_id=? AND used_at IS NULL",
                          (user_id,)).fetchall():
        if verify_password(row["code_hash"], code):
            cur = db.execute("UPDATE backup_codes SET used_at=? WHERE id=? AND used_at IS NULL",
                             (now_iso(), row["id"]))      # atomar: kod faqat bir marta
            db.commit()
            return cur.rowcount == 1
    return False


def remaining_backup_codes(user_id: int) -> int:
    return get_db().execute(
        "SELECT COUNT(*) c FROM backup_codes WHERE user_id=? AND used_at IS NULL", (user_id,)
    ).fetchone()["c"]
