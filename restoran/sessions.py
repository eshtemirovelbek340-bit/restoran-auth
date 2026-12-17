"""Server tomonidagi sessiyalar (B1-B4).

* Cookie'da faqat tasodifiy 256-bitli ID bo'ladi; bazada uning SHA-256 xeshi saqlanadi
  (baza sizib chiqsa ham faol cookie'larni tiklab bo'lmaydi).
* Cookie: HttpOnly, Secure, SameSite=Lax (B1).
* Kirishdan keyin ID yangilanadi - session fixation'ga qarshi (B2).
* Harakatsizlik va absolyut muddat (B3).
* Logout serverdagi yozuvni o'chiradi; "barcha qurilmalardan chiqish" (B4).
"""
import json
import secrets
from datetime import datetime, timedelta

from flask import current_app, g, request

from .db import get_db, now_iso, utcnow
from .security import sha256_hex

COOKIE_NAME = "sid"


class ServerSession:
    def __init__(self, raw_id=None, user_id=None, data=None, created_at=None, last_seen=None):
        self.raw_id = raw_id
        self.user_id = user_id
        self.data = data or {}
        self.created_at = created_at
        self.last_seen = last_seen
        self.modified = False
        self.is_new = raw_id is None
        self.stale_cookie = False

    @property
    def id_hash(self):
        return sha256_hex(self.raw_id) if self.raw_id else None

    # -- yordamchilar --------------------------------------------------------
    def get(self, key, default=None):
        return self.data.get(key, default)

    def set(self, key, value):
        self.data[key] = value
        self.modified = True

    def pop(self, key, default=None):
        self.modified = True
        return self.data.pop(key, default)


def _expired(row) -> str | None:
    cfg = current_app.config
    now = utcnow()
    if datetime.fromisoformat(row["last_seen"]) + timedelta(minutes=cfg["SESSION_IDLE_MINUTES"]) < now:
        return "idle"
    if datetime.fromisoformat(row["created_at"]) + timedelta(minutes=cfg["SESSION_ABSOLUTE_MINUTES"]) < now:
        return "absolute"
    return None


def load_session():
    raw = request.cookies.get(COOKIE_NAME)
    g.session_expired = None
    if raw and len(raw) < 200:
        db = get_db()
        row = db.execute("SELECT * FROM sessions WHERE id_hash=?", (sha256_hex(raw),)).fetchone()
        if row:
            reason = _expired(row)
            if reason:
                db.execute("DELETE FROM sessions WHERE id_hash=?", (row["id_hash"],))
                db.commit()
                if row["user_id"]:
                    g.session_expired = (reason, row["user_id"])
            else:
                g.session = ServerSession(raw, row["user_id"], json.loads(row["data"]),
                                          row["created_at"], row["last_seen"])
                return
    g.session = ServerSession()
    # Eski/yaroqsiz cookie keldi -> javobda o'chiriladi
    g.session.stale_cookie = bool(raw)


def save_session(response):
    sess: ServerSession = getattr(g, "session", None)
    if sess is None:
        return response
    cfg = current_app.config
    db = get_db()
    now = now_iso()
    if sess.is_new:
        if not sess.modified and sess.user_id is None:
            if getattr(sess, "stale_cookie", False):
                response.delete_cookie(COOKIE_NAME, path="/", secure=cfg["SESSION_COOKIE_SECURE"],
                                       httponly=True, samesite="Lax")
            return response          # bo'sh anonim sessiya bazaga yozilmaydi
        sess.raw_id = secrets.token_urlsafe(32)
        sess.created_at = now
        db.execute(
            "INSERT INTO sessions(id_hash, user_id, data, created_at, last_seen, ip, user_agent) "
            "VALUES (?,?,?,?,?,?,?)",
            (sess.id_hash, sess.user_id, json.dumps(sess.data), now, now,
             request.remote_addr, (request.user_agent.string or "")[:200]),
        )
        db.commit()
        response.set_cookie(
            COOKIE_NAME, sess.raw_id, path="/",
            httponly=True,                              # JS o'qiy olmaydi (XSS orqali o'g'irlash)
            secure=cfg["SESSION_COOKIE_SECURE"],        # faqat HTTPS (localhost istisno)
            samesite="Lax",                             # saytlararo POST'da yuborilmaydi (CSRF)
        )
    else:
        db.execute("UPDATE sessions SET data=?, last_seen=? WHERE id_hash=?",
                   (json.dumps(sess.data), now, sess.id_hash))
        db.commit()
    return response


def rotate_session(user_id: int | None, keep: tuple = ()):
    """B2: eski sessiyani o'chirib, yangi ID bilan yangisini boshlaydi."""
    old: ServerSession = g.session
    if old.raw_id:
        db = get_db()
        db.execute("DELETE FROM sessions WHERE id_hash=?", (old.id_hash,))
        db.commit()
    new = ServerSession(user_id=user_id, data={k: old.data[k] for k in keep if k in old.data})
    new.modified = True
    g.session = new
    return new


def destroy_session():
    """Serverdagi yozuvni o'chiradi. Javobda cookie o'chiriladi (yoki flash uchun
    yangi anonim sessiya beriladi - eski ID baribir yaroqsiz)."""
    sess: ServerSession = g.session
    if sess.raw_id:
        db = get_db()
        db.execute("DELETE FROM sessions WHERE id_hash=?", (sess.id_hash,))
        db.commit()
    new = ServerSession()
    new.stale_cookie = True
    g.session = new


def destroy_all_user_sessions(user_id: int) -> int:
    db = get_db()
    cur = db.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
    db.commit()
    return cur.rowcount
