"""Autentifikatsiya marshrutlari: A1-A10, B2, B4."""
import secrets
import time
from datetime import timedelta

from flask import (Blueprint, abort, current_app, g, redirect, render_template, request,
                   url_for)

from . import google_oauth, totp
from .flashing import flash
from .authz import login_required, public
from .db import get_db, now_iso, utcnow
from .mail import send_mail
from .security import (account_locked, audit, client_ip, constant_delay, hash_password,
                       ip_blocked, password_policy_errors, register_failed_login,
                       register_ip_failure, reset_failed_login, safe_next, sha256_hex,
                       verify_password)
from .sessions import destroy_all_user_sessions, destroy_session, rotate_session

bp = Blueprint("auth", __name__)

PENDING_TTL = 300          # 2FA / akkaunt bog'lash kutish muddati (s)
OAUTH_TTL = 600            # Google'dan qaytish muddati (s)
RESET_TOKEN_MINUTES = 15   # A10


def _user_by_email(email):
    return get_db().execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()


def _user_by_id(uid):
    return get_db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()


# ---------------------------------------------------------------------------
# Kirishni yakunlash (2FA bo'lsa - avval TOTP)
# ---------------------------------------------------------------------------
def _begin_login(user, method: str, next_url: str):
    if user["totp_secret"]:
        # 1-faktor o'tdi, sessiya hali autentifikatsiyalanmagan. ID baribir yangilanadi.
        sess = rotate_session(None)
        sess.set("pending_2fa", {"uid": user["id"], "method": method, "ts": time.time(),
                                 "next": next_url})
        return redirect(url_for("auth.login_2fa"))
    return _complete_login(user, method, next_url)


def _complete_login(user, method: str, next_url: str):
    sess = rotate_session(user["id"])     # B2: session fixation'ga qarshi yangi ID
    sess.set("auth_time", time.time())    # qayta autentifikatsiya talab qilinadigan amallar uchun
    reset_failed_login(user["id"])
    g.user = user
    audit("login", resource=f"user:{user['id']}", details=f"method={method}".replace("=", ":"))
    flash(f"Xush kelibsiz, {user['full_name']}!", "success")
    return redirect(safe_next(next_url, url_for("orders.dashboard")))


# ---------------------------------------------------------------------------
# A1, A3: ro'yxatdan o'tish
# ---------------------------------------------------------------------------
@bp.route("/register", methods=["GET", "POST"])
@public
def register():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        full_name = request.form.get("full_name", "").strip()[:100]
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")
        errors = []
        if "@" not in email or len(email) > 254:
            errors.append("Email noto'g'ri.")
        if not full_name:
            errors.append("Ism kiritilishi shart.")
        if password != confirm:
            errors.append("Parollar mos emas.")
        errors += password_policy_errors(password, email)
        if not errors and _user_by_email(email):
            # Enumeration'ni kamaytirish uchun umumiy xabar
            errors.append("Bu email bilan ro'yxatdan o'tib bo'lmaydi. Kirish yoki parolni tiklashdan foydalaning.")
        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("auth/register.html", email=email, full_name=full_name), 400
        db = get_db()
        cur = db.execute(
            "INSERT INTO users(email, full_name, password_hash, created_at) VALUES (?,?,?,?)",
            (email, full_name, hash_password(password), now_iso()))
        # Yangi foydalanuvchi faqat eng kam imtiyozli rol - mijoz (least privilege)
        db.execute("INSERT INTO user_roles(user_id, role_id) SELECT ?, id FROM roles WHERE name='mijoz'",
                   (cur.lastrowid,))
        db.commit()
        audit("register", resource=f"user:{cur.lastrowid}", user_id=cur.lastrowid, email=email)
        flash("Ro'yxatdan o'tdingiz. Endi kiring.", "success")
        return redirect(url_for("auth.login"))
    return render_template("auth/register.html")


# ---------------------------------------------------------------------------
# A1, A8: parol bilan kirish
# ---------------------------------------------------------------------------
@bp.route("/login", methods=["GET", "POST"])
@public
def login():
    next_url = safe_next(request.values.get("next"), "")
    if g.user:
        return redirect(safe_next(next_url, url_for("orders.dashboard")))
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        ip = client_ip()
        generic = "Email yoki parol noto'g'ri."
        if ip_blocked(ip):
            audit("login", resource="ip", result="failure", details="ip-blocked", email=email)
            flash("Bu manzildan juda ko'p urinish. Keyinroq qayta urinib ko'ring.", "error")
            return render_template("auth/login.html", email=email, next=next_url), 429
        user = _user_by_email(email)
        if user and account_locked(user):
            audit("login", resource=f"user:{user['id']}", result="failure", details="locked",
                  user_id=user["id"], email=email)
            flash("Juda ko'p noto'g'ri urinish. Akkaunt 15 daqiqaga vaqtincha bloklangan.", "error")
            return render_template("auth/login.html", email=email, next=next_url), 429
        ok = verify_password(user["password_hash"] if user else None, password)
        if not ok or not user["is_active"]:
            if user:
                register_failed_login(user)
            register_ip_failure(ip)
            audit("login", resource=f"user:{user['id']}" if user else "unknown", result="failure",
                  details="bad-credentials" if ok is False else "inactive",
                  user_id=user["id"] if user else None, email=email)
            constant_delay()
            flash(generic, "error")
            return render_template("auth/login.html", email=email, next=next_url), 401
        return _begin_login(user, "password", next_url)
    return render_template("auth/login.html", next=next_url)


# ---------------------------------------------------------------------------
# A9: ikkinchi faktor
# ---------------------------------------------------------------------------
@bp.route("/login/2fa", methods=["GET", "POST"])
@public
def login_2fa():
    pending = g.session.get("pending_2fa")
    if not pending or time.time() - pending["ts"] > PENDING_TTL:
        g.session.pop("pending_2fa")
        flash("Kirish muddati tugadi. Qaytadan kiring.", "error")
        return redirect(url_for("auth.login"))
    user = _user_by_id(pending["uid"])
    if not user or not user["is_active"]:
        abort(403)
    if request.method == "POST":
        if account_locked(user):
            flash("Akkaunt vaqtincha bloklangan.", "error")
            return render_template("auth/login_2fa.html"), 429
        code = request.form.get("code", "")
        used_backup = False
        ok = totp.verify_user_totp(user, code)
        if not ok and totp.normalize_backup_code(code):    # 10 belgili zaxira kod (chiziqchali yoki chiziqchasiz)
            ok = used_backup = totp.use_backup_code(user["id"], code)
        if not ok:
            register_failed_login(user)
            audit("login_2fa", resource=f"user:{user['id']}", result="failure",
                  user_id=user["id"], email=user["email"])
            constant_delay()
            flash("Kod noto'g'ri.", "error")
            return render_template("auth/login_2fa.html"), 401
        if used_backup:
            audit("backup_code_used", resource=f"user:{user['id']}", user_id=user["id"],
                  email=user["email"])
        g.session.pop("pending_2fa")
        return _complete_login(user, pending["method"] + "+totp", pending.get("next", ""))
    return render_template("auth/login_2fa.html")


# ---------------------------------------------------------------------------
# B4: chiqish
# ---------------------------------------------------------------------------
@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    audit("logout", resource=f"user:{g.user['id']}")
    destroy_session()
    flash("Tizimdan chiqdingiz.", "success")
    return redirect(url_for("auth.login"))


@bp.route("/logout-all", methods=["POST"])
@login_required
def logout_all():
    n = destroy_all_user_sessions(g.user["id"])
    audit("logout_all", resource=f"user:{g.user['id']}", details=f"sessions:{n}")
    destroy_session()
    flash(f"Barcha qurilmalardan chiqildi ({n} ta sessiya).", "success")
    return redirect(url_for("auth.login"))


# ---------------------------------------------------------------------------
# A4-A7: Google orqali kirish
# ---------------------------------------------------------------------------
@bp.route("/auth/google")
@public
def google_start():
    cfg = current_app.config
    if not cfg.get("GOOGLE_CLIENT_ID"):
        flash("Google orqali kirish sozlanmagan (.env da GOOGLE_CLIENT_ID yo'q).", "error")
        return redirect(url_for("auth.login"))
    url, oauth = google_oauth.build_auth_request(cfg["GOOGLE_CLIENT_ID"], cfg["GOOGLE_REDIRECT_URI"])
    oauth["ts"] = time.time()
    oauth["next"] = safe_next(request.args.get("next"), "")
    g.session.set("oauth", oauth)      # state, nonce, code_verifier faqat serverda
    return redirect(url)


@bp.route("/auth/google/callback")
@public
def google_callback():
    cfg = current_app.config
    oauth = g.session.pop("oauth")     # bir martalik: qayta ishlatib bo'lmaydi
    if request.args.get("error"):
        audit("login_google", result="failure", details="google-error")
        flash("Google orqali kirish bekor qilindi.", "error")
        return redirect(url_for("auth.login"))
    # 5-qadam: state tekshiruvi (A6)
    if not oauth or not google_oauth.state_matches(request.args.get("state"), oauth.get("state")):
        audit("login_google", resource="oauth_state", result="denied", details="state-mismatch")
        flash("Kirish rad etildi: state parametri noto'g'ri (CSRF himoyasi).", "error")
        return redirect(url_for("auth.login")), 302
    if time.time() - oauth["ts"] > OAUTH_TTL:
        flash("Kirish muddati tugadi.", "error")
        return redirect(url_for("auth.login"))
    code = request.args.get("code")
    if not code:
        abort(400)
    try:
        tokens = google_oauth.exchange_code(code, oauth["code_verifier"], cfg["GOOGLE_CLIENT_ID"],
                                            cfg["GOOGLE_CLIENT_SECRET"], cfg["GOOGLE_REDIRECT_URI"])
        # 8-qadam: id_token tekshiruvi (A5)
        claims = google_oauth.verify_id_token(tokens["id_token"], cfg["GOOGLE_CLIENT_ID"], oauth["nonce"])
    except google_oauth.IdTokenError as e:
        audit("login_google", resource="id_token", result="denied", details=str(e)[:100])
        flash("Kirish rad etildi: Google tokeni tekshiruvdan o'tmadi.", "error")
        return redirect(url_for("auth.login"))
    return _google_login(claims, oauth.get("next", ""))


def _google_login(claims: dict, next_url: str):
    db = get_db()
    sub, email = claims["sub"], claims["email"].lower()
    user = db.execute("SELECT * FROM users WHERE google_sub=?", (sub,)).fetchone()
    if user:
        if not user["is_active"]:
            audit("login_google", result="failure", details="inactive", user_id=user["id"], email=email)
            flash("Akkaunt bloklangan.", "error")
            return redirect(url_for("auth.login"))
        return _begin_login(user, "google", next_url)
    existing = _user_by_email(email)
    if existing:
        # A7: email mos keldi. Avtomatik bog'lanmaydi - lokal akkaunt egasi parolni tasdiqlashi kerak.
        sess = rotate_session(None)
        sess.set("pending_link", {"uid": existing["id"], "sub": sub, "email": email,
                                  "ts": time.time(), "next": next_url})
        return redirect(url_for("auth.google_link"))
    cur = db.execute(
        "INSERT INTO users(email, full_name, google_sub, created_at) VALUES (?,?,?,?)",
        (email, (claims.get("name") or email.split("@")[0])[:100], sub, now_iso()))
    db.execute("INSERT INTO user_roles(user_id, role_id) SELECT ?, id FROM roles WHERE name='mijoz'",
               (cur.lastrowid,))
    db.commit()
    audit("register_google", resource=f"user:{cur.lastrowid}", user_id=cur.lastrowid, email=email)
    return _complete_login(_user_by_id(cur.lastrowid), "google", next_url)


@bp.route("/auth/google/link", methods=["GET", "POST"])
@public
def google_link():
    pending = g.session.get("pending_link")
    if not pending or time.time() - pending["ts"] > PENDING_TTL:
        g.session.pop("pending_link")
        flash("Bog'lash muddati tugadi.", "error")
        return redirect(url_for("auth.login"))
    user = _user_by_id(pending["uid"])
    if request.method == "POST":
        if request.form.get("action") == "cancel":
            g.session.pop("pending_link")
            return redirect(url_for("auth.login"))
        if account_locked(user):
            flash("Akkaunt vaqtincha bloklangan.", "error")
            return render_template("auth/google_link.html", email=pending["email"]), 429
        if not verify_password(user["password_hash"], request.form.get("password", "")):
            register_failed_login(user)
            audit("google_link", resource=f"user:{user['id']}", result="failure",
                  user_id=user["id"], email=user["email"])
            constant_delay()
            flash("Parol noto'g'ri.", "error")
            return render_template("auth/google_link.html", email=pending["email"]), 401
        db = get_db()
        db.execute("UPDATE users SET google_sub=? WHERE id=?", (pending["sub"], user["id"]))
        db.commit()
        g.session.pop("pending_link")
        audit("google_link", resource=f"user:{user['id']}", user_id=user["id"], email=user["email"])
        flash("Google akkaunt bog'landi.", "success")
        return _begin_login(_user_by_id(user["id"]), "google", pending.get("next", ""))
    return render_template("auth/google_link.html", email=pending["email"])


# ---------------------------------------------------------------------------
# A10: parolni tiklash
# ---------------------------------------------------------------------------
@bp.route("/forgot", methods=["GET", "POST"])
@public
def forgot():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        user = _user_by_email(email)
        if user and user["is_active"]:
            db = get_db()
            db.execute("UPDATE password_resets SET used_at=? WHERE user_id=? AND used_at IS NULL",
                       (now_iso(), user["id"]))   # eski tokenlar bekor
            token = secrets.token_urlsafe(32)
            expires = (utcnow() + timedelta(minutes=RESET_TOKEN_MINUTES)).isoformat(timespec="seconds")
            db.execute("INSERT INTO password_resets(user_id, token_hash, expires_at) VALUES (?,?,?)",
                       (user["id"], sha256_hex(token), expires))
            db.commit()
            link = url_for("auth.reset", token=token, _external=True)
            try:
                send_mail(email, "Parolni tiklash",
                          f"Parolni tiklash havolasi ({RESET_TOKEN_MINUTES} daqiqa amal qiladi, bir martalik):\n{link}\n\n"
                          "Agar so'rovni siz yubormagan bo'lsangiz, bu xatni e'tiborsiz qoldiring.",
                          user_id=user["id"], resource=f"user:{user['id']}")
            except Exception as e:      # xato javobda ko'rinmasin: aks holda email mavjudligi oshkor bo'ladi
                current_app.logger.warning("Tiklash xati yuborilmadi: %s", type(e).__name__)
                audit("mail_send", resource=f"user:{user['id']}", result="failure",
                      details=f"error:{type(e).__name__}", user_id=user["id"], email=email)
            audit("password_reset_request", resource=f"user:{user['id']}", user_id=user["id"], email=email)
        else:
            audit("password_reset_request", resource="unknown", result="failure", email=email)
        # Javob email mavjudligini oshkor qilmaydi
        flash("Agar bu email ro'yxatdan o'tgan bo'lsa, tiklash havolasi yuborildi.", "info")
        return redirect(url_for("auth.login"))
    return render_template("auth/forgot.html")


def _valid_reset(token: str):
    row = get_db().execute("SELECT * FROM password_resets WHERE token_hash=?",
                           (sha256_hex(token),)).fetchone()
    if not row or row["used_at"]:
        return None
    from datetime import datetime
    if datetime.fromisoformat(row["expires_at"]) < utcnow():
        return None
    return row


@bp.route("/reset/<token>", methods=["GET", "POST"])
@public
def reset(token):
    row = _valid_reset(token)
    if not row:
        audit("password_reset", resource="token", result="failure", details="invalid-or-expired")
        flash("Havola yaroqsiz yoki muddati tugagan.", "error")
        return redirect(url_for("auth.forgot"))
    user = _user_by_id(row["user_id"])
    if request.method == "POST":
        pw, confirm = request.form.get("password", ""), request.form.get("confirm", "")
        errors = password_policy_errors(pw, user["email"])
        if pw != confirm:
            errors.append("Parollar mos emas.")
        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("auth/reset.html", token=token), 400
        db = get_db()
        db.execute("UPDATE users SET password_hash=?, failed_logins=0, locked_until=NULL WHERE id=?",
                   (hash_password(pw), user["id"]))
        db.execute("UPDATE password_resets SET used_at=? WHERE id=?", (now_iso(), row["id"]))
        db.commit()
        destroy_all_user_sessions(user["id"])   # parol o'zgardi -> barcha sessiyalar yopiladi
        audit("password_reset", resource=f"user:{user['id']}", user_id=user["id"], email=user["email"])
        flash("Parol yangilandi. Yangi parol bilan kiring.", "success")
        return redirect(url_for("auth.login"))
    return render_template("auth/reset.html", token=token)


# ---------------------------------------------------------------------------
# Profil, 2FA sozlash, menejer PIN
# ---------------------------------------------------------------------------
@bp.route("/account")
@login_required
def account():
    db = get_db()
    my_sessions = db.execute(
        "SELECT created_at, last_seen, ip, user_agent, id_hash FROM sessions WHERE user_id=? "
        "ORDER BY last_seen DESC", (g.user["id"],)).fetchall()
    return render_template("auth/account.html", sessions=my_sessions,
                           current_hash=g.session.id_hash,
                           backup_left=totp.remaining_backup_codes(g.user["id"]))


@bp.route("/account/profile", methods=["POST"])
@login_required
def update_profile():
    # T4 (mass assignment): faqat oq ro'yxatdagi maydon olinadi; role, email, is_active e'tiborsiz.
    full_name = request.form.get("full_name", "").strip()[:100]
    ignored = sorted(set(request.form) - {"full_name", "csrf_token"})
    if not full_name:
        flash("Ism bo'sh bo'lmasligi kerak.", "error")
        return redirect(url_for("auth.account"))
    db = get_db()
    db.execute("UPDATE users SET full_name=? WHERE id=?", (full_name, g.user["id"]))
    db.commit()
    audit("profile_update", resource=f"user:{g.user['id']}",
          details=("ignored:" + ",".join(ignored)) if ignored else None)
    flash("Profil yangilandi.", "success")
    return redirect(url_for("auth.account"))


@bp.route("/account/2fa/setup", methods=["GET", "POST"])
@login_required
def totp_setup():
    if g.user["totp_secret"]:
        flash("2FA allaqachon yoqilgan.", "info")
        return redirect(url_for("auth.account"))
    secret = g.session.get("totp_setup_secret")
    if not secret:
        secret = totp.new_secret()
        g.session.set("totp_setup_secret", secret)
    if request.method == "POST":
        step = totp.check_code(secret, request.form.get("code", ""))
        if step is None:
            flash("Kod noto'g'ri. Ilovadagi joriy kodni kiriting.", "error")
        else:
            db = get_db()
            db.execute("UPDATE users SET totp_secret=?, totp_last_step=? WHERE id=?",
                       (secret, step, g.user["id"]))
            db.commit()
            g.session.pop("totp_setup_secret")
            codes = totp.generate_backup_codes(g.user["id"])
            closed = _restart_sessions(g.user["id"])
            audit("totp_enabled", resource=f"user:{g.user['id']}", details=f"other_sessions_closed:{closed}")
            flash("2FA yoqildi. Boshqa qurilmalardagi sessiyalar yopildi.", "success")
            return render_template("auth/backup_codes.html", codes=codes)
    return render_template("auth/totp_setup.html", secret=secret,
                           qr=totp.provisioning_qr_data_uri(secret, g.user["email"]))


def _recently_authenticated() -> bool:
    return time.time() - (g.session.get("auth_time") or 0) <= RECENT_AUTH_SECONDS


def _restart_sessions(user_id: int) -> int:
    """Foydalanuvchining boshqa barcha sessiyalarini yopadi, joriy qurilmaga yangi ID beradi."""
    current = 1 if g.session.raw_id else 0
    closed = destroy_all_user_sessions(user_id)
    rotate_session(user_id, keep=("auth_time",))
    return max(closed - current, 0)


def _step_up(user, action: str, require_password: bool):
    """Xavfli 2FA amallari oldidan qayta tekshiruv. Muvaffaqiyatda None, aks holda xato matni.
    Har bir noto'g'ri parol/kod kirishdagi xato urinishlar hisobiga qo'shiladi (A8): 5 tadan keyin blok."""
    if account_locked(user):
        audit(action, resource=f"user:{user['id']}", result="denied", details="locked")
        return "Juda ko'p noto'g'ri urinish. Akkaunt 15 daqiqaga vaqtincha bloklangan."
    if require_password:
        if user["password_hash"]:
            if not verify_password(user["password_hash"], request.form.get("password", "")):
                register_failed_login(user)
                audit(action, resource=f"user:{user['id']}", result="failure", details="bad-password")
                constant_delay()
                return "Parol yoki kod noto'g'ri."
        elif not _recently_authenticated():          # parolsiz (Google) akkaunt
            audit(action, resource=f"user:{user['id']}", result="denied", details="reauth-required")
            return "Xavfsizlik uchun avval qaytadan Google orqali kiring, so'ng 10 daqiqa ichida takrorlang."
    if not totp.verify_user_totp(user, request.form.get("code", "")):
        register_failed_login(user)
        audit(action, resource=f"user:{user['id']}", result="failure", details="bad-totp")
        constant_delay()
        return "Parol yoki kod noto'g'ri." if require_password else "Joriy TOTP kodi noto'g'ri."
    return None


@bp.route("/account/2fa/disable", methods=["POST"])
@login_required
def totp_disable():
    if not g.user["totp_secret"]:
        return redirect(url_for("auth.account"))
    error = _step_up(g.user, "totp_disable", require_password=True)
    if error:
        flash(error, "error")
        return redirect(url_for("auth.account"))
    db = get_db()
    db.execute("UPDATE users SET totp_secret=NULL, totp_last_step=NULL WHERE id=?", (g.user["id"],))
    db.execute("DELETE FROM backup_codes WHERE user_id=?", (g.user["id"],))
    db.commit()
    reset_failed_login(g.user["id"])
    closed = _restart_sessions(g.user["id"])
    audit("totp_disabled", resource=f"user:{g.user['id']}", details=f"other_sessions_closed:{closed}")
    flash("2FA o'chirildi. Boshqa qurilmalardagi sessiyalar yopildi.", "success")
    return redirect(url_for("auth.account"))


@bp.route("/account/2fa/backup-codes", methods=["POST"])
@login_required
def regenerate_backup_codes():
    if not g.user["totp_secret"]:
        return redirect(url_for("auth.account"))
    error = _step_up(g.user, "backup_codes_regenerate", require_password=False)
    if error:
        flash(error, "error")
        return redirect(url_for("auth.account"))
    reset_failed_login(g.user["id"])
    codes = totp.generate_backup_codes(g.user["id"])
    audit("backup_codes_regenerated", resource=f"user:{g.user['id']}")
    return render_template("auth/backup_codes.html", codes=codes)


# ---------------------------------------------------------------------------
# Parolni o'zgartirish (kirgan foydalanuvchi) / Google foydalanuvchisi uchun parol o'rnatish
# ---------------------------------------------------------------------------
RECENT_AUTH_SECONDS = 600   # parolsiz (Google) akkauntda: so'nggi 10 daqiqada kirgan bo'lishi kerak


@bp.route("/account/password", methods=["GET", "POST"])
@login_required
def change_password():
    user = g.user
    has_password = bool(user["password_hash"])
    recent = time.time() - (g.session.get("auth_time") or 0) <= RECENT_AUTH_SECONDS
    if request.method == "POST":
        if account_locked(user):
            flash("Juda ko'p noto'g'ri urinish. Akkaunt 15 daqiqaga vaqtincha bloklangan.", "error")
            return render_template("auth/password.html", has_password=has_password, recent=recent), 429
        # 1) Qayta autentifikatsiya: sessiyani o'g'irlagan odam parolni almashtira olmasin
        if has_password:
            if not verify_password(user["password_hash"], request.form.get("current", "")):
                register_failed_login(user)                    # A8: brute-force hisoblagichiga
                audit("password_change", resource=f"user:{user['id']}", result="failure",
                      details="bad-current")
                constant_delay()
                flash("Joriy parol noto'g'ri.", "error")
                return render_template("auth/password.html", has_password=has_password, recent=recent), 401
        elif not recent:
            audit("password_change", resource=f"user:{user['id']}", result="denied",
                  details="reauth-required")
            flash("Xavfsizlik uchun avval qaytadan Google orqali kiring, so'ng 10 daqiqa ichida parol o'rnating.",
                  "error")
            return render_template("auth/password.html", has_password=has_password, recent=recent), 403
        # 2) 2FA yoqilgan bo'lsa - TOTP kodi ham
        if user["totp_secret"] and not totp.verify_user_totp(user, request.form.get("code", "")):
            register_failed_login(user)
            audit("password_change", resource=f"user:{user['id']}", result="failure", details="bad-totp")
            constant_delay()
            flash("2FA kodi noto'g'ri.", "error")
            return render_template("auth/password.html", has_password=has_password, recent=recent), 401
        # 3) Yangi parol siyosati (A3)
        new, confirm = request.form.get("password", ""), request.form.get("confirm", "")
        errors = password_policy_errors(new, user["email"])
        if new != confirm:
            errors.append("Yangi parollar mos emas.")
        if has_password and verify_password(user["password_hash"], new):
            errors.append("Yangi parol joriy paroldan farq qilishi kerak.")
        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("auth/password.html", has_password=has_password, recent=recent), 400
        # 4) Saqlash, boshqa barcha sessiyalarni yopish, joriy sessiyaga yangi ID
        db = get_db()
        db.execute("UPDATE users SET password_hash=?, failed_logins=0, locked_until=NULL WHERE id=?",
                   (hash_password(new), user["id"]))
        db.execute("UPDATE password_resets SET used_at=? WHERE user_id=? AND used_at IS NULL",
                   (now_iso(), user["id"]))                     # ochiq reset havolalari bekor
        db.commit()
        closed = destroy_all_user_sessions(user["id"])
        sess = rotate_session(user["id"])
        sess.set("auth_time", time.time())
        audit("password_change" if has_password else "password_set", resource=f"user:{user['id']}",
              details=f"other_sessions_closed:{max(closed - 1, 0)}")
        flash("Parol " + ("o'zgartirildi" if has_password else "o'rnatildi")
              + ". Boshqa qurilmalardagi sessiyalar yopildi.", "success")
        return redirect(url_for("auth.account"))
    return render_template("auth/password.html", has_password=has_password, recent=recent)
