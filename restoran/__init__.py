"""Restoran buyurtma tizimi - autentifikatsiya va avtorizatsiya (20-variant)."""
import os

from dotenv import load_dotenv
from flask import Flask, g, render_template, request

from . import db
from .authz import enforce_access, has_perm, load_user
from .flashing import get_flashed_messages
from .security import audit, check_csrf, csrf_token
from .sessions import load_session, save_session


def create_app(test_config: dict | None = None) -> Flask:
    load_dotenv()
    app = Flask(__name__, instance_relative_config=True)
    secret = os.environ.get("SECRET_KEY")
    app.config.from_mapping(
        SECRET_KEY=secret,
        DATABASE=os.path.join(app.instance_path, "restoran.db"),
        GOOGLE_CLIENT_ID=os.environ.get("GOOGLE_CLIENT_ID", ""),
        GOOGLE_CLIENT_SECRET=os.environ.get("GOOGLE_CLIENT_SECRET", ""),   # faqat .env dan (D2)
        GOOGLE_REDIRECT_URI=os.environ.get("GOOGLE_REDIRECT_URI",
                                           "http://localhost:5000/auth/google/callback"),
        SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "1") == "1",
        SESSION_IDLE_MINUTES=int(os.environ.get("SESSION_IDLE_MINUTES", 30)),
        SESSION_ABSOLUTE_MINUTES=int(os.environ.get("SESSION_ABSOLUTE_MINUTES", 480)),
        SMTP_HOST=os.environ.get("SMTP_HOST", ""),
        SMTP_PORT=os.environ.get("SMTP_PORT", "587"),
        SMTP_USER=os.environ.get("SMTP_USER", ""),
        SMTP_PASSWORD=os.environ.get("SMTP_PASSWORD", ""),
        MAIL_FROM=os.environ.get("MAIL_FROM", "no-reply@restoran.local"),
        BREVO_API_KEY=os.environ.get("BREVO_API_KEY", ""),     # faqat .env / Render dan (D2)
        MAX_CONTENT_LENGTH=64 * 1024,
    )
    if test_config:
        app.config.update(test_config)
    if not app.config["SECRET_KEY"]:
        raise RuntimeError("SECRET_KEY .env faylida o'rnatilmagan (README ga qarang).")
    os.makedirs(app.instance_path, exist_ok=True)

    # Hosting (Render) reverse proxy orqasida: faqat TRUST_PROXY=1 bo'lsa va faqat 1 ta proxy
    # sarlavhasiga ishoniladi. Aks holda X-Forwarded-For soxtalashtirilib, IP blokini chetlab o'tish mumkin.
    if os.environ.get("TRUST_PROXY") == "1":
        from werkzeug.middleware.proxy_fix import ProxyFix
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    db.init_app(app)

    # So'rov hayot sikli: sessiya -> foydalanuvchi -> CSRF -> ruxsat (deny by default)
    @app.before_request
    def _before():
        load_session()
        load_user()
        if g.get("session_expired"):
            reason, uid = g.session_expired
            audit("session_expired", resource=f"user:{uid}", details=reason, user_id=uid)
        check_csrf()
        return enforce_access()

    @app.after_request
    def _after(response):
        response = save_session(response)
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"   # reset token Referer orqali sizmasin
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
            "form-action 'self' https://accounts.google.com; frame-ancestors 'none'")
        if request.is_secure:
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        if g.get("user"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.template_filter("som")
    def _som(value):
        return f"{int(value or 0):,}".replace(",", " ") + " so'm"

    @app.context_processor
    def _ctx():
        return {"csrf_token": csrf_token, "current_user": g.get("user"), "roles": g.get("roles", ()),
                "has_perm": has_perm, "get_flashed_messages": get_flashed_messages}

    for code, title in [(400, "Noto'g'ri so'rov"), (401, "Autentifikatsiya talab qilinadi"),
                        (403, "Ruxsat yo'q"), (404, "Topilmadi"), (429, "Juda ko'p so'rov")]:
        app.register_error_handler(
            code, lambda e, code=code, title=title: (
                render_template("error.html", code=code, title=title,
                                description=getattr(e, "description", "")), code))

    from . import admin, auth, orders
    app.register_blueprint(auth.bp)
    app.register_blueprint(orders.bp)
    app.register_blueprint(admin.bp)

    # static endpoint uchun ham aniq qoida (deny-by-default tekshiruvi uni chetlab o'tadi)
    return app
