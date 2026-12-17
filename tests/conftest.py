import re

import pytest

from restoran import create_app
from restoran.db import get_db, init_db, seed_demo

PASSWORD = "Sinov-Paroli-2026!x"
PIN = "482916"


@pytest.fixture
def app(tmp_path):
    app = create_app({
        "TESTING": True,
        "SECRET_KEY": "test-secret-not-for-production",
        "DATABASE": str(tmp_path / "test.db"),
        "GOOGLE_CLIENT_ID": "test-client-id.apps.googleusercontent.com",
        "GOOGLE_CLIENT_SECRET": "test-secret",
        "GOOGLE_REDIRECT_URI": "http://localhost/auth/google/callback",
        # Testlar hech qachon haqiqiy pochta yubormaydi: .env dagi SMTP/Brevo sozlamalari o'chiriladi
        "SMTP_HOST": "", "SMTP_USER": "", "SMTP_PASSWORD": "", "BREVO_API_KEY": "",
    })
    with app.app_context():
        init_db()
        seed_demo(PASSWORD, PIN)
    return app


class Browser:
    """HTTPS test-klient (Secure cookie yuborilishi uchun) + CSRF token yordamchisi."""

    def __init__(self, app):
        self.app = app
        self.c = app.test_client()
        self.c.environ_base["wsgi.url_scheme"] = "https"

    def get(self, path, **kw):
        return self.c.get(path, base_url="https://localhost", **kw)

    def post(self, path, data=None, csrf=True, **kw):
        data = dict(data or {})
        if csrf and "csrf_token" not in data:
            data["csrf_token"] = self.csrf()
        return self.c.post(path, data=data, base_url="https://localhost", **kw)

    def csrf(self):
        # /forgot har doim (anonim ham, kirgan ham) CSRF tokenli forma ko'rsatadi
        html = self.get("/forgot").get_data(as_text=True)
        return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)

    def cookie(self):
        ck = self.c.get_cookie("sid", domain="localhost")
        return ck.value if ck else None

    def login(self, email, password=PASSWORD):
        self.get("/login")
        token = re.search(r'name="csrf_token" value="([^"]+)"',
                          self.get("/login").get_data(as_text=True)).group(1)
        return self.c.post("/login", data={"email": email, "password": password, "csrf_token": token},
                           base_url="https://localhost")


@pytest.fixture
def browser(app):
    return lambda: Browser(app)


def uid(app, email):
    with app.app_context():
        return get_db().execute("SELECT id FROM users WHERE email=?", (email,)).fetchone()["id"]


def create_order(app, table_number, created_by_email, customer_email=None, status="new"):
    with app.app_context():
        db = get_db()
        t = db.execute("SELECT id FROM restaurant_tables WHERE number=?", (table_number,)).fetchone()["id"]
        cid = uid(app, customer_email) if customer_email else None
        cur = db.execute(
            "INSERT INTO orders(table_id, customer_id, created_by, status, created_at, updated_at) "
            "VALUES (?,?,?,?,datetime('now'),datetime('now'))",
            (t, cid, uid(app, created_by_email), status))
        db.execute("INSERT INTO order_items(order_id, menu_item_id, qty, unit_price) VALUES (?,1,2,45000)",
                   (cur.lastrowid,))
        db.commit()
        return cur.lastrowid


def audit_rows(app, action=None, result=None):
    with app.app_context():
        q, p = "SELECT * FROM audit_log WHERE 1=1", []
        if action:
            q += " AND action=?"
            p.append(action)
        if result:
            q += " AND result=?"
            p.append(result)
        return get_db().execute(q, p).fetchall()
