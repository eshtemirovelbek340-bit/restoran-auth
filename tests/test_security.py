"""Xavfsizlik testlari T1-T12 va qo'shimcha talablar (A2, A3, A9, A10, B3, C2).

Ishga tushirish:  .venv\\Scripts\\python -m pytest -v
"""
import re
import time
from datetime import timedelta

import jwt
import pyotp
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from restoran import google_oauth
from restoran.db import get_db, utcnow
from restoran.security import safe_next

from .conftest import PASSWORD, PIN, audit_rows, create_order, uid

W1, W2 = "ofitsiant1@restoran.local", "ofitsiant2@restoran.local"
M1, M2 = "mijoz1@restoran.local", "mijoz2@restoran.local"
MANAGER, ADMIN, CHEF = "menejer@restoran.local", "admin@restoran.local", "oshpaz@restoran.local"


def order_row(app, oid):
    with app.app_context():
        return get_db().execute("SELECT * FROM orders WHERE id=?", (oid,)).fetchone()


def roles_of(app, email):
    with app.app_context():
        return {r["name"] for r in get_db().execute(
            "SELECT r.name FROM roles r JOIN user_roles ur ON ur.role_id=r.id JOIN users u ON u.id=ur.user_id "
            "WHERE u.email=?", (email,))}


# --------------------------------------------------------------------------- T1
def test_T1_idor_other_customers_order(app, browser):
    oid = create_order(app, 1, M2, customer_email=M2)
    b = browser()
    b.login(M1)
    assert b.get(f"/orders/{oid}").status_code == 403
    assert b.get("/orders/99999").status_code == 404
    assert audit_rows(app, "access_denied", "denied")


# --------------------------------------------------------------------------- T2
def test_T2_vertical_escalation_admin_endpoints(app, browser):
    b = browser()
    b.login(W1)
    for path in ["/admin/users", "/admin/sessions", "/admin/audit"]:
        assert b.get(path).status_code == 403
    r = b.post(f"/admin/users/{uid(app, W1)}/roles", {"action": "set", "role": "admin"})
    assert r.status_code == 403
    assert "admin" not in roles_of(app, W1)
    denied = audit_rows(app, "access_denied", "denied")
    assert any(row["resource"] == "/admin/users" for row in denied)


# --------------------------------------------------------------------------- T3 + C4 (ABAC)
def test_T3_horizontal_waiter_cannot_modify_other_waiters_table(app, browser):
    foreign = create_order(app, 4, W2)     # 4-stol ofitsiant2 ga biriktirilgan
    own = create_order(app, 1, W1)         # 1-stol ofitsiant1 ga
    b = browser()
    b.login(W1)
    assert b.get(f"/orders/{foreign}").status_code == 403
    assert b.post(f"/orders/{foreign}/items", {"qty_2": "5"}).status_code == 403
    assert b.post(f"/orders/{foreign}/cancel").status_code == 403
    assert order_row(app, foreign)["status"] == "new"
    # o'z stoli - ruxsat
    assert b.post(f"/orders/{own}/items", {"qty_2": "3"}).status_code == 302
    # o'z stoli, lekin holat 'served' -> ABAC holat atributi rad etadi
    served = create_order(app, 2, W1, status="served")
    assert b.post(f"/orders/{served}/items", {"qty_2": "1"}).status_code == 403


def test_T3_waiter_cannot_open_order_on_foreign_table(app, browser):
    b = browser()
    b.login(W1)
    with app.app_context():
        t4 = get_db().execute("SELECT id FROM restaurant_tables WHERE number=4").fetchone()["id"]
    assert b.post("/orders/new", {"table_id": t4, "qty_1": "1"}).status_code == 403


# --------------------------------------------------------------------------- T4
def test_T4_mass_assignment_role_field_ignored(app, browser):
    b = browser()
    b.login(M1)
    r = b.post("/account/profile", {"full_name": "Yangi Ism", "role": "admin",
                                     "is_active": "1", "email": "hack@evil.com"})
    assert r.status_code == 302
    assert roles_of(app, M1) == {"mijoz"}
    with app.app_context():
        u = get_db().execute("SELECT * FROM users WHERE id=?", (uid(app, M1),)).fetchone()
    assert u["full_name"] == "Yangi Ism" and u["email"] == M1


# --------------------------------------------------------------------------- T5 / A8
def test_T5_bruteforce_lockout(app, browser):
    b = browser()
    codes = [b.login(M1, "notogri-parol-123").status_code for _ in range(10)]
    assert codes[:5] == [401] * 5
    assert 429 in codes[5:]
    # To'g'ri parol bilan ham hozir kirib bo'lmaydi
    assert b.login(M1).status_code == 429
    assert audit_rows(app, "account_locked")


# --------------------------------------------------------------------------- T6 / B2
def test_T6_session_id_changes_after_login(app, browser):
    b = browser()
    b.get("/login")
    before = b.cookie()
    assert before
    assert b.login(M1).status_code == 302
    after = b.cookie()
    assert after and after != before
    # eski (login'dan oldingi) ID serverda o'chirilgan
    from restoran.security import sha256_hex
    with app.app_context():
        assert get_db().execute("SELECT 1 FROM sessions WHERE id_hash=?", (sha256_hex(before),)).fetchone() is None


def test_B1_cookie_flags(app, browser):
    b = browser()
    r = b.get("/login")
    sc = r.headers.get("Set-Cookie", "")
    assert "HttpOnly" in sc and "Secure" in sc and "SameSite=Lax" in sc


# --------------------------------------------------------------------------- T7 / B4
def test_T7_old_cookie_after_logout(app, browser):
    b = browser()
    b.login(M1)
    old = b.cookie()
    assert b.post("/logout").status_code == 302
    attacker = browser()
    attacker.c.set_cookie("sid", old, domain="localhost", secure=True)
    r = attacker.get("/dashboard")
    assert r.status_code == 302 and "/login" in r.headers["Location"]


def test_B4_logout_all_devices(app, browser):
    b1, b2 = browser(), browser()
    b1.login(M1)
    b2.login(M1)
    assert b1.post("/logout-all").status_code == 302
    assert b2.get("/dashboard").status_code == 302


def test_B3_idle_timeout(app, browser):
    b = browser()
    b.login(M1)
    old = (utcnow() - timedelta(minutes=31)).isoformat(timespec="seconds")
    with app.app_context():
        db = get_db()
        db.execute("UPDATE sessions SET last_seen=?", (old,))
        db.commit()
    assert b.get("/dashboard").status_code == 302
    assert audit_rows(app, "session_expired")


# --------------------------------------------------------------------------- T8 / A6
def test_T8_oauth_callback_without_or_wrong_state(app, browser, monkeypatch):
    called = []
    monkeypatch.setattr(google_oauth, "exchange_code", lambda *a, **k: called.append(1))
    b = browser()
    r = b.get("/auth/google")
    assert r.status_code == 302 and "accounts.google.com" in r.headers["Location"]
    loc = r.headers["Location"]
    assert "code_challenge_method=S256" in loc and "nonce=" in loc and "state=" in loc
    # state'siz
    r = b.get("/auth/google/callback?code=abc")
    assert "/login" in r.headers["Location"]
    # boshqa state bilan
    b.get("/auth/google")
    r = b.get("/auth/google/callback?code=abc&state=hujumchi-state")
    assert "/login" in r.headers["Location"]
    assert called == []                        # token endpointga umuman murojaat qilinmadi
    assert b.get("/dashboard").status_code == 302
    assert len(audit_rows(app, "login_google", "denied")) == 2


# --------------------------------------------------------------------------- T9 / A5
class FakeJWKS:
    def __init__(self, public_key):
        self.public_key = public_key

    def get_signing_key_from_jwt(self, _token):
        return type("K", (), {"key": self.public_key})()


@pytest.fixture
def google_keys():
    good = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    evil = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return good, evil


def make_token(key, **over):
    now = int(time.time())
    claims = {"iss": "https://accounts.google.com", "aud": "test-client-id.apps.googleusercontent.com",
              "sub": "google-sub-123", "email": "yangi.mijoz@gmail.com", "email_verified": True,
              "name": "Yangi Mijoz", "nonce": "kutilgan-nonce", "iat": now, "exp": now + 600}
    claims.update(over)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, key, algorithm="RS256", headers={"kid": "k1"})


CID = "test-client-id.apps.googleusercontent.com"


def test_T9_fake_id_tokens_rejected(google_keys):
    good, evil = google_keys
    jwks = FakeJWKS(good.public_key())
    ok = google_oauth.verify_id_token(make_token(good), CID, "kutilgan-nonce", jwks)
    assert ok["sub"] == "google-sub-123"
    bad_tokens = {
        "imzo buzilgan (boshqa kalit)": make_token(evil),
        "aud boshqa": make_token(good, aud="boshqa-client"),
        "iss boshqa": make_token(good, iss="https://evil.example.com"),
        "muddati o'tgan": make_token(good, exp=int(time.time()) - 3600, iat=int(time.time()) - 7200),
        "nonce boshqa": make_token(good, nonce="boshqa-nonce"),
        "email tasdiqlanmagan": make_token(good, email_verified=False),
        "alg=none": jwt.encode({"sub": "x", "aud": CID}, None, algorithm="none"),
    }
    tampered = make_token(good).split(".")
    tampered[1] = tampered[1][:-4] + ("AAAA" if not tampered[1].endswith("AAAA") else "BBBB")
    bad_tokens["payload o'zgartirilgan"] = ".".join(tampered)
    for name, tok in bad_tokens.items():
        with pytest.raises(google_oauth.IdTokenError):
            google_oauth.verify_id_token(tok, CID, "kutilgan-nonce", jwks)
            pytest.fail(name)


def _google_flow(b, monkeypatch, token_factory, jwks):
    r = b.get("/auth/google")
    loc = r.headers["Location"]
    state = re.search(r"state=([^&]+)", loc).group(1)
    nonce = re.search(r"nonce=([^&]+)", loc).group(1)
    monkeypatch.setattr(google_oauth, "exchange_code", lambda *a, **k: {"id_token": token_factory(nonce)})
    monkeypatch.setattr(google_oauth, "get_jwks_client", lambda: jwks)
    return b.get(f"/auth/google/callback?code=abc&state={state}")


def test_T9_callback_with_forged_token_does_not_log_in(app, browser, monkeypatch, google_keys):
    good, evil = google_keys
    b = browser()
    r = _google_flow(b, monkeypatch, lambda n: make_token(evil, nonce=n), FakeJWKS(good.public_key()))
    assert "/login" in r.headers["Location"]
    assert b.get("/dashboard").status_code == 302


def test_A4_google_login_success_creates_customer(app, browser, monkeypatch, google_keys):
    good, _ = google_keys
    b = browser()
    r = _google_flow(b, monkeypatch, lambda n: make_token(good, nonce=n), FakeJWKS(good.public_key()))
    assert r.status_code == 302 and "/dashboard" in r.headers["Location"]
    assert b.get("/dashboard").status_code == 200
    assert roles_of(app, "yangi.mijoz@gmail.com") == {"mijoz"}


def test_A7_existing_email_requires_password_to_link(app, browser, monkeypatch, google_keys):
    good, _ = google_keys
    b = browser()
    r = _google_flow(b, monkeypatch, lambda n: make_token(good, nonce=n, email=M1),
                     FakeJWKS(good.public_key()))
    assert "/auth/google/link" in r.headers["Location"]
    assert b.get("/dashboard").status_code == 302            # hali kirilmagan
    assert b.post("/auth/google/link", {"password": "notogri-parol-xx"}).status_code == 401
    assert b.post("/auth/google/link", {"password": PASSWORD}).status_code == 302
    with app.app_context():
        assert get_db().execute("SELECT google_sub FROM users WHERE email=?", (M1,)).fetchone()[0] == "google-sub-123"


# --------------------------------------------------------------------------- T10
def test_T10_open_redirect_blocked(app, browser):
    for evil in ["https://evil.com", "//evil.com", "/\\evil.com", "http:/evil.com", "javascript:alert(1)"]:
        assert safe_next(evil, "/x") == "/x"
    assert safe_next("/orders/5") == "/orders/5"
    b = browser()
    b.get("/login?next=https://evil.com/phish")
    token = re.search(r'name="csrf_token" value="([^"]+)"', b.get("/login").get_data(as_text=True)).group(1)
    r = b.c.post("/login", base_url="https://localhost",
                 data={"email": M1, "password": PASSWORD, "next": "https://evil.com/phish", "csrf_token": token})
    assert r.status_code == 302 and "evil.com" not in r.headers["Location"]


# --------------------------------------------------------------------------- T11
def test_T11_csrf_role_change_from_other_site(app, browser):
    b = browser()
    b.login(ADMIN)
    target = uid(app, M1)
    r = b.post(f"/admin/users/{target}/roles", {"action": "set", "role": "menejer"}, csrf=False)
    assert r.status_code == 400
    r = b.post(f"/admin/users/{target}/roles", {"action": "set", "role": "menejer", "csrf_token": "soxta"})
    assert r.status_code == 400
    assert roles_of(app, M1) == {"mijoz"}
    assert audit_rows(app, "csrf_rejected", "denied")
    # to'g'ri token bilan ishlaydi
    assert b.post(f"/admin/users/{target}/roles", {"action": "set", "role": "menejer"}).status_code == 302
    assert "menejer" in roles_of(app, M1)


def test_C5_admin_cannot_change_own_role(app, browser):
    b = browser()
    b.login(ADMIN)
    r = b.post(f"/admin/users/{uid(app, ADMIN)}/roles", {"action": "set", "role": "mijoz"})
    assert r.status_code == 403
    assert "admin" in roles_of(app, ADMIN)


# --------------------------------------------------------------------------- T12 (variant qoidasi)
def test_T12_discount_requires_manager_pin(app, browser):
    oid = create_order(app, 1, W1)
    mgr = uid(app, MANAGER)
    b = browser()
    b.login(W1)
    base = {"percent": "20", "reason": "Doimiy mijoz", "manager_id": str(mgr)}
    # PIN'siz / noto'g'ri PIN
    assert b.post(f"/orders/{oid}/discount", base).status_code == 302
    assert b.post(f"/orders/{oid}/discount", {**base, "pin": "000001"}).status_code == 302
    assert order_row(app, oid)["discount_percent"] == 0
    # Tasdiqlovchi sifatida menejer bo'lmagan foydalanuvchi (ofitsiant2)
    assert b.post(f"/orders/{oid}/discount", {**base, "manager_id": str(uid(app, W2)), "pin": PIN}).status_code == 403
    # Chegarani chetlab o'tish: 90%
    b.post(f"/orders/{oid}/discount", {**base, "percent": "90", "pin": PIN})
    assert order_row(app, oid)["discount_percent"] == 0
    # Chegirmani boshqa yo'l bilan (mass assignment) o'rnatish
    b.post(f"/orders/{oid}/items", {"qty_1": "1", "discount_percent": "50"})
    assert order_row(app, oid)["discount_percent"] == 0
    # Boshqa ofitsiant stoli buyurtmasiga to'g'ri PIN bilan ham bo'lmaydi
    foreign = create_order(app, 4, W2)
    assert b.post(f"/orders/{foreign}/discount", {**base, "pin": PIN}).status_code == 403
    # To'g'ri PIN -> qo'llanadi va kim tasdiqlagani yoziladi
    assert b.post(f"/orders/{oid}/discount", {**base, "pin": PIN}).status_code == 302
    row = order_row(app, oid)
    assert row["discount_percent"] == 20 and row["discount_approved_by"] == mgr
    assert row["discount_requested_by"] == uid(app, W1)
    assert audit_rows(app, "discount_approved", "success")


def test_T12_manager_cannot_self_approve_and_pin_lockout(app, browser):
    oid = create_order(app, 1, W1)
    mgr = uid(app, MANAGER)
    m = browser()
    m.login(MANAGER)
    r = m.post(f"/orders/{oid}/discount", {"percent": "10", "reason": "x", "manager_id": str(mgr), "pin": PIN})
    assert r.status_code == 403                       # SoD
    w = browser()
    w.login(W1)
    for _ in range(5):
        w.post(f"/orders/{oid}/discount", {"percent": "10", "reason": "x", "manager_id": str(mgr), "pin": "999998"})
    # 5 xatodan keyin to'g'ri PIN ham vaqtincha qabul qilinmaydi
    w.post(f"/orders/{oid}/discount", {"percent": "10", "reason": "x", "manager_id": str(mgr), "pin": PIN})
    assert order_row(app, oid)["discount_percent"] == 0


# --------------------------------------------------------------------------- Qo'shimcha
def test_A2_argon2id_hash_stored(app):
    with app.app_context():
        h = get_db().execute("SELECT password_hash FROM users WHERE email=?", (M1,)).fetchone()[0]
    assert h.startswith("$argon2id$") and PASSWORD not in h


def test_A3_password_policy(app, browser):
    b = browser()
    for pw in ["qisqa1", "password123", "qwertyuiop"]:
        r = b.post("/register", {"full_name": "X", "email": "x@y.uz", "password": pw, "confirm": pw})
        assert r.status_code == 400


def test_A9_totp_login(app, browser):
    secret = pyotp.random_base32()
    with app.app_context():
        db = get_db()
        db.execute("UPDATE users SET totp_secret=? WHERE email=?", (secret, M1))
        db.commit()
    b = browser()
    r = b.login(M1)
    assert "/login/2fa" in r.headers["Location"]
    assert b.get("/dashboard").status_code == 302           # parol yetarli emas
    assert b.post("/login/2fa", {"code": "000000"}).status_code == 401
    assert b.post("/login/2fa", {"code": pyotp.TOTP(secret).now()}).status_code == 302
    assert b.get("/dashboard").status_code == 200


def test_A10_password_reset_one_time_and_no_enumeration(app, browser):
    import os
    b = browser()
    r1 = b.post("/forgot", {"email": M1})
    msg1 = b.get("/login").get_data(as_text=True)
    r2 = b.post("/forgot", {"email": "yoq@restoran.local"})
    msg2 = b.get("/login").get_data(as_text=True)
    assert r1.status_code == r2.status_code == 302
    assert "tiklash havolasi yuborildi" in msg1 and "tiklash havolasi yuborildi" in msg2
    outbox = open(os.path.join(app.instance_path, "mail_outbox.log"), encoding="utf-8").read()
    token = re.findall(r"/reset/([\w-]+)", outbox)[-1]
    new = "Yangi-Kuchli-Parol-77"
    assert b.post(f"/reset/{token}", {"password": new, "confirm": new}).status_code == 302
    assert b.login(M1, new).status_code == 302
    # ikkinchi marta ishlamaydi
    r = browser().get(f"/reset/{token}")
    assert "/forgot" in r.headers["Location"]
    # audit jurnalida token yo'q (D2)
    with app.app_context():
        rows = get_db().execute("SELECT * FROM audit_log").fetchall()
    assert all(token not in " ".join(str(v) for v in row) for row in rows)


def test_A10_reset_token_expires(app, browser):
    import os
    b = browser()
    b.post("/forgot", {"email": M1})
    outbox = open(os.path.join(app.instance_path, "mail_outbox.log"), encoding="utf-8").read()
    token = re.findall(r"/reset/([\w-]+)", outbox)[-1]
    with app.app_context():
        db = get_db()
        db.execute("UPDATE password_resets SET expires_at=?",
                   ((utcnow() - timedelta(minutes=1)).isoformat(timespec="seconds"),))
        db.commit()
    assert "/forgot" in b.get(f"/reset/{token}").headers["Location"]


def test_C2_deny_by_default_for_undecorated_endpoint(app, browser):
    @app.route("/unutilgan-endpoint")
    def forgotten():
        return "maxfiy"
    b = browser()
    b.login(ADMIN)
    assert b.get("/unutilgan-endpoint").status_code == 403


def test_C3_order_list_filtered_server_side(app, browser):
    mine = create_order(app, 1, M1, customer_email=M1)
    other = create_order(app, 2, M2, customer_email=M2)
    b = browser()
    b.login(M1)
    html = b.get("/orders").get_data(as_text=True)
    assert f"/orders/{mine}" in html and f"/orders/{other}" not in html


def test_chef_cannot_apply_discount_or_see_admin(app, browser):
    oid = create_order(app, 1, W1)
    b = browser()
    b.login(CHEF)
    assert b.post(f"/orders/{oid}/discount", {"percent": "10", "reason": "x",
                                              "manager_id": str(uid(app, MANAGER)), "pin": PIN}).status_code == 403
    assert b.post(f"/orders/{oid}/kitchen").status_code == 302
    assert order_row(app, oid)["status"] == "preparing"


def test_proxy_fix_uses_forwarded_ip_only_when_enabled(tmp_path, monkeypatch):
    """Hostingda (TRUST_PROXY=1) audit va IP-blok haqiqiy mijoz IP'si bilan ishlaydi."""
    from restoran import create_app
    from restoran.db import init_db
    monkeypatch.setenv("TRUST_PROXY", "1")
    app = create_app({"TESTING": True, "SECRET_KEY": "x", "DATABASE": str(tmp_path / "p.db")})
    with app.app_context():
        init_db()
    c = app.test_client()
    r = c.get("/login", base_url="https://localhost", headers={"X-Forwarded-For": "203.0.113.7",
                                                               "X-Forwarded-Proto": "https"})
    assert "Strict-Transport-Security" in r.headers
    tok = re.search(r'name="csrf_token" value="([^"]+)"', r.get_data(as_text=True)).group(1)
    c.post("/login", base_url="https://localhost", headers={"X-Forwarded-For": "203.0.113.7"},
           data={"email": "yoq@x.uz", "password": "notogri-parol", "csrf_token": tok})
    with app.app_context():
        ips = {r["ip"] for r in get_db().execute("SELECT ip FROM audit_log")}
    assert "203.0.113.7" in ips


# --------------------------------------------------------------------------- Parolni o'zgartirish
NEW_PW = "Yangi-Mustahkam-Parol-91"


def test_password_change_success_closes_other_sessions(app, browser):
    phone, laptop = browser(), browser()
    phone.login(M1)
    laptop.login(M1)
    before = laptop.cookie()
    r = laptop.post("/account/password", {"current": PASSWORD, "password": NEW_PW, "confirm": NEW_PW})
    assert r.status_code == 302 and "/account" in r.headers["Location"]
    assert laptop.cookie() != before                            # joriy sessiyaga yangi ID
    assert laptop.get("/dashboard").status_code == 200          # joriy qurilma kirgan holda qoladi
    assert phone.get("/dashboard").status_code == 302           # boshqa qurilma chiqarib yuborildi
    assert browser().login(M1, PASSWORD).status_code == 401     # eski parol ishlamaydi
    assert browser().login(M1, NEW_PW).status_code == 302
    assert audit_rows(app, "password_change", "success")
    with app.app_context():                                     # parol auditga tushmagan (D2)
        rows = get_db().execute("SELECT * FROM audit_log").fetchall()
    assert all(NEW_PW not in " ".join(str(v) for v in row) for row in rows)


def test_password_change_wrong_current_counts_as_failed_login(app, browser):
    b = browser()
    b.login(M1)
    codes = [b.post("/account/password", {"current": "notogri-joriy-1", "password": NEW_PW,
                                          "confirm": NEW_PW}).status_code for _ in range(6)]
    assert codes[:5] == [401] * 5 and codes[5] == 429           # 5 xatodan keyin blok (A8)
    assert browser().login(M1, NEW_PW).status_code in (401, 429)


def test_password_change_policy_and_reuse(app, browser):
    b = browser()
    b.login(M1)
    for pw in ["qisqa1", "password123"]:
        assert b.post("/account/password", {"current": PASSWORD, "password": pw, "confirm": pw}).status_code == 400
    r = b.post("/account/password", {"current": PASSWORD, "password": PASSWORD, "confirm": PASSWORD})
    assert r.status_code == 400                                 # eski parolni qayta qo'yib bo'lmaydi


def test_password_change_requires_csrf(app, browser):
    b = browser()
    b.login(M1)
    r = b.post("/account/password", {"current": PASSWORD, "password": NEW_PW, "confirm": NEW_PW}, csrf=False)
    assert r.status_code == 400
    assert browser().login(M1, PASSWORD).status_code == 302     # parol o'zgarmadi


def test_password_change_requires_totp_when_enabled(app, browser):
    secret = pyotp.random_base32()
    with app.app_context():
        db = get_db()
        db.execute("UPDATE users SET totp_secret=? WHERE email=?", (secret, M1))
        db.commit()
    b = browser()
    b.login(M1)
    b.post("/login/2fa", {"code": pyotp.TOTP(secret).now()})
    r = b.post("/account/password", {"current": PASSWORD, "code": "000000", "password": NEW_PW, "confirm": NEW_PW})
    assert r.status_code == 401
    with app.app_context():
        h = get_db().execute("SELECT password_hash FROM users WHERE email=?", (M1,)).fetchone()[0]
    from restoran.security import verify_password
    assert verify_password(h, PASSWORD)                         # parol o'zgarmagan


def test_google_only_user_sets_password_only_after_recent_login(app, browser, monkeypatch, google_keys):
    good, _ = google_keys
    b = browser()
    _google_flow(b, monkeypatch, lambda n: make_token(good, nonce=n), FakeJWKS(good.public_key()))
    assert b.get("/dashboard").status_code == 200
    # Kirish vaqtini 11 daqiqa oldinga surib, "eski" sessiyani simulyatsiya qilamiz
    import json
    from restoran.security import sha256_hex
    with app.app_context():
        db = get_db()
        row = db.execute("SELECT data FROM sessions WHERE id_hash=?", (sha256_hex(b.cookie()),)).fetchone()
        data = json.loads(row["data"])
        data["auth_time"] -= 660
        db.execute("UPDATE sessions SET data=? WHERE id_hash=?", (json.dumps(data), sha256_hex(b.cookie())))
        db.commit()
    assert b.post("/account/password", {"password": NEW_PW, "confirm": NEW_PW}).status_code == 403
    # Qayta kirgandan keyin - ruxsat
    _google_flow(b, monkeypatch, lambda n: make_token(good, nonce=n), FakeJWKS(good.public_key()))
    assert b.post("/account/password", {"password": NEW_PW, "confirm": NEW_PW}).status_code == 302
    assert browser().login("yangi.mijoz@gmail.com", NEW_PW).status_code == 302


# --------------------------------------------------------------------------- Parol tiklash: SMTP xatolari
class FakeSMTP:
    """smtplib.SMTP o'rnini bosuvchi: yuborilgan xatlarni yig'adi yoki ataylab xato beradi."""
    sent, fail, delay = [], None, 0

    def __init__(self, host, port, timeout=None):
        if FakeSMTP.delay:
            time.sleep(FakeSMTP.delay)
        if FakeSMTP.fail:
            raise FakeSMTP.fail

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def starttls(self):
        pass

    def login(self, user, password):
        pass

    def send_message(self, msg):
        FakeSMTP.sent.append(msg)


@pytest.fixture
def smtp(app, monkeypatch):
    import smtplib
    FakeSMTP.sent, FakeSMTP.fail, FakeSMTP.delay = [], None, 0
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    app.config.update(SMTP_HOST="smtp.test", SMTP_USER="u", SMTP_PASSWORD="p", MAIL_SYNC=True)
    return FakeSMTP


def test_A10_reset_mail_sent_via_smtp(app, browser, smtp):
    assert browser().post("/forgot", {"email": M1}).status_code == 302
    assert len(smtp.sent) == 1 and smtp.sent[0]["To"] == M1
    assert "/reset/" in smtp.sent[0].get_content()


@pytest.mark.parametrize("error", ["OSError", "SMTPAuthenticationError"])
def test_A10_smtp_failure_does_not_leak_or_crash(app, browser, smtp, error):
    import smtplib
    smtp.fail = OSError("Connection refused") if error == "OSError" else smtplib.SMTPAuthenticationError(535, b"bad")
    b = browser()
    r1 = b.post("/forgot", {"email": M1})                       # mavjud email, xat yuborilmaydi
    msg1 = b.get("/login").get_data(as_text=True)
    r2 = b.post("/forgot", {"email": "yoq@restoran.local"})     # mavjud bo'lmagan email
    msg2 = b.get("/login").get_data(as_text=True)
    assert r1.status_code == r2.status_code == 302              # 500 emas, javob bir xil
    assert "tiklash havolasi yuborildi" in msg1 and "tiklash havolasi yuborildi" in msg2
    rows = audit_rows(app, "mail_send", "failure")
    assert rows and rows[-1]["details"] == f"error:{type(smtp.fail).__name__}"
    with app.app_context():                                     # token va SMTP paroli auditda yo'q (D2)
        dump = " ".join(str(v) for row in get_db().execute("SELECT * FROM audit_log") for v in row)
    assert "/reset/" not in dump and "bad" not in dump


def test_A10_slow_smtp_does_not_reveal_existing_email_by_timing(app, browser, smtp):
    app.config["MAIL_SYNC"] = False                             # production rejimi: fon oqimida yuboriladi
    smtp.delay = 1.5
    b = browser()
    t0 = time.monotonic()
    assert b.post("/forgot", {"email": M1}).status_code == 302
    assert time.monotonic() - t0 < 1.0                          # javob SMTP'ni kutmaydi


# --------------------------------------------------------------------------- 2FA tuzatishlari
def _enable_totp(app, email):
    secret = pyotp.random_base32()
    with app.app_context():
        db = get_db()
        db.execute("UPDATE users SET totp_secret=?, totp_last_step=NULL WHERE email=?", (secret, email))
        db.commit()
    return secret


def _login_with_totp(browser, email, secret):
    b = browser()
    b.login(email)
    assert b.post("/login/2fa", {"code": pyotp.TOTP(secret).now()}).status_code == 302
    return b


def _user_row(app, email):
    with app.app_context():
        return get_db().execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()


def _wrong_code(secret):
    now = {pyotp.TOTP(secret).at(time.time() + d) for d in (-30, 0, 30)}
    return next(c for c in (f"{i:06d}" for i in range(1000)) if c not in now)


def test_A9_regenerate_backup_codes_bruteforce_locked(app, browser):
    secret = _enable_totp(app, M1)
    b = _login_with_totp(browser, M1, secret)
    with app.app_context():
        before = [r[0] for r in get_db().execute("SELECT code_hash FROM backup_codes WHERE user_id=?", (uid(app, M1),))]
    bad = _wrong_code(secret)
    for _ in range(5):
        b.post("/account/2fa/backup-codes", {"code": bad})
    assert _user_row(app, M1)["locked_until"]                  # 5 ta xatodan keyin blok (hisoblagich nolga qaytadi)
    # blok davrida to'g'ri kod ham rad etiladi
    r = b.post("/account/2fa/backup-codes", {"code": pyotp.TOTP(secret).now()})
    assert r.status_code == 302 and "Zaxira" not in r.get_data(as_text=True)
    with app.app_context():
        after = [r[0] for r in get_db().execute("SELECT code_hash FROM backup_codes WHERE user_id=?", (uid(app, M1),))]
    assert after == before                                      # kodlar almashtirilmadi
    assert audit_rows(app, "backup_codes_regenerate", "failure")
    assert audit_rows(app, "backup_codes_regenerate", "denied")


def test_A9_disable_2fa_wrong_codes_count_as_failed_logins(app, browser):
    secret = _enable_totp(app, M1)
    b = _login_with_totp(browser, M1, secret)
    bad = _wrong_code(secret)
    for _ in range(5):
        b.post("/account/2fa/disable", {"password": PASSWORD, "code": bad})
    assert _user_row(app, M1)["locked_until"]
    assert _user_row(app, M1)["totp_secret"] == secret          # 2FA o'chmadi


def test_A9_enabling_2fa_closes_other_sessions(app, browser):
    import json
    from restoran.security import sha256_hex
    phone, laptop = browser(), browser()
    phone.login(M1)
    laptop.login(M1)
    assert laptop.get("/account/2fa/setup").status_code == 200
    with app.app_context():
        data = json.loads(get_db().execute("SELECT data FROM sessions WHERE id_hash=?",
                                           (sha256_hex(laptop.cookie()),)).fetchone()["data"])
    before = laptop.cookie()
    r = laptop.post("/account/2fa/setup", {"code": pyotp.TOTP(data["totp_setup_secret"]).now()})
    assert r.status_code == 200 and _user_row(app, M1)["totp_secret"]
    assert laptop.cookie() != before and laptop.get("/dashboard").status_code == 200
    assert phone.get("/dashboard").status_code == 302           # eski (ehtimol o'g'irlangan) sessiya yopildi


def test_A9_disabling_2fa_closes_other_sessions(app, browser):
    secret = _enable_totp(app, M1)
    phone = _login_with_totp(browser, M1, secret)
    with app.app_context():                                     # keyingi kod oynasini kutmaslik uchun
        get_db().execute("UPDATE users SET totp_last_step=NULL WHERE email=?", (M1,)); get_db().commit()
    laptop = _login_with_totp(browser, M1, secret)
    with app.app_context():
        get_db().execute("UPDATE users SET totp_last_step=NULL WHERE email=?", (M1,)); get_db().commit()
    r = laptop.post("/account/2fa/disable", {"password": PASSWORD, "code": pyotp.TOTP(secret).now()})
    assert r.status_code == 302 and _user_row(app, M1)["totp_secret"] is None
    assert laptop.get("/dashboard").status_code == 200
    assert phone.get("/dashboard").status_code == 302


def test_A9_google_only_user_can_disable_2fa_after_recent_login(app, browser, monkeypatch, google_keys):
    import json
    from restoran.security import sha256_hex
    good, _ = google_keys
    b = browser()
    _google_flow(b, monkeypatch, lambda n: make_token(good, nonce=n), FakeJWKS(good.public_key()))
    email = "yangi.mijoz@gmail.com"
    assert _user_row(app, email)["password_hash"] is None
    secret = _enable_totp(app, email)
    with app.app_context():                                     # kirish vaqtini 11 daqiqa oldinga surish
        db = get_db()
        row = db.execute("SELECT data FROM sessions WHERE id_hash=?", (sha256_hex(b.cookie()),)).fetchone()
        data = json.loads(row["data"]); data["auth_time"] -= 660
        db.execute("UPDATE sessions SET data=? WHERE id_hash=?", (json.dumps(data), sha256_hex(b.cookie())))
        db.commit()
    b.post("/account/2fa/disable", {"code": pyotp.TOTP(secret).now()})
    assert _user_row(app, email)["totp_secret"] == secret       # eski kirish: rad etildi
    assert audit_rows(app, "totp_disable", "denied")
    with app.app_context():
        data["auth_time"] += 660
        get_db().execute("UPDATE sessions SET data=? WHERE id_hash=?", (json.dumps(data), sha256_hex(b.cookie())))
        get_db().execute("UPDATE users SET totp_last_step=NULL WHERE email=?", (email,))
        get_db().commit()
    b.post("/account/2fa/disable", {"code": pyotp.TOTP(secret).now()})
    assert _user_row(app, email)["totp_secret"] is None         # yaqinda kirgan: o'chirildi


def test_A9_same_totp_code_accepted_only_once_even_with_stale_row(app):
    from restoran import totp
    secret = _enable_totp(app, M1)
    with app.app_context():
        stale = get_db().execute("SELECT * FROM users WHERE email=?", (M1,)).fetchone()
        code = pyotp.TOTP(secret).now()
        assert totp.verify_user_totp(stale, code) is True
        assert totp.verify_user_totp(stale, code) is False      # parallel so'rov eski qatorni ko'rsa ham


def test_A9_backup_code_accepted_without_dash_and_only_once(app, browser):
    from restoran import totp
    _enable_totp(app, M1)
    with app.app_context():
        codes = totp.generate_backup_codes(uid(app, M1))
    plain = codes[0].replace("-", "").upper()
    b = browser()
    b.login(M1)
    assert b.post("/login/2fa", {"code": plain}).status_code == 302
    assert b.get("/dashboard").status_code == 200
    b2 = browser()
    b2.login(M1)
    assert b2.post("/login/2fa", {"code": codes[0]}).status_code == 401


# --------------------------------------------------------------------------- Brevo HTTPS API
class FakeResp:
    def __init__(self, code):
        self.status_code = code


@pytest.fixture
def brevo(app, monkeypatch):
    import requests
    calls = {"sent": [], "code": 201, "exc": None}

    def fake_post(url, json=None, headers=None, timeout=None):
        if calls["exc"]:
            raise calls["exc"]
        calls["sent"].append({"url": url, "json": json, "headers": headers})
        return FakeResp(calls["code"])
    monkeypatch.setattr(requests, "post", fake_post)
    app.config.update(BREVO_API_KEY="test-kalit", MAIL_SYNC=True,
                      MAIL_FROM="Restoran buyurtma tizimi <bot@example.com>", SMTP_HOST="")
    return calls


def test_A10_reset_mail_sent_via_brevo_api(app, browser, brevo):
    assert browser().post("/forgot", {"email": M1}).status_code == 302
    assert len(brevo["sent"]) == 1
    sent = brevo["sent"][0]
    assert sent["url"].startswith("https://api.brevo.com/")
    assert sent["headers"]["api-key"] == "test-kalit"
    assert sent["json"]["sender"] == {"name": "Restoran buyurtma tizimi", "email": "bot@example.com"}
    assert sent["json"]["to"] == [{"email": M1}] and "/reset/" in sent["json"]["textContent"]


@pytest.mark.parametrize("mode", ["http401", "timeout"])
def test_A10_brevo_failure_audited_without_leak(app, browser, brevo, mode):
    import requests
    if mode == "http401":
        brevo["code"] = 401
    else:
        brevo["exc"] = requests.Timeout("timeout")
    b = browser()
    r1 = b.post("/forgot", {"email": M1})
    r2 = b.post("/forgot", {"email": "yoq@restoran.local"})
    assert r1.status_code == r2.status_code == 302
    rows = audit_rows(app, "mail_send", "failure")
    assert rows and rows[-1]["details"] in ("error:MailApiError", "error:Timeout")
    with app.app_context():
        dump = " ".join(str(v) for row in get_db().execute("SELECT * FROM audit_log") for v in row)
    assert "test-kalit" not in dump and "/reset/" not in dump


# --------------------------------------------------------------------------- Rolni almashtirish (C5)
def _roles_of(app, email):
    with app.app_context():
        return [r[0] for r in get_db().execute(
            "SELECT r.name FROM user_roles ur JOIN roles r ON r.id=ur.role_id "
            "JOIN users u ON u.id=ur.user_id WHERE u.email=? ORDER BY r.id", (email,))]


def test_C5_role_assignment_replaces_old_role(app, browser):
    victim = browser()
    victim.login(M1)
    admin = browser()
    admin.login(ADMIN)
    assert _roles_of(app, M1) == ["mijoz"]
    r = admin.post(f"/admin/users/{uid(app, M1)}/roles", {"action": "set", "role": "ofitsiant"})
    assert r.status_code == 302
    assert _roles_of(app, M1) == ["ofitsiant"]                  # eski "mijoz" roli qolmadi
    assert victim.get("/dashboard").status_code == 302          # foydalanuvchi qayta kirishi kerak
    rows = audit_rows(app, "role_change", "success")
    assert rows and rows[-1]["details"].startswith("mijoz->ofitsiant")


def test_C5_multiple_roles_collapse_to_one(app, browser):
    with app.app_context():
        db = get_db()
        db.execute("INSERT INTO user_roles(user_id, role_id) SELECT ?, id FROM roles WHERE name='menejer'",
                   (uid(app, M1),))
        db.commit()
    assert _roles_of(app, M1) == ["mijoz", "menejer"] or sorted(_roles_of(app, M1)) == ["menejer", "mijoz"]
    admin = browser()
    admin.login(ADMIN)
    assert "bir nechta rol" in admin.get("/admin/users").get_data(as_text=True)
    admin.post(f"/admin/users/{uid(app, M1)}/roles", {"action": "set", "role": "mijoz"})
    assert _roles_of(app, M1) == ["mijoz"]


def test_C5_old_grant_revoke_actions_rejected(app, browser):
    admin = browser()
    admin.login(ADMIN)
    for action in ("grant", "revoke", ""):
        r = admin.post(f"/admin/users/{uid(app, M1)}/roles", {"action": action, "role": "menejer"})
        assert r.status_code == 400
    assert _roles_of(app, M1) == ["mijoz"]
    assert admin.post(f"/admin/users/{uid(app, M1)}/roles", {"action": "set", "role": "yoq-rol"}).status_code == 400
