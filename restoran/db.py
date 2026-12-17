"""SQLite ulanishi, sxema va boshlang'ich (RBAC) ma'lumotlar."""
import os
import sqlite3
from datetime import datetime, timezone

import click
from flask import current_app, g

# ---------------------------------------------------------------------------
# C1: ruxsatlar matritsasi (rol x amal x resurs). Bazaga shu yerdan yoziladi.
# ---------------------------------------------------------------------------
ROLES = {
    "mijoz": "Mijoz: menyuni ko'radi, o'z buyurtmasini beradi va kuzatadi",
    "ofitsiant": "Ofitsiant: faqat o'ziga biriktirilgan stollar buyurtmalari bilan ishlaydi",
    "oshpaz": "Oshpaz: oshxona navbatini ko'radi va tayyorlash holatini o'zgartiradi",
    "menejer": "Menejer: menyu, stollar, barcha buyurtmalar, chegirmani PIN bilan tasdiqlash",
    "admin": "Tizim administratori: foydalanuvchilar, rollar, sessiyalar va audit",
}

ROLE_PERMISSIONS = {
    "mijoz": [
        "menu:read",
        "order:create_own",
        "order:read_own",
        "order:cancel_own",
    ],
    "ofitsiant": [
        "menu:read",
        "table:read_assigned",
        "order:create_table",
        "order:read_table",
        "order:update_table",
        "order:serve",
        "order:pay",
        "discount:request",
    ],
    "oshpaz": [
        "menu:read",
        "order:read_kitchen",
        "order:kitchen_status",
    ],
    "menejer": [
        "menu:read",
        "menu:manage",
        "table:read_all",
        "table:assign",
        "order:read_all",
        "order:update_all",
        "order:create_table",
        "order:serve",
        "order:pay",
        "discount:request",
        "discount:approve",
        "audit:read",
    ],
    "admin": [
        "user:read",
        "user:block",
        "role:assign",
        "session:manage",
        "audit:read",
    ],
}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def now_iso() -> str:
    return utcnow().isoformat(timespec="seconds")


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = get_db()
    with current_app.open_resource("schema.sql") as f:
        db.executescript(f.read().decode("utf-8"))
    for name, desc in ROLES.items():
        db.execute("INSERT OR IGNORE INTO roles(name, description) VALUES (?, ?)", (name, desc))
    for role, perms in ROLE_PERMISSIONS.items():
        role_id = db.execute("SELECT id FROM roles WHERE name=?", (role,)).fetchone()["id"]
        for p in perms:
            db.execute("INSERT OR IGNORE INTO permissions(name) VALUES (?)", (p,))
            pid = db.execute("SELECT id FROM permissions WHERE name=?", (p,)).fetchone()["id"]
            db.execute(
                "INSERT OR IGNORE INTO role_permissions(role_id, permission_id) VALUES (?, ?)",
                (role_id, pid),
            )
    db.commit()


def seed_demo(password: str, manager_pin: str):
    """Demo foydalanuvchilar, stollar va menyu."""
    from .security import hash_password

    db = get_db()
    users = [
        ("admin@restoran.local", "Tizim Admini", ["admin"]),
        ("menejer@restoran.local", "Menejer Karimov", ["menejer"]),
        ("ofitsiant1@restoran.local", "Ofitsiant Aliyev", ["ofitsiant"]),
        ("ofitsiant2@restoran.local", "Ofitsiant Valiyev", ["ofitsiant"]),
        ("oshpaz@restoran.local", "Oshpaz Rahimov", ["oshpaz"]),
        ("mijoz1@restoran.local", "Mijoz Sobirov", ["mijoz"]),
        ("mijoz2@restoran.local", "Mijoz Toshmatova", ["mijoz"]),
    ]
    pw_hash = hash_password(password)
    for email, name, roles in users:
        if db.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone():
            continue
        cur = db.execute(
            "INSERT INTO users(email, full_name, password_hash, created_at) VALUES (?,?,?,?)",
            (email, name, pw_hash, now_iso()),
        )
        for r in roles:
            db.execute(
                "INSERT INTO user_roles(user_id, role_id) SELECT ?, id FROM roles WHERE name=?",
                (cur.lastrowid, r),
            )
    db.execute(
        "UPDATE users SET manager_pin_hash=? WHERE email='menejer@restoran.local'",
        (hash_password(manager_pin),),
    )
    w1 = db.execute("SELECT id FROM users WHERE email='ofitsiant1@restoran.local'").fetchone()["id"]
    w2 = db.execute("SELECT id FROM users WHERE email='ofitsiant2@restoran.local'").fetchone()["id"]
    for num, waiter in [(1, w1), (2, w1), (3, w1), (4, w2), (5, w2), (6, w2), (7, None)]:
        db.execute(
            "INSERT OR IGNORE INTO restaurant_tables(number, seats, waiter_id) VALUES (?,?,?)",
            (num, 4, waiter),
        )
    if not db.execute("SELECT 1 FROM menu_items").fetchone():
        for name, cat, price in [
            ("Osh (to'y oshi)", "Asosiy taomlar", 45000),
            ("Lag'mon", "Asosiy taomlar", 38000),
            ("Manti (5 dona)", "Asosiy taomlar", 35000),
            ("Shashlik (qo'y go'shti)", "Kabob", 28000),
            ("Achchiq-chuchuk salat", "Salatlar", 15000),
            ("Sho'rva", "Sho'rvalar", 30000),
            ("Ko'k choy (choynak)", "Ichimliklar", 8000),
            ("Non", "Non", 5000),
        ]:
            db.execute(
                "INSERT INTO menu_items(name, category, price) VALUES (?,?,?)", (name, cat, price)
            )
    db.commit()


@click.command("init-db")
def init_db_command():
    """Jadvallarni yaratadi va RBAC matritsasini yozadi."""
    os.makedirs(current_app.instance_path, exist_ok=True)
    init_db()
    click.echo("Ma'lumotlar bazasi tayyor.")


@click.command("seed")
def seed_command():
    """Demo ma'lumotlar (parol va PIN .env dan olinadi)."""
    import secrets

    os.makedirs(current_app.instance_path, exist_ok=True)
    init_db()
    password = os.environ.get("DEMO_PASSWORD") or ("Demo-" + secrets.token_urlsafe(9))
    pin = os.environ.get("DEMO_MANAGER_PIN") or f"{secrets.randbelow(10**6):06d}"
    seed_demo(password, pin)
    click.echo("Demo ma'lumotlar yaratildi.")
    if not os.environ.get("DEMO_PASSWORD"):
        click.echo(f"  Demo parol (bir marta ko'rsatiladi): {password}")
    if not os.environ.get("DEMO_MANAGER_PIN"):
        click.echo(f"  Menejer PIN (bir marta ko'rsatiladi): {pin}")


def init_app(app):
    app.teardown_appcontext(close_db)
    app.cli.add_command(init_db_command)
    app.cli.add_command(seed_command)
