PRAGMA foreign_keys = ON;

-- ===== Foydalanuvchilar va rollar (RBAC) =====
CREATE TABLE IF NOT EXISTS users (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    email            TEXT NOT NULL UNIQUE COLLATE NOCASE,
    full_name        TEXT NOT NULL,
    password_hash    TEXT,                 -- Argon2id; Google-only foydalanuvchida NULL
    google_sub       TEXT UNIQUE,          -- Google 'sub' claim
    is_active        INTEGER NOT NULL DEFAULT 1,
    failed_logins    INTEGER NOT NULL DEFAULT 0,
    locked_until     TEXT,                 -- ISO vaqt; brute-force bloklash
    totp_secret      TEXT,                 -- 2FA yoqilgan bo'lsa
    totp_last_step   INTEGER,              -- TOTP kodini qayta ishlatishga qarshi
    manager_pin_hash TEXT,                 -- Argon2id; faqat menejer uchun
    pin_failed       INTEGER NOT NULL DEFAULT 0,
    pin_locked_until TEXT,
    created_at       TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS roles (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS permissions (
    id   INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE          -- masalan 'order:update'
);

CREATE TABLE IF NOT EXISTS role_permissions (
    role_id       INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    permission_id INTEGER NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
    PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE IF NOT EXISTS user_roles (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, role_id)
);

-- ===== Server tomonidagi sessiyalar =====
CREATE TABLE IF NOT EXISTS sessions (
    id_hash     TEXT PRIMARY KEY,      -- cookie qiymatining SHA-256 xeshi (cookie o'zi saqlanmaydi)
    user_id     INTEGER REFERENCES users(id) ON DELETE CASCADE,  -- NULL = anonim sessiya
    data        TEXT NOT NULL DEFAULT '{}',
    created_at  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    ip          TEXT,
    user_agent  TEXT
);

CREATE TABLE IF NOT EXISTS backup_codes (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    used_at   TEXT
);

CREATE TABLE IF NOT EXISTS password_resets (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,   -- SHA-256(token); token o'zi saqlanmaydi
    expires_at TEXT NOT NULL,
    used_at    TEXT
);

CREATE TABLE IF NOT EXISTS login_attempts_ip (
    ip           TEXT PRIMARY KEY,
    failures     INTEGER NOT NULL DEFAULT 0,
    window_start TEXT NOT NULL
);

-- ===== Audit =====
CREATE TABLE IF NOT EXISTS audit_log (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    ts       TEXT NOT NULL,
    user_id  INTEGER,
    email    TEXT,
    ip       TEXT,
    action   TEXT NOT NULL,
    resource TEXT,
    result   TEXT NOT NULL,           -- success / failure / denied
    details  TEXT
);

-- ===== Variant resurslari: restoran =====
CREATE TABLE IF NOT EXISTS restaurant_tables (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    number    INTEGER NOT NULL UNIQUE,
    seats     INTEGER NOT NULL DEFAULT 4,
    waiter_id INTEGER REFERENCES users(id) ON DELETE SET NULL   -- ABAC atributi
);

CREATE TABLE IF NOT EXISTS menu_items (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    name      TEXT NOT NULL,
    category  TEXT NOT NULL,
    price     INTEGER NOT NULL,          -- so'm
    available INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS orders (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    table_id             INTEGER NOT NULL REFERENCES restaurant_tables(id),
    customer_id          INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_by           INTEGER NOT NULL REFERENCES users(id),
    status               TEXT NOT NULL DEFAULT 'new',  -- new, preparing, ready, served, paid, cancelled
    note                 TEXT,
    discount_percent     INTEGER NOT NULL DEFAULT 0,
    discount_approved_by INTEGER REFERENCES users(id),
    discount_requested_by INTEGER REFERENCES users(id),
    discount_reason      TEXT,
    created_at           TEXT NOT NULL,
    updated_at           TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS order_items (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id     INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
    menu_item_id INTEGER NOT NULL REFERENCES menu_items(id),
    qty          INTEGER NOT NULL CHECK (qty > 0),
    unit_price   INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_orders_table ON orders(table_id);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts);
