"""Restoran resurslari: menyu, stollar, buyurtmalar, chegirma (variant 20)."""
from datetime import datetime, timedelta

from flask import Blueprint, abort, g, redirect, render_template, request, url_for

from .flashing import flash
from .authz import (any_permission, can_act_on_table_order, can_modify_order, can_use_table,
                    can_view_order, deny, get_order_with_table, has_perm, login_required,
                    permission_required, public, require)
from .db import get_db, now_iso, utcnow
from .security import audit, constant_delay, hash_password, verify_password

bp = Blueprint("orders", __name__)

STATUS_LABELS = {
    "new": "Yangi", "preparing": "Tayyorlanmoqda", "ready": "Tayyor",
    "served": "Berildi", "paid": "To'landi", "cancelled": "Bekor qilindi",
}
KITCHEN_FLOW = {"new": "preparing", "preparing": "ready"}
MAX_DISCOUNT = 50
PIN_MAX_FAILED = 5
PIN_LOCK_MINUTES = 15
WEAK_PINS = {"000000", "111111", "123456", "654321", "121212", "123123", "999999", "112233"}

# Menyu rasmlari: static/img/menu/<fayl>.jpg (Wikimedia Commons, mualliflar - credits.json).
# Rasm o'z serverimizda saqlanadi, shuning uchun CSP "img-src 'self'" o'zgarmaydi.
DISH_IMAGES = {
    "Osh (to'y oshi)": "osh", "Lag'mon": "lagmon", "Manti (5 dona)": "manti",
    "Shashlik (qo'y go'shti)": "shashlik", "Achchiq-chuchuk salat": "salat", "Sho'rva": "shorva",
    "Ko'k choy (choynak)": "choy", "Non": "non",
}
_credits_cache = None


def dish_credits():
    global _credits_cache
    if _credits_cache is None:
        import json, os
        path = os.path.join(bp.root_path, "static", "img", "menu", "credits.json")
        with open(path, encoding="utf-8") as fh:
            _credits_cache = json.load(fh)
    return _credits_cache


# ---------------------------------------------------------------------------
# Yordamchilar
# ---------------------------------------------------------------------------
def order_items(order_id):
    return get_db().execute(
        "SELECT oi.*, m.name FROM order_items oi JOIN menu_items m ON m.id=oi.menu_item_id "
        "WHERE oi.order_id=? ORDER BY oi.id", (order_id,)).fetchall()


def order_totals(order, items):
    subtotal = sum(i["qty"] * i["unit_price"] for i in items)
    discount = subtotal * order["discount_percent"] // 100
    return {"subtotal": subtotal, "discount": discount, "total": subtotal - discount}


def load_order_or_404(order_id):
    order = get_order_with_table(order_id)
    if order is None:
        abort(404)
    return order


def visible_orders_query():
    """C3: ro'yxat ham server tomonida filtrlanadi (faqat ruxsat etilgan yozuvlar)."""
    uid = g.user["id"]
    base = ("SELECT o.*, t.number AS table_number, t.waiter_id AS table_waiter_id, "
            "u.full_name AS customer_name FROM orders o "
            "JOIN restaurant_tables t ON t.id=o.table_id LEFT JOIN users u ON u.id=o.customer_id ")
    if has_perm("order:read_all"):
        return base + "ORDER BY o.id DESC", ()
    conds, params = [], []
    if has_perm("order:read_table"):
        conds.append("t.waiter_id=?")
        params.append(uid)
    if has_perm("order:read_kitchen"):
        conds.append("o.status IN ('new','preparing','ready')")
    if has_perm("order:read_own"):
        conds.append("o.customer_id=?")
        params.append(uid)
    if not conds:
        return base + "WHERE 0", ()
    return base + "WHERE " + " OR ".join(conds) + " ORDER BY o.id DESC", tuple(params)


def parse_items(form):
    """Formadan qty_<menu_id> maydonlarini o'qiydi; narx bazadan olinadi (mijozdan emas)."""
    db = get_db()
    items = []
    for key, val in form.items():
        if not key.startswith("qty_"):
            continue
        try:
            mid, qty = int(key[4:]), int(val or 0)
        except ValueError:
            continue
        if qty <= 0:
            continue
        if qty > 50:
            qty = 50
        m = db.execute("SELECT * FROM menu_items WHERE id=? AND available=1", (mid,)).fetchone()
        if m:
            items.append((m["id"], qty, m["price"]))
    return items


# ---------------------------------------------------------------------------
# Umumiy sahifalar
# ---------------------------------------------------------------------------
@bp.route("/")
@public
def index():
    if g.user:
        return redirect(url_for("orders.dashboard"))
    return redirect(url_for("orders.menu"))


@bp.route("/menu")
@public
def menu():
    # Anonim mehmon ham menyuni ko'radi (faqat o'qish)
    items = get_db().execute("SELECT * FROM menu_items ORDER BY category, name").fetchall()
    return render_template("orders/menu.html", items=items, images=DISH_IMAGES, credits=dish_credits())


@bp.route("/dashboard")
@login_required
def dashboard():
    sql, params = visible_orders_query()
    orders = get_db().execute(sql, params).fetchall()[:10]
    return render_template("orders/dashboard.html", orders=orders, labels=STATUS_LABELS)


# ---------------------------------------------------------------------------
# Buyurtmalar
# ---------------------------------------------------------------------------
@bp.route("/orders")
@any_permission("order:read_own", "order:read_table", "order:read_kitchen", "order:read_all")
def list_orders():
    sql, params = visible_orders_query()
    return render_template("orders/list.html", orders=get_db().execute(sql, params).fetchall(),
                           labels=STATUS_LABELS)


def _tables_for_new_order():
    db = get_db()
    if has_perm("order:create_table") and not has_perm("table:read_all"):
        return db.execute("SELECT * FROM restaurant_tables WHERE waiter_id=? ORDER BY number",
                          (g.user["id"],)).fetchall()
    return db.execute("SELECT * FROM restaurant_tables ORDER BY number").fetchall()


@bp.route("/orders/new", methods=["GET", "POST"])
@any_permission("order:create_own", "order:create_table")
def new_order():
    db = get_db()
    if request.method == "POST":
        try:
            table_id = int(request.form.get("table_id", ""))
        except ValueError:
            abort(400)
        table = db.execute("SELECT * FROM restaurant_tables WHERE id=?", (table_id,)).fetchone()
        if table is None:
            abort(404)
        if has_perm("order:create_table"):
            # ABAC: ofitsiant faqat o'z stoliga buyurtma ochadi
            require(can_use_table(table), f"table:{table_id}", "abac:not-assigned-table")
            customer_id = None
        else:
            customer_id = g.user["id"]       # mijoz har doim o'zi nomidan
        items = parse_items(request.form)
        if not items:
            flash("Kamida bitta taom tanlang.", "error")
            return redirect(url_for("orders.new_order"))
        now = now_iso()
        cur = db.execute(
            "INSERT INTO orders(table_id, customer_id, created_by, status, note, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (table_id, customer_id, g.user["id"], "new", request.form.get("note", "")[:200], now, now))
        for mid, qty, price in items:
            db.execute("INSERT INTO order_items(order_id, menu_item_id, qty, unit_price) VALUES (?,?,?,?)",
                       (cur.lastrowid, mid, qty, price))
        db.commit()
        audit("order_create", resource=f"order:{cur.lastrowid}", details=f"table:{table['number']}")
        flash(f"Buyurtma #{cur.lastrowid} yaratildi.", "success")
        return redirect(url_for("orders.view_order", order_id=cur.lastrowid))
    menu_items = db.execute("SELECT * FROM menu_items WHERE available=1 ORDER BY category, name").fetchall()
    return render_template("orders/new.html", tables=_tables_for_new_order(), menu_items=menu_items)


@bp.route("/orders/<int:order_id>")
@any_permission("order:read_own", "order:read_table", "order:read_kitchen", "order:read_all")
def view_order(order_id):
    order = load_order_or_404(order_id)
    require(can_view_order(order), f"order:{order_id}", "object-level")   # C3 / IDOR
    items = order_items(order_id)
    db = get_db()
    managers = db.execute(
        "SELECT u.id, u.full_name FROM users u JOIN user_roles ur ON ur.user_id=u.id "
        "JOIN roles r ON r.id=ur.role_id WHERE r.name='menejer' AND u.is_active=1 "
        "AND u.manager_pin_hash IS NOT NULL AND u.id<>?", (g.user["id"],)).fetchall()
    approver = None
    if order["discount_approved_by"]:
        approver = db.execute("SELECT full_name FROM users WHERE id=?",
                              (order["discount_approved_by"],)).fetchone()
    menu_items = db.execute("SELECT * FROM menu_items WHERE available=1 ORDER BY category, name").fetchall()
    return render_template(
        "orders/view.html", order=order, items=items, totals=order_totals(order, items),
        labels=STATUS_LABELS, can_modify=can_modify_order(order), can_act=can_act_on_table_order(order),
        managers=managers, approver=approver, menu_items=menu_items, max_discount=MAX_DISCOUNT,
        next_kitchen=KITCHEN_FLOW.get(order["status"]))


@bp.route("/orders/<int:order_id>/items", methods=["POST"])
@any_permission("order:update_table", "order:update_all")
def update_items(order_id):
    order = load_order_or_404(order_id)
    # C4 - ABAC: ofitsiant faqat o'z stollari buyurtmalarini o'zgartiradi
    require(can_modify_order(order), f"order:{order_id}", "abac:not-own-table-or-status")
    items = parse_items(request.form)
    if not items:
        flash("Buyurtmada kamida bitta taom bo'lishi kerak. Bekor qilish uchun 'Bekor qilish' tugmasi.", "error")
        return redirect(url_for("orders.view_order", order_id=order_id))
    db = get_db()
    db.execute("DELETE FROM order_items WHERE order_id=?", (order_id,))
    for mid, qty, price in items:
        db.execute("INSERT INTO order_items(order_id, menu_item_id, qty, unit_price) VALUES (?,?,?,?)",
                   (order_id, mid, qty, price))
    db.execute("UPDATE orders SET note=?, updated_at=? WHERE id=?",
               (request.form.get("note", order["note"] or "")[:200], now_iso(), order_id))
    db.commit()
    audit("order_update", resource=f"order:{order_id}")
    flash("Buyurtma yangilandi.", "success")
    return redirect(url_for("orders.view_order", order_id=order_id))


@bp.route("/orders/<int:order_id>/cancel", methods=["POST"])
@any_permission("order:cancel_own", "order:update_table", "order:update_all")
def cancel_order(order_id):
    order = load_order_or_404(order_id)
    allowed = can_modify_order(order) or (
        has_perm("order:cancel_own") and order["customer_id"] == g.user["id"] and order["status"] == "new")
    require(allowed, f"order:{order_id}", "abac:cancel")
    _set_status(order_id, "cancelled")
    audit("order_cancel", resource=f"order:{order_id}")
    flash("Buyurtma bekor qilindi.", "success")
    return redirect(url_for("orders.view_order", order_id=order_id))


def _set_status(order_id, status):
    db = get_db()
    db.execute("UPDATE orders SET status=?, updated_at=? WHERE id=?", (status, now_iso(), order_id))
    db.commit()


@bp.route("/orders/<int:order_id>/kitchen", methods=["POST"])
@permission_required("order:kitchen_status")
def kitchen_status(order_id):
    order = load_order_or_404(order_id)
    nxt = KITCHEN_FLOW.get(order["status"])
    require(nxt is not None, f"order:{order_id}", "state:not-in-kitchen")
    _set_status(order_id, nxt)
    audit("order_kitchen", resource=f"order:{order_id}", details=f"{order['status']}->{nxt}")
    return redirect(url_for("orders.kitchen"))


@bp.route("/orders/<int:order_id>/serve", methods=["POST"])
@permission_required("order:serve")
def serve_order(order_id):
    order = load_order_or_404(order_id)
    require(can_act_on_table_order(order) and order["status"] == "ready", f"order:{order_id}", "abac:serve")
    _set_status(order_id, "served")
    audit("order_serve", resource=f"order:{order_id}")
    return redirect(url_for("orders.view_order", order_id=order_id))


@bp.route("/orders/<int:order_id>/pay", methods=["POST"])
@permission_required("order:pay")
def pay_order(order_id):
    order = load_order_or_404(order_id)
    require(can_act_on_table_order(order) and order["status"] == "served", f"order:{order_id}", "abac:pay")
    _set_status(order_id, "paid")
    audit("order_pay", resource=f"order:{order_id}")
    return redirect(url_for("orders.view_order", order_id=order_id))


# ---------------------------------------------------------------------------
# O'ziga xos vazifa: chegirma faqat menejer PIN kodi bilan tasdiqlanadi
# ---------------------------------------------------------------------------
def _pin_locked(manager) -> bool:
    lu = manager["pin_locked_until"]
    return bool(lu and datetime.fromisoformat(lu) > utcnow())


@bp.route("/orders/<int:order_id>/discount", methods=["POST"])
@permission_required("discount:request")
def apply_discount(order_id):
    order = load_order_or_404(order_id)
    back = redirect(url_for("orders.view_order", order_id=order_id))
    # 1) Ofitsiant faqat o'z stoli buyurtmasiga chegirma so'raydi (ABAC)
    require(can_act_on_table_order(order) and order["status"] not in ("paid", "cancelled"),
            f"order:{order_id}", "abac:discount")
    try:
        percent = int(request.form.get("percent", ""))
        manager_id = int(request.form.get("manager_id", ""))
    except ValueError:
        abort(400)
    reason = request.form.get("reason", "").strip()[:200]
    pin = request.form.get("pin", "")
    if not 1 <= percent <= MAX_DISCOUNT or not reason:
        flash(f"Chegirma 1-{MAX_DISCOUNT}% oralig'ida va sabab bilan bo'lishi kerak.", "error")
        return back
    db = get_db()
    manager = db.execute(
        "SELECT u.* FROM users u JOIN user_roles ur ON ur.user_id=u.id JOIN roles r ON r.id=ur.role_id "
        "WHERE u.id=? AND r.name='menejer' AND u.is_active=1", (manager_id,)).fetchone()
    # 2) Tasdiqlovchi haqiqatan menejer bo'lishi va PIN o'rnatgan bo'lishi kerak
    if manager is None or not manager["manager_pin_hash"]:
        deny(f"order:{order_id}", "discount:approver-not-manager")
    # 3) Vazifalarni ajratish (SoD): so'rovchi o'zi tasdiqlay olmaydi
    if manager["id"] == g.user["id"]:
        deny(f"order:{order_id}", "discount:sod-self-approval")
    # 4) PIN brute-force himoyasi
    if _pin_locked(manager):
        audit("discount_pin", resource=f"order:{order_id}", result="failure", details="pin-locked")
        flash("Menejer PIN kodi ko'p xato tufayli vaqtincha bloklangan.", "error")
        return back
    if not verify_password(manager["manager_pin_hash"], pin):
        failed = manager["pin_failed"] + 1
        locked = None
        if failed >= PIN_MAX_FAILED:
            locked = (utcnow() + timedelta(minutes=PIN_LOCK_MINUTES)).isoformat(timespec="seconds")
            failed = 0
        db.execute("UPDATE users SET pin_failed=?, pin_locked_until=? WHERE id=?",
                   (failed, locked, manager["id"]))
        db.commit()
        audit("discount_pin", resource=f"order:{order_id}", result="failure",
              details=f"approver:{manager['id']}" + (" locked" if locked else ""))
        constant_delay()
        flash("Menejer PIN kodi noto'g'ri. Chegirma qo'llanmadi.", "error")
        return back
    db.execute("UPDATE users SET pin_failed=0, pin_locked_until=NULL WHERE id=?", (manager["id"],))
    db.execute(
        "UPDATE orders SET discount_percent=?, discount_approved_by=?, discount_requested_by=?, "
        "discount_reason=?, updated_at=? WHERE id=?",
        (percent, manager["id"], g.user["id"], reason, now_iso(), order_id))
    db.commit()
    audit("discount_approved", resource=f"order:{order_id}",
          details=f"percent:{percent} approver:{manager['id']} requester:{g.user['id']}")
    flash(f"{percent}% chegirma menejer {manager['full_name']} tomonidan tasdiqlandi.", "success")
    return back


@bp.route("/account/pin", methods=["GET", "POST"])
@permission_required("discount:approve")
def set_pin():
    if request.method == "POST":
        pin, confirm = request.form.get("pin", ""), request.form.get("confirm", "")
        if not verify_password(g.user["password_hash"], request.form.get("password", "")):
            audit("manager_pin_set", resource=f"user:{g.user['id']}", result="failure")
            flash("Joriy parol noto'g'ri.", "error")
        elif not (pin.isdigit() and len(pin) == 6) or pin != confirm:
            flash("PIN 6 ta raqamdan iborat bo'lishi va tasdiq bilan mos kelishi kerak.", "error")
        elif pin in WEAK_PINS or len(set(pin)) < 3:
            flash("Bu PIN juda oddiy.", "error")
        else:
            db = get_db()
            db.execute("UPDATE users SET manager_pin_hash=?, pin_failed=0, pin_locked_until=NULL WHERE id=?",
                       (hash_password(pin), g.user["id"]))
            db.commit()
            audit("manager_pin_set", resource=f"user:{g.user['id']}")
            flash("PIN kod saqlandi.", "success")
            return redirect(url_for("auth.account"))
    return render_template("orders/pin.html")


# ---------------------------------------------------------------------------
# Oshxona, stollar, menyu boshqaruvi
# ---------------------------------------------------------------------------
@bp.route("/kitchen")
@permission_required("order:read_kitchen")
def kitchen():
    db = get_db()
    orders = db.execute(
        "SELECT o.*, t.number AS table_number FROM orders o JOIN restaurant_tables t ON t.id=o.table_id "
        "WHERE o.status IN ('new','preparing','ready') ORDER BY o.id").fetchall()
    items = {o["id"]: order_items(o["id"]) for o in orders}
    return render_template("orders/kitchen.html", orders=orders, items=items, labels=STATUS_LABELS,
                           flow=KITCHEN_FLOW)


@bp.route("/tables")
@any_permission("table:read_assigned", "table:read_all")
def tables():
    db = get_db()
    q = ("SELECT t.*, u.full_name AS waiter_name FROM restaurant_tables t "
         "LEFT JOIN users u ON u.id=t.waiter_id ")
    if has_perm("table:read_all"):
        rows = db.execute(q + "ORDER BY t.number").fetchall()
    else:
        rows = db.execute(q + "WHERE t.waiter_id=? ORDER BY t.number", (g.user["id"],)).fetchall()
    waiters = db.execute(
        "SELECT u.id, u.full_name FROM users u JOIN user_roles ur ON ur.user_id=u.id "
        "JOIN roles r ON r.id=ur.role_id WHERE r.name='ofitsiant' AND u.is_active=1").fetchall()
    return render_template("orders/tables.html", tables=rows, waiters=waiters)


@bp.route("/tables/<int:table_id>/assign", methods=["POST"])
@permission_required("table:assign")
def assign_table(table_id):
    db = get_db()
    if not db.execute("SELECT 1 FROM restaurant_tables WHERE id=?", (table_id,)).fetchone():
        abort(404)
    raw = request.form.get("waiter_id", "")
    waiter_id = None
    if raw:
        waiter = db.execute(
            "SELECT u.id FROM users u JOIN user_roles ur ON ur.user_id=u.id JOIN roles r ON r.id=ur.role_id "
            "WHERE u.id=? AND r.name='ofitsiant'", (raw,)).fetchone()
        if not waiter:
            abort(400)
        waiter_id = waiter["id"]
    db.execute("UPDATE restaurant_tables SET waiter_id=? WHERE id=?", (waiter_id, table_id))
    db.commit()
    audit("table_assign", resource=f"table:{table_id}", details=f"waiter:{waiter_id}")
    flash("Stol biriktirildi.", "success")
    return redirect(url_for("orders.tables"))


@bp.route("/menu/manage", methods=["POST"])
@permission_required("menu:manage")
def add_menu_item():
    name = request.form.get("name", "").strip()[:80]
    category = request.form.get("category", "").strip()[:40] or "Boshqa"
    try:
        price = int(request.form.get("price", ""))
    except ValueError:
        price = 0
    if not name or price <= 0:
        flash("Nom va narx to'g'ri kiritilishi kerak.", "error")
        return redirect(url_for("orders.menu"))
    db = get_db()
    cur = db.execute("INSERT INTO menu_items(name, category, price) VALUES (?,?,?)", (name, category, price))
    db.commit()
    audit("menu_add", resource=f"menu:{cur.lastrowid}")
    return redirect(url_for("orders.menu"))


@bp.route("/menu/<int:item_id>/toggle", methods=["POST"])
@permission_required("menu:manage")
def toggle_menu_item(item_id):
    db = get_db()
    db.execute("UPDATE menu_items SET available=1-available WHERE id=?", (item_id,))
    db.commit()
    audit("menu_toggle", resource=f"menu:{item_id}")
    return redirect(url_for("orders.menu"))
