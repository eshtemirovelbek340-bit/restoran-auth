"""Avtorizatsiya: RBAC (C1-C2), obyekt darajasi (C3) va ABAC (C4).

Deny by default: har bir endpoint @public, @login_required yoki @permission_required
bilan aniq belgilanishi SHART. Belgilanmagan endpoint avtomatik 403 qaytaradi.
"""
from functools import wraps

from flask import abort, current_app, g, redirect, request, url_for

from .db import get_db
from .security import audit
from .sessions import destroy_session

PUBLIC = "public"
LOGIN = "login"


# ---------------------------------------------------------------------------
# Dekoratorlar (endpoint'ga qoida biriktiradi; tekshiruv enforce_access'da)
# ---------------------------------------------------------------------------
def public(view):
    view._access = (PUBLIC, ())
    return view


def login_required(view):
    view._access = (LOGIN, ())
    return view


def permission_required(*perms):
    """Barcha ko'rsatilgan ruxsatlar talab qilinadi. Bittasi kifoya bo'lsa: any_permission."""
    def deco(view):
        view._access = ("all", perms)
        return view
    return deco


def any_permission(*perms):
    def deco(view):
        view._access = ("any", perms)
        return view
    return deco


# ---------------------------------------------------------------------------
# Foydalanuvchi, rol va ruxsatlarni HAR SO'ROVDA bazadan yuklash
# (rol olib tashlansa yoki blok qilinsa - darhol kuchga kiradi)
# ---------------------------------------------------------------------------
def load_user():
    g.user = None
    g.roles = frozenset()
    g.permissions = frozenset()
    uid = g.session.user_id
    if not uid:
        return
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if user is None or not user["is_active"]:
        destroy_session()
        return
    g.user = user
    g.roles = frozenset(r["name"] for r in db.execute(
        "SELECT r.name FROM roles r JOIN user_roles ur ON ur.role_id=r.id WHERE ur.user_id=?", (uid,)))
    g.permissions = frozenset(r["name"] for r in db.execute(
        "SELECT DISTINCT p.name FROM permissions p "
        "JOIN role_permissions rp ON rp.permission_id=p.id "
        "JOIN user_roles ur ON ur.role_id=rp.role_id WHERE ur.user_id=?", (uid,)))


def has_perm(perm: str) -> bool:
    return perm in g.permissions


def deny(resource: str | None = None, reason: str = "permission"):
    audit("access_denied", resource=resource or request.path, result="denied", details=reason)
    abort(403)


def enforce_access():
    """before_request: deny by default."""
    if request.endpoint is None:
        return  # 404
    if request.endpoint == "static":
        return
    view = current_app.view_functions.get(request.endpoint)
    rule = getattr(view, "_access", None)
    if rule is None:
        # Qoida belgilanmagan endpoint - xavfsiz tomonga: rad etiladi
        deny(reason="no-access-rule")
    kind, perms = rule
    if kind == PUBLIC:
        return
    if g.user is None:
        if request.method == "GET":
            return redirect(url_for("auth.login", next=request.full_path.rstrip("?")))
        abort(401)
    if kind == LOGIN:
        return
    if kind == "all" and not all(p in g.permissions for p in perms):
        deny(reason="missing:" + ",".join(p for p in perms if p not in g.permissions))
    if kind == "any" and not any(p in g.permissions for p in perms):
        deny(reason="missing-any:" + ",".join(perms))


# ---------------------------------------------------------------------------
# C3 + C4: obyekt darajasidagi va atributga asoslangan qoidalar
# ---------------------------------------------------------------------------
MODIFIABLE_STATUSES = ("new", "preparing")


def get_order_with_table(order_id: int):
    return get_db().execute(
        "SELECT o.*, t.number AS table_number, t.waiter_id AS table_waiter_id "
        "FROM orders o JOIN restaurant_tables t ON t.id=o.table_id WHERE o.id=?",
        (order_id,),
    ).fetchone()


def can_view_order(order) -> bool:
    uid = g.user["id"]
    if has_perm("order:read_all"):
        return True
    if has_perm("order:read_kitchen") and order["status"] in ("new", "preparing", "ready"):
        return True
    if has_perm("order:read_table") and order["table_waiter_id"] == uid:
        return True
    if has_perm("order:read_own") and order["customer_id"] == uid:
        return True
    return False


def can_modify_order(order) -> bool:
    """ABAC qoidasi (C4):

      ruxsat(update, buyurtma) =
            (has_perm('order:update_all'))                                  -- menejer
         OR (has_perm('order:update_table')
             AND stol(buyurtma).waiter_id = foydalanuvchi.id                -- egalik atributi
             AND buyurtma.status IN ('new','preparing'))                    -- holat atributi
    """
    if has_perm("order:update_all"):
        return order["status"] not in ("paid", "cancelled")
    return (
        has_perm("order:update_table")
        and order["table_waiter_id"] is not None
        and order["table_waiter_id"] == g.user["id"]
        and order["status"] in MODIFIABLE_STATUSES
    )


def can_act_on_table_order(order) -> bool:
    """Xizmat ko'rsatish/to'lov/chegirma: menejer yoki shu stol ofitsianti."""
    if has_perm("order:update_all"):
        return True
    return order["table_waiter_id"] is not None and order["table_waiter_id"] == g.user["id"]


def can_use_table(table) -> bool:
    """Ofitsiant faqat o'z stoliga buyurtma ochadi."""
    if has_perm("table:read_all"):
        return True
    return table["waiter_id"] == g.user["id"]


def require(condition: bool, resource: str, reason: str = "abac"):
    if not condition:
        deny(resource, reason)
