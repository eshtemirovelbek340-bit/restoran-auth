"""Administrator paneli (C5): rollar, bloklash, faol sessiyalar, audit jurnali."""
from flask import Blueprint, abort, g, redirect, render_template, request, url_for

from .flashing import flash
from .authz import any_permission, deny, permission_required
from .db import get_db
from .security import audit
from .sessions import destroy_all_user_sessions

bp = Blueprint("admin", __name__, url_prefix="/admin")


def _target_user(user_id):
    user = get_db().execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    if user is None:
        abort(404)
    return user


@bp.route("/users")
@permission_required("user:read")
def users():
    db = get_db()
    rows = db.execute(
        "SELECT u.*, GROUP_CONCAT(r.name, ', ') AS roles, "
        "(SELECT COUNT(*) FROM sessions s WHERE s.user_id=u.id) AS session_count "
        "FROM users u LEFT JOIN user_roles ur ON ur.user_id=u.id LEFT JOIN roles r ON r.id=ur.role_id "
        "GROUP BY u.id ORDER BY u.id").fetchall()
    roles = db.execute("SELECT * FROM roles ORDER BY id").fetchall()
    return render_template("admin/users.html", users=rows, all_roles=roles)


@bp.route("/users/<int:user_id>/roles", methods=["POST"])
@permission_required("role:assign")
def change_role(user_id):
    target = _target_user(user_id)
    # C5: o'z rolini o'zi o'zgartira olmaydi (privilege escalation / o'zini qulflab qo'yishga qarshi)
    if target["id"] == g.user["id"]:
        deny(f"user:{user_id}", "self-role-change")
    # Rol ALMASHTIRILADI (qo'shilmaydi): foydalanuvchida har doim aynan bitta rol bo'ladi.
    # Eski "berish/olish" ikki xil xavf tug'dirardi: ortiqcha huquqlar yig'ilishi (mijoz+ofitsiant,
    # menejer+admin - eng kam imtiyoz va SoD buziladi) va oxirgi rol olinsa rolsiz qolish.
    if request.form.get("action") != "set":
        abort(400)
    role_name = request.form.get("role", "")
    db = get_db()
    role = db.execute("SELECT * FROM roles WHERE name=?", (role_name,)).fetchone()
    if role is None:
        abort(400)
    old = [r["name"] for r in db.execute(
        "SELECT r.name FROM user_roles ur JOIN roles r ON r.id=ur.role_id WHERE ur.user_id=? ORDER BY r.id",
        (user_id,))]
    if old == [role_name]:
        flash(f"{target['email']} allaqachon '{role_name}' rolida.", "info")
        return redirect(url_for("admin.users"))
    db.execute("DELETE FROM user_roles WHERE user_id=?", (user_id,))
    db.execute("INSERT INTO user_roles(user_id, role_id) VALUES (?,?)", (user_id, role["id"]))
    db.commit()
    # Ruxsatlar har so'rovda bazadan o'qiladi, shunga qaramay foydalanuvchi qayta kirishga majbur qilinadi
    closed = destroy_all_user_sessions(user_id)
    audit("role_change", resource=f"user:{user_id}",
          details=f"{'+'.join(old) or '-'}->{role_name}; sessions_closed:{closed}")
    flash(f"{target['email']}: rol {', '.join(old) or '—'} → {role_name}. Foydalanuvchi qayta kirishi kerak.",
          "success")
    return redirect(url_for("admin.users"))


@bp.route("/users/<int:user_id>/block", methods=["POST"])
@permission_required("user:block")
def block_user(user_id):
    target = _target_user(user_id)
    if target["id"] == g.user["id"]:
        deny(f"user:{user_id}", "self-block")
    active = 0 if request.form.get("action") == "block" else 1
    db = get_db()
    db.execute("UPDATE users SET is_active=?, failed_logins=0, locked_until=NULL WHERE id=?",
               (active, user_id))
    db.commit()
    n = destroy_all_user_sessions(user_id) if not active else 0
    audit("user_block" if not active else "user_unblock", resource=f"user:{user_id}",
          details=f"sessions_closed:{n}")
    flash(f"{target['email']} {'bloklandi' if not active else 'blokdan chiqarildi'}.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/sessions")
@permission_required("session:manage")
def sessions():
    rows = get_db().execute(
        "SELECT s.id_hash, s.created_at, s.last_seen, s.ip, s.user_agent, u.email, u.id AS user_id "
        "FROM sessions s JOIN users u ON u.id=s.user_id ORDER BY s.last_seen DESC").fetchall()
    return render_template("admin/sessions.html", sessions=rows, current_hash=g.session.id_hash)


@bp.route("/sessions/<id_hash>/revoke", methods=["POST"])
@permission_required("session:manage")
def revoke_session(id_hash):
    db = get_db()
    row = db.execute("SELECT user_id FROM sessions WHERE id_hash=?", (id_hash,)).fetchone()
    if row is None:
        abort(404)
    db.execute("DELETE FROM sessions WHERE id_hash=?", (id_hash,))
    db.commit()
    audit("session_revoke", resource=f"user:{row['user_id']}")
    flash("Sessiya bekor qilindi.", "success")
    return redirect(url_for("admin.sessions"))


@bp.route("/audit")
@permission_required("audit:read")
def audit_log():
    result = request.args.get("result", "")
    q = "SELECT * FROM audit_log "
    params = ()
    if result in ("success", "failure", "denied"):
        q += "WHERE result=? "
        params = (result,)
    rows = get_db().execute(q + "ORDER BY id DESC LIMIT 300", params).fetchall()
    return render_template("admin/audit.html", rows=rows, result=result)


@bp.route("/matrix")
@any_permission("user:read", "audit:read")
def matrix():
    db = get_db()
    roles = [r["name"] for r in db.execute("SELECT name FROM roles ORDER BY id")]
    perms = [p["name"] for p in db.execute("SELECT name FROM permissions ORDER BY name")]
    granted = {(r["role"], r["perm"]) for r in db.execute(
        "SELECT r.name role, p.name perm FROM role_permissions rp JOIN roles r ON r.id=rp.role_id "
        "JOIN permissions p ON p.id=rp.permission_id")}
    return render_template("admin/matrix.html", matrix_roles=roles, perms=perms, granted=granted)
