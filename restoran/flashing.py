"""Flash xabarlar server sessiyasida saqlanadi (Flask'ning imzolangan cookie-sessiyasi ishlatilmaydi)."""
from flask import g


def flash(message: str, category: str = "info"):
    g.session.data.setdefault("_flashes", []).append([category, message])
    g.session.modified = True


def get_flashed_messages(with_categories: bool = False):
    sess = getattr(g, "session", None)
    if sess is None or not sess.data.get("_flashes"):
        return []
    msgs = sess.pop("_flashes")
    return [tuple(m) for m in msgs] if with_categories else [m[1] for m in msgs]
