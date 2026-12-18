"""HTTP-facing helpers."""
from app.db import get_user


def user_profile(conn, user_id: int) -> dict:
    row = get_user(conn, user_id)
    if row is None:
        return {}
    return {"id": row[0], "name": row[1]}
