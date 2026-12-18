"""Data access using bound parameters only."""
import sqlite3


def connect(path: str) -> sqlite3.Connection:
    return sqlite3.connect(path)


def get_user(conn: sqlite3.Connection, user_id: int):
    return conn.execute("SELECT id, name FROM users WHERE id = ?", (user_id,)).fetchone()
