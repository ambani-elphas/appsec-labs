"""Shop data access written the dangerous way: user input pasted into SQL strings.

Every function here is exploitable. The tests show how.
"""
import sqlite3

from .db import hash_password, verify_password


def login(conn: sqlite3.Connection, username: str, password: str):
    """Looks careful: the password is checked in Python with a constant-time compare, not in SQL.
    It is still a full authentication bypass, because the attacker controls which row comes back."""
    row = conn.execute(
        f"SELECT id, username, role, salt, password_hash FROM users WHERE username = '{username}'"
    ).fetchone()
    if row and verify_password(password, row["salt"], row["password_hash"]):
        return {"id": row["id"], "username": row["username"], "role": row["role"]}
    return None


def search_products(conn: sqlite3.Connection, term: str, sort: str = "name"):
    """Public product search. Hidden products must not appear."""
    return [dict(r) for r in conn.execute(
        f"SELECT id, name, category, price FROM products "
        f"WHERE hidden = 0 AND name LIKE '%{term}%' ORDER BY {sort}"
    )]


def get_product(conn: sqlite3.Connection, product_id: str):
    """Numeric parameter: there are no quotes to break out of, so no quote is needed to inject."""
    row = conn.execute(f"SELECT id, name, price FROM products WHERE hidden = 0 AND id = {product_id}").fetchone()
    return dict(row) if row else None


def register(conn: sqlite3.Connection, username: str, password: str, email: str):
    """Written with parameters, so registration itself is safe. The danger comes later."""
    salt, digest = hash_password(password)
    cur = conn.execute("INSERT INTO users (username, salt, password_hash, email) VALUES (?, ?, ?, ?)",
                       (username, salt, digest, email))
    conn.commit()
    return cur.lastrowid


def change_email(conn: sqlite3.Connection, user_id: int, new_email: str):
    """Second-order injection: the username came out of our own database, so it 'must be safe'.
    It went in safely, but it was never sanitised data, just stored attacker input."""
    username = conn.execute("SELECT username FROM users WHERE id = ?", (user_id,)).fetchone()["username"]
    conn.execute(f"UPDATE users SET email = '{new_email}' WHERE username = '{username}'")
    conn.commit()
