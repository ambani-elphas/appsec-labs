"""The same shop data access, fixed. Rules applied everywhere:

1. Values go in as bound parameters (`?`), never into the SQL text.
2. Identifiers (column names for ORDER BY) cannot be parameters, so they come from a fixed
   allowlist that maps user choices to complete, pre-written queries.
3. LIKE wildcards in user input are escaped, so `%` and `_` match literally.
4. Numbers are parsed as numbers before they reach the database.

Every SQL string in this module is a literal. tests/test_sqli.py checks that with the AST.
"""
import sqlite3

from .db import hash_password, verify_password

LOGIN_SQL = "SELECT id, username, role, salt, password_hash FROM users WHERE username = ?"

_SEARCH_BASE = ("SELECT id, name, category, price FROM products "
                "WHERE hidden = 0 AND name LIKE ? ESCAPE '\\' ORDER BY ")
SEARCH_SQL = {
    "name": _SEARCH_BASE + "name, id",
    "price": _SEARCH_BASE + "price, id",
    "price_desc": _SEARCH_BASE + "price DESC, id",
}
PRODUCT_SQL = "SELECT id, name, price FROM products WHERE hidden = 0 AND id = ?"
REGISTER_SQL = "INSERT INTO users (username, salt, password_hash, email) VALUES (?, ?, ?, ?)"
CHANGE_EMAIL_SQL = "UPDATE users SET email = ? WHERE id = ?"


def login(conn: sqlite3.Connection, username: str, password: str):
    row = conn.execute(LOGIN_SQL, (username,)).fetchone()
    if row and verify_password(password, row["salt"], row["password_hash"]):
        return {"id": row["id"], "username": row["username"], "role": row["role"]}
    return None


def escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def search_products(conn: sqlite3.Connection, term: str, sort: str = "name"):
    if sort not in SEARCH_SQL:
        raise ValueError(f"unknown sort {sort!r}")
    return [dict(r) for r in conn.execute(SEARCH_SQL[sort], (f"%{escape_like(term)}%",))]


def get_product(conn: sqlite3.Connection, product_id: str):
    try:
        pid = int(product_id, 10)
    except (TypeError, ValueError):
        return None
    row = conn.execute(PRODUCT_SQL, (pid,)).fetchone()
    return dict(row) if row else None


def register(conn: sqlite3.Connection, username: str, password: str, email: str):
    salt, digest = hash_password(password)
    cur = conn.execute(REGISTER_SQL, (username, salt, digest, email))
    conn.commit()
    return cur.lastrowid


def change_email(conn: sqlite3.Connection, user_id: int, new_email: str):
    # Key the update on the id the session already holds, and bind both values.
    conn.execute(CHANGE_EMAIL_SQL, (new_email, user_id))
    conn.commit()
