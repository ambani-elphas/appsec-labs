"""A small shop database shared by every version of the lab: users and products in SQLite."""
import hashlib
import hmac
import os
import sqlite3

SCHEMA = """
CREATE TABLE users (
    id            INTEGER PRIMARY KEY,
    username      TEXT UNIQUE NOT NULL,
    role          TEXT NOT NULL DEFAULT 'customer',
    salt          TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    email         TEXT NOT NULL
);
CREATE TABLE products (
    id       INTEGER PRIMARY KEY,
    name     TEXT NOT NULL,
    category TEXT NOT NULL,
    price    REAL NOT NULL,
    hidden   INTEGER NOT NULL DEFAULT 0
);
"""

# scrypt with small parameters so the tests stay fast. Use the stronger settings from the
# password-hashing study (crypto-primitives-benchmark, docs/password-hashing.md) in production.
SCRYPT = {"n": 2**12, "r": 8, "p": 1, "dklen": 32}


def hash_password(password: str, salt: bytes | None = None) -> tuple[str, str]:
    salt = salt or os.urandom(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, **SCRYPT)
    return salt.hex(), digest.hex()


def verify_password(password: str, salt_hex: str, hash_hex: str) -> bool:
    _, candidate = hash_password(password, bytes.fromhex(salt_hex))
    return hmac.compare_digest(candidate, hash_hex)


USERS = [
    ("admin", "admin", "S3cure-admin-pass!", "admin@shop.example"),
    ("alice", "customer", "alice-pass-1", "alice@example.com"),
    ("bob", "customer", "bob-pass-2", "bob@example.com"),
]
PRODUCTS = [
    ("Red mug", "kitchen", 9.5, 0),
    ("Blue mug", "kitchen", 9.5, 0),
    ("Tea towel", "kitchen", 4.0, 0),
    ("Desk lamp", "office", 32.0, 0),
    ("Prototype headphones", "audio", 199.0, 1),   # unreleased: must never appear in search
]


def connect(path: str = ":memory:") -> sqlite3.Connection:
    """Create and seed a fresh database. Each test gets its own."""
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    for username, role, password, email in USERS:
        salt, digest = hash_password(password)
        conn.execute("INSERT INTO users (username, role, salt, password_hash, email) VALUES (?, ?, ?, ?, ?)",
                     (username, role, salt, digest, email))
    conn.executemany("INSERT INTO products (name, category, price, hidden) VALUES (?, ?, ?, ?)", PRODUCTS)
    conn.commit()
    return conn
