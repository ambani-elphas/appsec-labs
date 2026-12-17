"""SQL injection lab tests. Each payload is shown working against the vulnerable code and failing
against the fixed code, so the fix is proven rather than claimed."""
import ast
import pathlib
import sqlite3

import pytest
from sqlalchemy.orm import Session

from sqli import db, fixed, orm, vulnerable

ROOT = pathlib.Path(__file__).resolve().parent.parent


@pytest.fixture
def conn():
    c = db.connect()
    yield c
    c.close()


@pytest.fixture
def session(conn):
    with Session(orm.engine_for(conn)) as s:
        yield s


def admin_row(conn):
    return conn.execute("SELECT * FROM users WHERE username = 'admin'").fetchone()


# --- 1. Authentication bypass ---------------------------------------------------------------------

def test_both_versions_log_in_real_users(conn):
    for mod in (vulnerable, fixed):
        assert mod.login(conn, "alice", "alice-pass-1")["role"] == "customer"
        assert mod.login(conn, "alice", "wrong") is None


def test_classic_comment_payload_is_not_enough_here(conn):
    """`admin' --` returns the admin row, but the password is checked in Python, so it fails.
    That is why this code looks safe to a reviewer."""
    assert vulnerable.login(conn, "admin' --", "anything") is None


def test_union_payload_logs_in_as_admin(conn):
    """The attacker supplies the whole row, including a salt and hash for a password they chose."""
    salt, digest = db.hash_password("attacker-chosen")
    payload = f"nobody' UNION SELECT 1, 'admin', 'admin', '{salt}', '{digest}' --"
    session = vulnerable.login(conn, payload, "attacker-chosen")
    assert session == {"id": 1, "username": "admin", "role": "admin"}
    assert fixed.login(conn, payload, "attacker-chosen") is None


# --- 2. UNION-based data theft through search -----------------------------------------------------

UNION_SEARCH = "zzz' UNION SELECT id, username, email, password_hash FROM users --"


def test_union_search_dumps_users_table(conn):
    leaked = vulnerable.search_products(conn, UNION_SEARCH)
    assert {"admin", "alice", "bob"} <= {r["name"] for r in leaked}
    assert admin_row(conn)["password_hash"] in {r["price"] for r in leaked}
    assert fixed.search_products(conn, UNION_SEARCH) == []


def test_boolean_payload_reveals_hidden_products(conn):
    payload = "' OR hidden = 1 --"
    assert "Prototype headphones" in {r["name"] for r in vulnerable.search_products(conn, payload)}
    assert fixed.search_products(conn, payload) == []


def test_apostrophes_break_the_vulnerable_query(conn):
    with pytest.raises(sqlite3.OperationalError):
        vulnerable.search_products(conn, "children's")
    assert fixed.search_products(conn, "children's") == []


def test_like_wildcards_are_literal_in_fixed(conn):
    assert len(vulnerable.search_products(conn, "%")) == 4   # every visible product
    assert fixed.search_products(conn, "%") == []            # no product name contains '%'
    assert fixed.search_products(conn, "_ug") == []
    assert [r["name"] for r in fixed.search_products(conn, "mug")] == ["Blue mug", "Red mug"]


def test_benign_search_results_match(conn):
    for term in ("mug", "lamp", "", "towel"):
        for sort in ("name", "price"):
            a = vulnerable.search_products(conn, term, sort + ", id")
            b = fixed.search_products(conn, term, sort)
            assert a == b


# --- 3. Blind injection through ORDER BY ----------------------------------------------------------

def order_oracle(search, conn_or_session, condition):
    """True/false oracle: the result order flips depending on `condition`."""
    sort = f"(CASE WHEN ({condition}) THEN price ELSE -price END), id"
    names = [r["name"] for r in search(conn_or_session, "", sort)]
    return names[0] == "Tea towel"   # cheapest first only when the condition is true


def extract_admin_hash_prefix(search, target, n=6):
    """Read the admin password hash one hex digit at a time, using nothing but result order."""
    out = ""
    for i in range(1, n + 1):
        for ch in "0123456789abcdef":
            cond = f"SELECT substr(password_hash, {i}, 1) FROM users WHERE username = 'admin'"
            if order_oracle(search, target, f"({cond}) = '{ch}'"):
                out += ch
                break
    return out


def test_order_by_blind_extraction(conn):
    stolen = extract_admin_hash_prefix(vulnerable.search_products, conn)
    assert stolen == admin_row(conn)["password_hash"][:6]
    with pytest.raises(ValueError):
        fixed.search_products(conn, "", "(CASE WHEN 1=1 THEN price ELSE name END)")


# --- 4. Numeric parameters need no quotes ---------------------------------------------------------

def test_numeric_injection(conn):
    assert vulnerable.get_product(conn, "5") is None                                    # hidden
    assert vulnerable.get_product(conn, "5 OR 1=1")["name"] == "Red mug"
    leak = vulnerable.get_product(conn, "0 UNION SELECT id, username, password_hash FROM users WHERE role = 'admin'")
    assert leak["price"] == admin_row(conn)["password_hash"]
    yes = vulnerable.get_product(conn, "1 AND (SELECT count(*) FROM users WHERE role = 'admin') = 1")
    no = vulnerable.get_product(conn, "1 AND (SELECT count(*) FROM users WHERE role = 'admin') = 2")
    assert yes and not no                                                               # boolean oracle
    for payload in ("5 OR 1=1", "0 UNION SELECT 1, 2, 3", "1 AND 1=1", "1e0", "0x1", "1; DROP TABLE users"):
        assert fixed.get_product(conn, payload) is None
    assert fixed.get_product(conn, "1")["name"] == "Red mug"
    assert fixed.get_product(conn, "5") is None


# --- 5. Second-order injection --------------------------------------------------------------------

def test_second_order_injection_takes_over_every_account(conn):
    """The username is stored safely at signup. Later, a different function trusts it."""
    attacker = vulnerable.register(conn, "mallory' OR '1'='1", "pw", "mallory@evil.example")
    vulnerable.change_email(conn, attacker, "mallory@evil.example")
    emails = {r["username"]: r["email"] for r in conn.execute("SELECT username, email FROM users")}
    assert emails["admin"] == "mallory@evil.example"   # password reset links now go to the attacker
    assert len(set(emails.values())) == 1


def test_second_order_fixed(conn):
    attacker = fixed.register(conn, "mallory' OR '1'='1", "pw", "mallory@evil.example")
    fixed.change_email(conn, attacker, "new@evil.example")
    emails = {r["username"]: r["email"] for r in conn.execute("SELECT username, email FROM users")}
    assert emails["admin"] == "admin@shop.example"
    assert emails["mallory' OR '1'='1"] == "new@evil.example"


# --- 6. ORM pitfalls ------------------------------------------------------------------------------

def test_orm_text_fstring_is_injectable(session, conn):
    leaked = orm.search_text_unsafe(session, UNION_SEARCH)
    assert admin_row(conn)["password_hash"] in {r["price"] for r in leaked}
    assert orm.search_text_safe(session, UNION_SEARCH) == []
    assert [r["name"] for r in orm.search_text_safe(session, "mug")] == ["Red mug", "Blue mug"]


def test_orm_order_by_text_is_injectable(session, conn):
    assert extract_admin_hash_prefix(orm.search_order_unsafe, session, n=4) == admin_row(conn)["password_hash"][:4]
    with pytest.raises(ValueError):
        orm.search_order_safe(session, "", "(CASE WHEN 1=1 THEN price ELSE name END)")
    assert [r["name"] for r in orm.search_order_safe(session, "", "price_desc")][0] == "Desk lamp"


def test_orm_filter_text_is_injectable(session):
    payload = "x' OR hidden = 1 OR '1'='1"
    assert "Prototype headphones" in {r["name"] for r in orm.filter_text_unsafe(session, payload)}
    assert orm.filter_safe(session, payload) == []
    assert [r["name"] for r in orm.filter_safe(session, "office")] == ["Desk lamp"]


def test_orm_contains_autoescape(session):
    assert orm.search_order_safe(session, "%", "name") == []


# --- 7. Guard rail: fixed.py never builds SQL from strings ---------------------------------------

def test_fixed_module_executes_only_constant_sql():
    """Every execute() in fixed.py must take a literal, a module-level constant, or an entry of a
    constant dict, never an f-string, concatenation or .format() call."""
    tree = ast.parse((ROOT / "sqli" / "fixed.py").read_text())
    constants = {t.id for node in tree.body if isinstance(node, ast.Assign) for t in node.targets
                 if isinstance(t, ast.Name) and t.id.isupper()}
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, "attr", "") == "execute"]
    assert calls
    for call in calls:
        sql = call.args[0]
        ok = (isinstance(sql, ast.Constant)
              or (isinstance(sql, ast.Name) and sql.id in constants)
              or (isinstance(sql, ast.Subscript) and isinstance(sql.value, ast.Name) and sql.value.id in constants))
        assert ok, f"line {call.lineno}: SQL built at runtime"


def test_guard_rail_catches_the_vulnerable_module():
    tree = ast.parse((ROOT / "sqli" / "vulnerable.py").read_text())
    fstring_calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
                     and getattr(n.func, "attr", "") == "execute" and isinstance(n.args[0], ast.JoinedStr)]
    assert len(fstring_calls) >= 4
