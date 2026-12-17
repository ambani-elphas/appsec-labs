# Lab: SQL injection

**OWASP Top 10:** A03:2021 Injection · **CWE:** [CWE-89](https://cwe.mitre.org/data/definitions/89.html)

A small shop (users and products in SQLite) written three ways:

| File | Approach |
|---|---|
| `vulnerable.py` | User input pasted into SQL with f-strings |
| `fixed.py` | Bound parameters, allowlisted sort columns, escaped `LIKE` wildcards, numbers parsed as numbers |
| `orm.py` | SQLAlchemy 2.x: three common ORM escape hatches that are injectable, each with a safe twin |

## The attacks

Each one is a test in `tests/test_sqli.py`, shown working against the vulnerable code and failing against the fix.

| Attack | Where | What the attacker gets |
|---|---|---|
| UNION login bypass | `login` | Logged in as admin, even though the password is checked in Python with a constant-time compare |
| UNION data theft | product search | Every username, email and password hash |
| Boolean `OR` | product search | Unreleased products the shop hides |
| Blind `ORDER BY` | sort parameter | The admin password hash, one character at a time, from result order alone |
| Numeric injection | `get_product(id)` | Same as above, with no quote needed to break out |
| Second-order | `change_email` | Every account's email, so password resets go to the attacker |

Two of these are worth slowing down for.

**The login bypass works even though the code "does it right".** `vulnerable.login` fetches the user row by name and verifies the scrypt hash in Python. The textbook `admin' --` payload fails against it, and a reviewer might stop there. But the attacker controls the query, so they make it return a row of their own: `nobody' UNION SELECT 1, 'admin', 'admin', '<salt>', '<hash of a password they chose>' --`. The hash check passes, because it is checking the attacker's hash.

**Second-order injection.** Registration uses parameters, so the username `mallory' OR '1'='1` is stored exactly as typed. Later, `change_email` reads that username back out of the database and pastes it into an `UPDATE`, on the theory that data from its own database is trusted. The `WHERE` clause becomes `username = 'mallory' OR '1'='1'`, and every user's email changes to the attacker's. Data is not safe because of where it came from: it is safe when it is bound as a parameter.

## The fix

1. **Bind values as parameters.** `conn.execute("... WHERE username = ?", (username,))`. The database receives the SQL and the value separately, so the value can never become code. This one rule stops every value-based attack above.
2. **Allowlist identifiers.** Column names in `ORDER BY` cannot be parameters. `fixed.search_products` maps the user's choice (`name`, `price`, `price_desc`) to a complete pre-written query and rejects anything else.
3. **Escape `LIKE` wildcards.** Parameters stop injection but `%` and `_` still act as wildcards inside a `LIKE` pattern. `escape_like` plus `ESCAPE '\'` makes a search for `%` find a literal percent sign. In SQLAlchemy, use `.contains(term, autoescape=True)`.
4. **Parse numbers as numbers.** `int(product_id, 10)` before the query: `5 OR 1=1` never reaches the database.
5. **Key updates on what the session holds.** `change_email` updates `WHERE id = ?` with the logged-in user's id, not a name looked up and re-pasted.

A test parses `fixed.py` with Python's `ast` module and fails if any `execute()` call is given an f-string, a concatenation or a `.format()` result. It is a cheap guard rail against someone "just quickly" adding a dynamic query later. The same check flags all four dynamic queries in `vulnerable.py`. Semgrep and CodeQL catch the same pattern in CI on real projects.

## ORM pitfalls

An ORM builds parameterised SQL for you, until you use one of its raw-SQL escape hatches:

| Pitfall | Safe version |
|---|---|
| `session.execute(text(f"... LIKE '%{term}%'"))` | `text("... LIKE :pattern").bindparams(pattern=...)` |
| `.order_by(text(sort))` | Look the column up in a dict of model attributes |
| `.filter(text(f"category = '{c}'"))` | `.where(Product.category == c)` |

The tests run the same UNION, blind `ORDER BY` and boolean payloads through the SQLAlchemy versions.

## Run it

```bash
pip install -r requirements-dev.txt
pytest tests/test_sqli.py -v
python -m sqli.demo        # every attack, vulnerable vs fixed, side by side
```

## Limitations

- SQLite only. The injection techniques carry over to PostgreSQL and MySQL, but payload syntax differs (comment styles, `information_schema` instead of `sqlite_master`, stacked queries in some drivers). Python's `sqlite3.execute` refuses multiple statements, which is why `1; DROP TABLE users` is not shown working here; drivers that allow stacked queries make that possible too.
- Least privilege is the second layer: the app's database user should not be able to read tables it doesn't need, so a missed injection leaks less.
