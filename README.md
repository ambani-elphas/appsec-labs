# appsec-labs

[![Tests](https://github.com/ambani-elphas/appsec-labs/actions/workflows/tests.yml/badge.svg)](https://github.com/ambani-elphas/appsec-labs/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Hands-on web security labs. Each one puts a vulnerable version and a fixed version of the same feature side by side, and the tests run real attack payloads against both, so the fix is proven rather than claimed.

| Lab | Vulnerability | Status |
|---|---|---|
| [ssrf](ssrf/) | Server-Side Request Forgery: cloud metadata theft, local file reads, redirect and DNS-rebinding bypasses | Done |
| [sqli](sqli/) | SQL injection: UNION login bypass, data theft, blind `ORDER BY`, second-order; parameterised queries and ORM pitfalls | Done |
| [jwtlab](jwtlab/) | JWT attacks: `alg=none`, RS256→HS256 key confusion, offline cracking of weak HMAC secrets, unchecked expiry and audience | Done |

## Run

Python 3.12+.

```bash
pip install -r requirements-dev.txt
pytest -v
```

Each lab's README explains the attack, why the obvious fix falls short, what the real fix does, and how to run a manual demo.

## Safety

Everything runs on localhost against fake services with fake credentials. The vulnerable code is deliberately unsafe: don't deploy it, and only test systems you are authorised to test.

## License

[MIT](LICENSE)
