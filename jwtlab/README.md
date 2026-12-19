# Lab: JWT attacks

**OWASP Top 10:** A02:2021 Cryptographic Failures, A07:2021 Identification and Authentication Failures · **CWE:** [CWE-347](https://cwe.mitre.org/data/definitions/347.html) (improper verification of a cryptographic signature)

A JSON Web Token is `header.payload.signature`. The payload says who you are (`"sub": "alice", "role": "customer"`) and the signature is meant to prove the server wrote it. Every attack here turns `customer` into `admin` without the server's private key.

| File | What it is |
|---|---|
| `vulnerable.py` | A hand-written verifier with the mistakes several real libraries shipped in 2015 |
| `fixed.py` | Issuing and verifying with PyJWT, algorithms pinned and every claim checked |
| `attacks.py` | The three attacks, each using only what a real attacker has |
| `demo.py` | All three, side by side |

## The root cause

The token's own header contains `"alg"`, the algorithm the token claims it was signed with. A verifier that reads `alg` and then checks the signature *that way* lets the attacker choose the rules. The first two attacks both come from that.

## Attack 1: `alg=none`

The JWT standard defines an algorithm called `none`, meaning "unsigned". Set the header to `{"alg": "none"}`, edit the payload, drop the signature, and a verifier that honours the header skips the check entirely. Tests cover `none`, `None`, `NONE` and `nOnE`, because some filters only blocked the lowercase spelling.

## Attack 2: RS256 → HS256 key confusion

With RS256 the server signs with a private key and anyone can verify with the public key, which is published on purpose (often at `/.well-known/jwks.json`). With HS256 the same secret both signs and verifies.

The vulnerable verifier is handed "the key" as bytes, the public key PEM, and uses those bytes for whatever algorithm the header names. So the attacker:

1. downloads the public key,
2. sets `"alg": "HS256"`,
3. signs the forged payload with HMAC, using the public key PEM as the HMAC secret.

The verifier computes the same HMAC with the same bytes, and it matches. This is CVE-2015-9235 in `node-jsonwebtoken`, one of the libraries in Tim McLean's 2015 disclosure.

## Attack 3: weak HMAC secret

An HS256 token is a free offline guessing oracle. Take any one token, try `HMAC(candidate, header.payload)` for each word in a list, and compare with the signature. The server never sees a guess, so rate limiting and lockouts can't help. hashcat (mode 16500) and jwt_tool do this at millions of guesses per second. Once the secret is found, the attacker signs whatever they like. The lab cracks `shop-secret-2026` from a 16-word list in microseconds.

## The fix

`fixed.py` uses PyJWT and does four things:

1. **Pin the algorithm per key.** `jwt.decode(token, public_key, algorithms=["RS256"])`. The header can only choose among algorithms the server already allows, so `none` and `HS256` are rejected with `InvalidAlgorithmError`. This single argument stops attacks 1 and 2.
2. **Use key objects, not bytes.** The RSA public key is passed as a key object, so it can't be reused as an HMAC secret. PyJWT 2.x also refuses a PEM public key as an HMAC secret outright. A test checks that second layer separately.
3. **Require strong HMAC secrets.** At least 32 random bytes (`secrets.token_bytes(32)`), as RFC 7518 section 3.2 requires for HS256. The issuer refuses anything shorter. Better still, use RS256 or EdDSA when more than one service needs to verify tokens, so verifiers never hold a signing key.
4. **Check the claims.** `exp`, `iat`, `iss`, `aud` and `sub` are required. `iss` and `aud` must match, and there's a 30-second clock-skew allowance. The vulnerable verifier accepts tokens that expired an hour ago, tokens meant for a different service (`aud: billing-api`), and tokens with no expiry at all.

## Run it

```bash
pip install -r requirements-dev.txt
pytest tests/test_jwt.py -v
python -m jwtlab.demo
```

## Beyond this lab

- **`kid`, `jku` and `x5u` headers.** These let a token say *which* key to verify it with, or where to download that key from. They are the same root cause again: never fetch a key from a URL in the token, and treat `kid` as a lookup into your own key set, never a file path or SQL value.
- **Revocation.** A valid JWT stays valid until it expires. Keep lifetimes short (15 minutes here) and use refresh tokens that can be revoked.
- **Storage.** Tokens in `localStorage` are readable by any XSS on the page. An `HttpOnly`, `Secure`, `SameSite` cookie is harder to steal.
- **Library bugs still happen.** CVE-2022-21449 ("psychic signatures") let blank ECDSA signatures verify in Java 15-18. Keep JWT libraries patched. Dependabot is on for this repo.
