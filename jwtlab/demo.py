"""Run the three JWT attacks against the vulnerable and fixed verifiers.

    python -m jwtlab.demo
"""
import jwt

from . import attacks, fixed, vulnerable


def attempt(name, fn):
    try:
        claims = fn()
        print(f"  {name:<11} ACCEPTED  sub={claims.get('sub')} role={claims.get('role')}")
    except (vulnerable.InvalidToken, jwt.PyJWTError, fixed.WeakSecretError) as e:
        print(f"  {name:<11} rejected  {type(e).__name__}: {e}")


def main():
    keys = fixed.RS256Keys.generate()
    token = fixed.issue_rs256(keys, "alice")
    print(f"alice's real token (RS256): {token[:48]}...\n")

    print("1. alg=none: strip the signature, set alg to none, make yourself admin")
    forged = attacks.forge_none(token)
    attempt("vulnerable", lambda: vulnerable.verify(forged, keys.public_pem))
    attempt("fixed", lambda: fixed.verify_rs256(forged, keys))

    print("\n2. Key confusion: sign with HS256 using the server's PUBLIC key as the secret")
    forged = attacks.forge_key_confusion(token, keys.public_pem)
    attempt("vulnerable", lambda: vulnerable.verify(forged, keys.public_pem))
    attempt("fixed", lambda: fixed.verify_rs256(forged, keys))

    print("\n3. Weak HS256 secret: crack it offline from one token, then sign anything")
    weak = b"shop-secret-2026"
    hs_token = vulnerable.sign_hs256({"sub": "alice", "role": "customer"}, weak)
    found = attacks.crack_hs256(hs_token, attacks.WORDLIST)
    print(f"  cracked secret: {found!r}")
    forged = vulnerable.sign_hs256({"sub": "admin", "role": "admin"}, found)
    attempt("vulnerable", lambda: vulnerable.verify(forged, weak))
    attempt("fixed", lambda: fixed.verify_hs256(forged, weak))
    secret = fixed.new_hs256_secret()
    print(f"  with a 32-byte random secret the wordlist finds: "
          f"{attacks.crack_hs256(fixed.issue_hs256(secret, 'alice'), attacks.WORDLIST)}")


if __name__ == "__main__":
    main()
