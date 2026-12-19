"""JWT issuing and verification done properly, with PyJWT.

1. The server decides the algorithm. `algorithms=[...]` is pinned per key, so `alg` in the
   header can only ever select something the server already allows for that key.
2. Asymmetric keys are loaded as key objects, never passed around as bytes that could be
   mistaken for an HMAC secret. (PyJWT 2.x also refuses a PEM public key as an HMAC secret.)
3. HMAC secrets must be at least 32 random bytes. The issuer refuses anything shorter.
4. exp, iat, iss, aud and sub are required and checked, with a small clock-skew allowance.
"""
import secrets
import time
from dataclasses import dataclass

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

ISSUER = "https://auth.shop.example"
AUDIENCE = "shop-api"
LEEWAY_S = 30
REQUIRED = ["exp", "iat", "iss", "aud", "sub"]


class WeakSecretError(ValueError):
    pass


@dataclass
class RS256Keys:
    private_key: rsa.RSAPrivateKey

    @classmethod
    def generate(cls):
        return cls(rsa.generate_private_key(public_exponent=65537, key_size=2048))

    @property
    def public_key(self):
        return self.private_key.public_key()

    @property
    def public_pem(self) -> bytes:
        """What a real service publishes (e.g. in its JWKS). An attacker has this too."""
        return self.public_key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def new_hs256_secret() -> bytes:
    return secrets.token_bytes(32)


def check_secret(secret: bytes) -> bytes:
    if len(secret) < 32:
        raise WeakSecretError("HS256 secrets must be at least 32 random bytes (RFC 7518 section 3.2)")
    return secret


def _claims(sub: str, role: str, ttl_s: int, now: float | None) -> dict:
    now = int(now if now is not None else time.time())
    return {"sub": sub, "role": role, "iss": ISSUER, "aud": AUDIENCE, "iat": now, "exp": now + ttl_s}


def issue_rs256(keys: RS256Keys, sub: str, role: str = "customer", ttl_s: int = 900, now=None) -> str:
    return jwt.encode(_claims(sub, role, ttl_s, now), keys.private_key, algorithm="RS256")


def verify_rs256(token: str, keys: RS256Keys) -> dict:
    return jwt.decode(token, keys.public_key, algorithms=["RS256"], audience=AUDIENCE, issuer=ISSUER,
                      leeway=LEEWAY_S, options={"require": REQUIRED})


def issue_hs256(secret: bytes, sub: str, role: str = "customer", ttl_s: int = 900, now=None) -> str:
    return jwt.encode(_claims(sub, role, ttl_s, now), check_secret(secret), algorithm="HS256")


def verify_hs256(token: str, secret: bytes) -> dict:
    return jwt.decode(token, check_secret(secret), algorithms=["HS256"], audience=AUDIENCE, issuer=ISSUER,
                      leeway=LEEWAY_S, options={"require": REQUIRED})
