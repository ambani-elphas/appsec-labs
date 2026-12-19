"""A hand-rolled JWT verifier with the mistakes that real libraries shipped before they were fixed
(see CVE-2015-9235 in node-jsonwebtoken and the 2015 Auth0 disclosure covering several libraries).

The bug in every case is the same: the token decides how it should be checked.
"""
import base64
import hashlib
import hmac
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding


class InvalidToken(Exception):
    pass


def b64url_decode(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def verify(token: str, key: bytes) -> dict:
    """`key` is the RSA public key PEM for RS256 tokens, or the shared secret for HS256 tokens.

    Mistake 1: trusts the `alg` header. Mistake 2: treats `none` as a valid algorithm.
    Mistake 3: uses the same key bytes whatever the algorithm, so the RSA *public* key can be
    used as an HMAC secret. Mistake 4: never looks at exp, aud or iss.
    """
    try:
        header_b64, payload_b64, sig_b64 = token.split(".")
        header = json.loads(b64url_decode(header_b64))
        payload = json.loads(b64url_decode(payload_b64))
    except (ValueError, json.JSONDecodeError) as e:
        raise InvalidToken("malformed token") from e
    signing_input = f"{header_b64}.{payload_b64}".encode()
    alg = header.get("alg", "")

    if alg.lower() == "none":
        return payload                                                   # no signature needed at all
    if alg == "HS256":
        expected = hmac.new(key, signing_input, hashlib.sha256).digest()
        if not hmac.compare_digest(expected, b64url_decode(sig_b64)):
            raise InvalidToken("bad signature")
        return payload
    if alg == "RS256":
        public_key = serialization.load_pem_public_key(key)
        try:
            public_key.verify(b64url_decode(sig_b64), signing_input, padding.PKCS1v15(), hashes.SHA256())
        except InvalidSignature as e:
            raise InvalidToken("bad signature") from e
        return payload
    raise InvalidToken(f"unsupported alg {alg!r}")


def sign_hs256(payload: dict, secret: bytes, header: dict | None = None) -> str:
    """Helper used by the attacks (and by the vulnerable HS256 service to issue tokens)."""
    header = header or {"alg": "HS256", "typ": "JWT"}
    h = b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    p = b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    sig = hmac.new(secret, f"{h}.{p}".encode(), hashlib.sha256).digest()
    return f"{h}.{p}.{b64url_encode(sig)}"


def unsigned(payload: dict, alg: str = "none") -> str:
    h = b64url_encode(json.dumps({"alg": alg, "typ": "JWT"}).encode())
    p = b64url_encode(json.dumps(payload).encode())
    return f"{h}.{p}."
