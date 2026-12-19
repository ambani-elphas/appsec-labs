"""JWT lab tests: every attack is shown succeeding against the vulnerable verifier and failing
against the fixed one."""
import time

import jwt
import pytest

from jwtlab import attacks, fixed, vulnerable
from jwtlab.vulnerable import InvalidToken


@pytest.fixture(scope="module")
def keys():
    return fixed.RS256Keys.generate()


@pytest.fixture
def alice_rs(keys):
    return fixed.issue_rs256(keys, "alice")


# --- normal use -----------------------------------------------------------------------------------

def test_both_accept_a_genuine_token(keys, alice_rs):
    assert vulnerable.verify(alice_rs, keys.public_pem)["sub"] == "alice"
    claims = fixed.verify_rs256(alice_rs, keys)
    assert (claims["sub"], claims["role"], claims["aud"]) == ("alice", "customer", fixed.AUDIENCE)


def test_both_reject_an_edited_payload(keys, alice_rs):
    header, _, sig = alice_rs.split(".")
    body = attacks.b64url_encode(b'{"sub":"admin","role":"admin"}')
    tampered = f"{header}.{body}.{sig}"
    with pytest.raises(InvalidToken):
        vulnerable.verify(tampered, keys.public_pem)
    with pytest.raises(jwt.InvalidSignatureError):
        fixed.verify_rs256(tampered, keys)


# --- attack 1: alg=none ---------------------------------------------------------------------------

@pytest.mark.parametrize("spelling", ["none", "None", "NONE", "nOnE"])
def test_alg_none(keys, alice_rs, spelling):
    forged = attacks.forge_none(alice_rs, spelling)
    assert forged.endswith(".")                                   # no signature at all
    assert vulnerable.verify(forged, keys.public_pem)["role"] == "admin"
    with pytest.raises(jwt.InvalidAlgorithmError):
        fixed.verify_rs256(forged, keys)


# --- attack 2: RS256 -> HS256 key confusion -------------------------------------------------------

def test_key_confusion(keys, alice_rs):
    """The attacker needs only the public key, which the server publishes on purpose."""
    forged = attacks.forge_key_confusion(alice_rs, keys.public_pem)
    assert jwt.get_unverified_header(forged)["alg"] == "HS256"
    assert vulnerable.verify(forged, keys.public_pem)["role"] == "admin"
    with pytest.raises(jwt.InvalidAlgorithmError):
        fixed.verify_rs256(forged, keys)


def test_pyjwt_also_refuses_a_public_key_as_hmac_secret(keys):
    """Second layer: even a caller who mistakenly allows HS256 cannot use the PEM as the secret."""
    with pytest.raises(jwt.InvalidKeyError):
        jwt.encode({"sub": "admin"}, keys.public_pem, algorithm="HS256")


# --- attack 3: weak HMAC secret -------------------------------------------------------------------

def test_weak_secret_is_cracked_offline_and_forged():
    weak = b"shop-secret-2026"                                       # 16 bytes, guessable
    token = vulnerable.sign_hs256({"sub": "alice", "role": "customer"}, weak)
    t0 = time.perf_counter()
    found = attacks.crack_hs256(token, attacks.WORDLIST)
    assert found == weak
    assert time.perf_counter() - t0 < 1.0
    forged = vulnerable.sign_hs256({"sub": "admin", "role": "admin"}, found)
    assert vulnerable.verify(forged, weak)["role"] == "admin"


def test_fixed_refuses_weak_secrets():
    for weak in (b"secret", b"shop-secret-2026", b"x" * 31):
        with pytest.raises(fixed.WeakSecretError):
            fixed.issue_hs256(weak, "alice")
        with pytest.raises(fixed.WeakSecretError):
            fixed.verify_hs256("a.b.c", weak)


def test_random_secret_is_not_in_any_wordlist():
    secret = fixed.new_hs256_secret()
    token = fixed.issue_hs256(secret, "alice")
    assert len(secret) == 32
    assert attacks.crack_hs256(token, attacks.WORDLIST) is None
    assert fixed.verify_hs256(token, secret)["sub"] == "alice"


# --- claims the vulnerable verifier never checks ---------------------------------------------------

def test_expired_token(keys):
    old = fixed.issue_rs256(keys, "alice", ttl_s=60, now=time.time() - 3600)
    assert vulnerable.verify(old, keys.public_pem)["sub"] == "alice"   # accepted forever
    with pytest.raises(jwt.ExpiredSignatureError):
        fixed.verify_rs256(old, keys)


def test_clock_skew_leeway(keys):
    just_expired = fixed.issue_rs256(keys, "alice", ttl_s=60, now=time.time() - 70)
    assert fixed.verify_rs256(just_expired, keys)["sub"] == "alice"     # within 30 s leeway


def test_token_for_another_service(keys):
    other = jwt.encode({"sub": "alice", "role": "admin", "iss": fixed.ISSUER, "aud": "billing-api",
                        "iat": int(time.time()), "exp": int(time.time()) + 600}, keys.private_key, algorithm="RS256")
    assert vulnerable.verify(other, keys.public_pem)["role"] == "admin"
    with pytest.raises(jwt.InvalidAudienceError):
        fixed.verify_rs256(other, keys)


def test_missing_expiry(keys):
    forever = jwt.encode({"sub": "alice", "iss": fixed.ISSUER, "aud": fixed.AUDIENCE, "iat": int(time.time())},
                         keys.private_key, algorithm="RS256")
    with pytest.raises(jwt.MissingRequiredClaimError):
        fixed.verify_rs256(forever, keys)


def test_wrong_issuer(keys):
    foreign = jwt.encode({"sub": "alice", "iss": "https://evil.example", "aud": fixed.AUDIENCE,
                          "iat": int(time.time()), "exp": int(time.time()) + 600}, keys.private_key, algorithm="RS256")
    with pytest.raises(jwt.InvalidIssuerError):
        fixed.verify_rs256(foreign, keys)


def test_other_signing_key(keys):
    stranger = fixed.RS256Keys.generate()
    token = fixed.issue_rs256(stranger, "alice", role="admin")
    with pytest.raises(InvalidToken):
        vulnerable.verify(token, keys.public_pem)
    with pytest.raises(jwt.InvalidSignatureError):
        fixed.verify_rs256(token, keys)


@pytest.mark.parametrize("junk", ["", "a.b", "a.b.c.d", "not a token"])
def test_malformed(keys, junk):
    with pytest.raises(InvalidToken):
        vulnerable.verify(junk, keys.public_pem)
    with pytest.raises(jwt.DecodeError):
        fixed.verify_rs256(junk, keys)
