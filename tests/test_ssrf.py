"""SSRF lab tests. Each attack is shown working against the vulnerable (or naive) fetcher and failing
against safe_fetch, so the fix is proven, not just asserted.

Local stand-ins:
  - a fake metadata service on 127.0.0.2 (plays the role of 169.254.169.254)
  - an ordinary web app on 127.0.0.1, on the same port, that can redirect anywhere
Most tests use a policy that forbids only 127.0.0.2, so 127.0.0.1 can play the "public internet".
The real-world checks at the bottom use the default policy and need no servers.
"""
import datetime
import ipaddress
import json
import socket
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from ssrf import fetchers
from ssrf.app import create_app
from ssrf.fetchers import FetchError, FetchPolicy, forbid_networks, naive_fetch, safe_fetch, vulnerable_fetch
from ssrf.metadata_server import FAKE_CREDENTIALS, make_server

SECRET = FAKE_CREDENTIALS["SecretAccessKey"].encode()
CREDS_PATH = "/latest/meta-data/iam/security-credentials/demo-role"


class AppHandler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        u = urlsplit(self.path)
        if u.path == "/hello":
            self._send(200, b"hello from the public app")
        elif u.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", parse_qs(u.query)["to"][0])
            self.end_headers()
        elif u.path == "/big":
            self._send(200, b"x" * (2 << 20))
        elif u.path == "/echo-host":
            self._send(200, self.headers["Host"].encode())
        else:
            self._send(404, b"public app: not found")

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class QuietServer(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        pass  # the hostname-mismatch test makes a handshake fail on purpose


def _serve(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture(scope="module")
def servers():
    """Metadata on 127.0.0.2:P and the app on 127.0.0.1:P (same port, needed for DNS rebinding)."""
    for _ in range(20):
        try:
            meta = make_server("127.0.0.2", 0)
        except OSError:
            pytest.skip("this OS does not route 127.0.0.2 to loopback")
        port = meta.server_address[1]
        try:
            app = ThreadingHTTPServer(("127.0.0.1", port), AppHandler)
            break
        except OSError:
            meta.server_close()
    else:
        pytest.skip("could not get the same port on 127.0.0.1 and 127.0.0.2")
    _serve(meta)
    _serve(app)
    yield {"port": port, "meta": meta, "app": app}
    meta.shutdown()
    app.shutdown()


@pytest.fixture
def meta_hits(servers):
    handler = servers["meta"].RequestHandlerClass
    handler.hits = 0
    return handler


@pytest.fixture
def lab_policy():
    """127.0.0.2 stands in for the metadata address; everything else counts as public."""
    return FetchPolicy(allowed_ports=None, is_forbidden=forbid_networks(["127.0.0.2/32"]), timeout=2)


# --- 1. the vulnerable fetcher -------------------------------------------------------------------

def test_vulnerable_steals_metadata_credentials(servers):
    body = vulnerable_fetch(f"http://127.0.0.2:{servers['port']}{CREDS_PATH}")
    assert SECRET in body


def test_vulnerable_reads_local_files(tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_text("db_password=hunter2")
    assert vulnerable_fetch(secret.as_uri()) == b"db_password=hunter2"


# --- 2. the naive blocklist: blocks the obvious, misses redirects and rebinding -------------------

def test_naive_blocks_direct_request(servers, lab_policy):
    with pytest.raises(FetchError):
        naive_fetch(f"http://127.0.0.2:{servers['port']}{CREDS_PATH}", is_forbidden=lab_policy.is_forbidden)


def test_redirect_bypasses_naive_but_not_safe(servers, lab_policy, meta_hits):
    p = servers["port"]
    url = f"http://127.0.0.1:{p}/redirect?to=http://127.0.0.2:{p}{CREDS_PATH}"
    assert SECRET in naive_fetch(url, is_forbidden=lab_policy.is_forbidden)   # leaked
    meta_hits.hits = 0
    with pytest.raises(FetchError, match="forbidden"):
        safe_fetch(url, lab_policy)
    assert meta_hits.hits == 0   # safe_fetch never even connected


def test_dns_rebinding_bypasses_naive_but_not_safe(servers, lab_policy, meta_hits, monkeypatch):
    """rebind.test answers 127.0.0.1 (allowed) the first time and 127.0.0.2 (metadata) after that,
    like an attacker's DNS server with a zero TTL."""
    real = socket.getaddrinfo
    answers = {"n": 0}

    def rebinding_getaddrinfo(host, port, *args, **kwargs):
        if host == "rebind.test":
            answers["n"] += 1
            host = "127.0.0.1" if answers["n"] == 1 else "127.0.0.2"
        return real(host, port, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", rebinding_getaddrinfo)
    url = f"http://rebind.test:{servers['port']}{CREDS_PATH}"

    assert SECRET in naive_fetch(url, is_forbidden=lab_policy.is_forbidden)   # check saw .1, fetch hit .2
    answers["n"] = 0
    meta_hits.hits = 0
    result = safe_fetch(url, lab_policy)
    assert result.ip == "127.0.0.1"          # connected to the address it checked
    assert SECRET not in result.body         # got the public app's 404, not the credentials
    assert meta_hits.hits == 0
    assert answers["n"] == 1                 # resolved exactly once


# --- 3. safe_fetch behaviour ----------------------------------------------------------------------

def test_safe_fetch_allows_public_target(servers, lab_policy):
    r = safe_fetch(f"http://127.0.0.1:{servers['port']}/hello", lab_policy)
    assert (r.status, r.body, r.ip) == (200, b"hello from the public app", "127.0.0.1")


def test_safe_fetch_keeps_host_header_when_pinning_ip(servers, lab_policy):
    lab_policy.resolver = lambda host, port: ["127.0.0.1"]
    r = safe_fetch(f"http://preview.example:{servers['port']}/echo-host", lab_policy)
    assert r.body == f"preview.example:{servers['port']}".encode()


def test_safe_fetch_follows_safe_redirects(servers, lab_policy):
    p = servers["port"]
    r = safe_fetch(f"http://127.0.0.1:{p}/redirect?to=/hello", lab_policy)
    assert r.body == b"hello from the public app"
    assert r.url.endswith("/hello")


def test_safe_fetch_limits_redirects(servers, lab_policy):
    p = servers["port"]
    loop = f"http://127.0.0.1:{p}/redirect?to=http://127.0.0.1:{p}/redirect%3Fto%3D/redirect%253Fto%253D/hello"
    lab_policy.max_redirects = 1
    with pytest.raises(FetchError, match="too many redirects"):
        safe_fetch(loop, lab_policy)


def test_safe_fetch_caps_response_size(servers, lab_policy):
    with pytest.raises(FetchError, match="too large"):
        safe_fetch(f"http://127.0.0.1:{servers['port']}/big", lab_policy)


def test_safe_fetch_host_allowlist(servers, lab_policy):
    lab_policy.allowed_hosts = frozenset({"images.example.com"})
    with pytest.raises(FetchError, match="allowlist"):
        safe_fetch(f"http://127.0.0.1:{servers['port']}/hello", lab_policy)


def test_any_forbidden_record_rejects_host(lab_policy):
    lab_policy.resolver = lambda host, port: ["127.0.0.1", "127.0.0.2"]
    with pytest.raises(FetchError, match="forbidden"):
        fetchers.check_url("http://mixed.example/", lab_policy)


# --- 4. HTTPS: connect to the pinned IP but verify the certificate for the hostname --------------

@pytest.fixture(scope="module")
def tls_server(tmp_path_factory):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    d = tmp_path_factory.mktemp("tls")
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "secure.test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("secure.test")]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    (d / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (d / "key.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                  serialization.NoEncryption()))
    server = QuietServer(("127.0.0.1", 0), AppHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(d / "cert.pem", d / "key.pem")
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    _serve(server)
    yield {"port": server.server_address[1], "ca": str(d / "cert.pem")}
    server.shutdown()


def test_https_pinned_ip_verifies_hostname(tls_server, lab_policy):
    lab_policy.ca_certs = tls_server["ca"]
    lab_policy.resolver = lambda host, port: ["127.0.0.1"]
    r = safe_fetch(f"https://secure.test:{tls_server['port']}/hello", lab_policy)
    assert r.body == b"hello from the public app"


def test_https_rejects_certificate_for_other_name(tls_server, lab_policy):
    lab_policy.ca_certs = tls_server["ca"]
    lab_policy.resolver = lambda host, port: ["127.0.0.1"]
    with pytest.raises(FetchError):
        safe_fetch(f"https://evil.test:{tls_server['port']}/hello", lab_policy)


# --- 5. real-world payloads against the default policy (no network needed) ------------------------

BLOCKED = [
    "http://127.0.0.1/",
    "http://localhost/",
    "http://0.0.0.0/",
    "http://[::1]/",
    "http://2130706433/",              # 127.0.0.1 as one decimal number
    "http://0x7f.0.0.1/",              # hex octet
    "http://0177.0.0.1/",              # octal octet
    "http://127.1/",                   # shortened form
    "http://[::ffff:127.0.0.1]/",      # IPv4-mapped IPv6
    "http://[64:ff9b::7f00:1]/",       # NAT64-embedded 127.0.0.1
    "http://169.254.169.254/latest/meta-data/",   # AWS / GCP / Azure metadata
    "http://[fd00:ec2::254]/latest/meta-data/",   # AWS IPv6 metadata
    "http://100.100.100.200/latest/meta-data/",   # Alibaba Cloud metadata
    "http://10.0.0.5/",
    "http://172.16.0.1/",
    "http://192.168.1.1/admin",
    "http://[fe80::1]/",
    "file:///etc/passwd",
    "gopher://127.0.0.1:6379/_INFO",   # classic Redis smuggling
    "dict://127.0.0.1:11211/stats",
    "ftp://127.0.0.1/",
    "http://user:pass@example.com/",   # credentials / parser-confusion tricks
    "http://example.com@127.0.0.1/",
    "http://example.com:22/",          # port not allowed
    "http:///etc/passwd",              # no host
]


@pytest.mark.parametrize("url", BLOCKED)
def test_default_policy_blocks(url):
    with pytest.raises(FetchError):
        safe_fetch(url, FetchPolicy(timeout=1))


@pytest.mark.parametrize("ip,forbidden", [
    ("8.8.8.8", False), ("2606:4700:4700::1111", False),
    ("127.0.0.1", True), ("169.254.169.254", True), ("100.64.0.1", True), ("::ffff:10.0.0.1", True),
    ("64:ff9b::a9fe:a9fe", True), ("224.0.0.1", True), ("0.0.0.0", True), ("fd00:ec2::254", True),
])
def test_is_forbidden_default(ip, forbidden):
    assert fetchers.is_forbidden_default(ipaddress.ip_address(ip)) is forbidden


# --- 6. the Flask endpoints -----------------------------------------------------------------------

def test_flask_endpoints(servers, lab_policy):
    client = create_app(lab_policy).test_client()
    p = servers["port"]
    stolen = client.get(f"/vulnerable/fetch?url=http://127.0.0.2:{p}{CREDS_PATH}")
    assert stolen.status_code == 200 and SECRET.decode() in stolen.get_json()["preview"]
    blocked = client.get(f"/safe/fetch?url=http://127.0.0.2:{p}{CREDS_PATH}")
    assert blocked.status_code == 400
    assert blocked.get_json() == {"error": "URL not allowed or not reachable"}   # no internal detail
    ok = client.get(f"/safe/fetch?url=http://127.0.0.1:{p}/hello")
    assert ok.get_json() == {"status": 200, "preview": "hello from the public app"}
    assert client.get("/safe/fetch").status_code == 400
    assert json.loads(client.get("/naive/fetch?url=file:///etc/passwd").data)["error"]
