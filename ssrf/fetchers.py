"""Three ways to fetch a user-supplied URL on the server, from worst to best.

vulnerable_fetch  fetches anything: internal services, cloud metadata, local files.
naive_fetch       checks the host's IP against a blocklist, then lets `requests` fetch the URL.
                  It looks safe, but the check and the fetch resolve DNS separately (DNS rebinding)
                  and `requests` follows redirects the check never saw.
safe_fetch        resolves once, checks every address, connects to the checked IP itself
                  (keeping the Host header and TLS hostname), re-checks every redirect hop, and
                  caps time and response size.
"""
from __future__ import annotations

import ipaddress
import socket
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Iterable
from urllib.parse import urljoin, urlsplit

import requests
import urllib3

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
Resolver = Callable[[str, int], list[str]]

# NAT64 (RFC 6052) embeds an IPv4 address in the low 32 bits of an IPv6 address.
NAT64 = ipaddress.ip_network("64:ff9b::/96")


class FetchError(Exception):
    """Raised when a URL is refused or the fetch fails. The message is safe to log, not to show users."""


def system_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    return sorted({info[4][0] for info in infos})


def unwrap(ip: IPAddress) -> IPAddress:
    """Return the IPv4 address hidden inside an IPv4-mapped or NAT64 IPv6 address, if any."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped:
            return ip.ipv4_mapped
        if ip in NAT64:
            return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return ip


def is_forbidden_default(ip: IPAddress) -> bool:
    """Only globally routable unicast addresses are allowed. This one rule blocks loopback, RFC 1918,
    link-local (169.254.169.254, the AWS/GCP/Azure metadata address), carrier-grade NAT
    (100.100.100.200, Alibaba metadata), unique-local IPv6 (fd00:ec2::254, AWS IPv6 metadata),
    0.0.0.0, multicast and reserved ranges."""
    ip = unwrap(ip)
    return not ip.is_global or ip.is_multicast


@dataclass
class FetchPolicy:
    allowed_schemes: frozenset[str] = frozenset({"http", "https"})
    allowed_ports: frozenset[int] | None = frozenset({80, 443})   # None = any port
    allowed_hosts: frozenset[str] | None = None                   # None = any host that passes the IP check
    is_forbidden: Callable[[IPAddress], bool] = is_forbidden_default
    max_redirects: int = 3
    max_bytes: int = 1 << 20
    timeout: float = 3.0
    ca_certs: str | None = None                                   # None = system trust store
    resolver: Resolver = field(default=system_resolver)


@dataclass
class FetchResult:
    url: str
    ip: str
    status: int
    headers: dict
    body: bytes


# ---------------------------------------------------------------------------------------------
# 1. Vulnerable: no checks at all.
# ---------------------------------------------------------------------------------------------

def vulnerable_fetch(url: str, timeout: float = 3.0) -> bytes:
    # urllib also speaks file:// and ftp://, so this reads local files too.
    with urllib.request.urlopen(url, timeout=timeout) as resp:  # noqa: S310 - deliberately unsafe
        return resp.read()


# ---------------------------------------------------------------------------------------------
# 2. Naive: blocklist check, then hand the URL to a client that resolves again and follows redirects.
# ---------------------------------------------------------------------------------------------

def naive_fetch(url: str, is_forbidden: Callable[[IPAddress], bool] = is_forbidden_default,
                timeout: float = 3.0) -> bytes:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise FetchError("scheme not allowed")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    for addr in system_resolver(parts.hostname, port):           # time of check ...
        if is_forbidden(ipaddress.ip_address(addr)):
            raise FetchError(f"{parts.hostname} resolves to a forbidden address")
    resp = requests.get(url, timeout=timeout)                     # ... time of use: resolves again,
    return resp.content                                           # and follows redirects unchecked


# ---------------------------------------------------------------------------------------------
# 3. Safe.
# ---------------------------------------------------------------------------------------------

def check_url(url: str, policy: FetchPolicy) -> tuple[str, str, int, str]:
    """Validate a URL against the policy. Returns (scheme, host, port, ip-to-connect-to)."""
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in policy.allowed_schemes:
        raise FetchError(f"scheme {scheme!r} not allowed")
    if parts.username is not None or parts.password is not None:
        raise FetchError("credentials in URL not allowed")   # parsers disagree on user@host tricks
    host = (parts.hostname or "").rstrip(".").lower()
    if not host:
        raise FetchError("missing host")
    try:
        port = parts.port or (443 if scheme == "https" else 80)
    except ValueError as e:
        raise FetchError("invalid port") from e
    if policy.allowed_ports is not None and port not in policy.allowed_ports:
        raise FetchError(f"port {port} not allowed")
    if policy.allowed_hosts is not None and host not in policy.allowed_hosts:
        raise FetchError(f"host {host!r} not in allowlist")
    try:
        addrs = policy.resolver(host, port)
    except OSError as e:
        raise FetchError(f"cannot resolve {host!r}") from e
    if not addrs:
        raise FetchError(f"{host!r} has no addresses")
    ips = [ipaddress.ip_address(a.split("%")[0]) for a in addrs]
    bad = [str(ip) for ip in ips if policy.is_forbidden(ip)]
    if bad:
        # Refuse if ANY address is forbidden: otherwise an attacker mixes one public and one
        # internal record and hopes the client picks the internal one.
        raise FetchError(f"{host!r} resolves to forbidden address(es) {bad}")
    return scheme, host, port, str(ips[0])


def _open(scheme: str, host: str, port: int, ip: str, path: str, policy: FetchPolicy):
    """Connect to the already-checked IP, never re-resolving the name. For HTTPS the certificate is
    still verified against the original hostname, and SNI carries that hostname."""
    timeout = urllib3.Timeout(connect=policy.timeout, read=policy.timeout)
    if scheme == "https":
        pool = urllib3.HTTPSConnectionPool(ip, port, timeout=timeout, retries=False, maxsize=1,
                                           cert_reqs="CERT_REQUIRED", ca_certs=policy.ca_certs,
                                           server_hostname=host, assert_hostname=host)
    else:
        pool = urllib3.HTTPConnectionPool(ip, port, timeout=timeout, retries=False, maxsize=1)
    default_port = 443 if scheme == "https" else 80
    host_header = host if port == default_port else f"{host}:{port}"
    if ":" in host and not host.startswith("["):
        host_header = f"[{host}]" if port == default_port else f"[{host}]:{port}"
    return pool.urlopen("GET", path, headers={"Host": host_header, "User-Agent": "appsec-labs-safe-fetch"},
                        redirect=False, preload_content=False, assert_same_host=False)


def safe_fetch(url: str, policy: FetchPolicy | None = None) -> FetchResult:
    policy = policy or FetchPolicy()
    for _hop in range(policy.max_redirects + 1):
        scheme, host, port, ip = check_url(url, policy)
        parts = urlsplit(url)
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        try:
            resp = _open(scheme, host, port, ip, path, policy)
        except urllib3.exceptions.HTTPError as e:
            raise FetchError(f"request to {host} failed: {type(e).__name__}") from e
        try:
            if resp.status in (301, 302, 303, 307, 308) and resp.headers.get("Location"):
                url = urljoin(url, resp.headers["Location"])  # the next loop re-checks the new target
                continue
            body = resp.read(policy.max_bytes + 1, decode_content=True)
            if len(body) > policy.max_bytes:
                raise FetchError("response too large")
            return FetchResult(url=url, ip=ip, status=resp.status, headers=dict(resp.headers), body=body)
        finally:
            resp.release_conn()
    raise FetchError("too many redirects")


def forbid_networks(networks: Iterable[str]) -> Callable[[IPAddress], bool]:
    """Build an is_forbidden function from a list of CIDRs (used by the tests and the demo)."""
    nets = [ipaddress.ip_network(n) for n in networks]
    return lambda ip: any(unwrap(ip) in n for n in nets if unwrap(ip).version == n.version)
