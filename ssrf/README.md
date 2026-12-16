# Lab: Server-Side Request Forgery (SSRF)

**OWASP Top 10:** A10:2021 Server-Side Request Forgery · **CWE:** [CWE-918](https://cwe.mitre.org/data/definitions/918.html)

A server that fetches URLs on a user's behalf (link previews, webhooks, image imports, PDF renderers) can be made to fetch URLs the user could never reach: internal admin panels, databases on localhost, and the cloud metadata service at `169.254.169.254`, which hands out the server's own cloud credentials. Abuse of that metadata endpoint through SSRF is how the 2019 Capital One breach exposed data on about 100 million people.

This lab has one link-preview endpoint in three versions, plus tests that run each attack against each version.

| Version | What it does | What gets through |
|---|---|---|
| `vulnerable_fetch` | Fetches whatever it is given | Everything, including `file://` |
| `naive_fetch` | Resolves the host, rejects private IPs, then calls `requests.get(url)` | Redirects, DNS rebinding |
| `safe_fetch` | See below | Nothing in the test suite |

## Why the naive fix fails

`naive_fetch` is the fix most people write first, and it blocks every direct attempt. It fails in two ways, both shown by the tests.

1. **Redirects.** The check sees `https://attacker.example/` (a public IP, allowed). `requests` then follows that site's `302 Location: http://169.254.169.254/...` without asking.
2. **DNS rebinding.** The check resolves the name, and `requests` resolves it again a moment later. An attacker's DNS server with a zero TTL answers with a public IP the first time and `169.254.169.254` the second. This is a time-of-check / time-of-use bug, and no blocklist fixes it, because the blocklist is never consulted for the second answer.

## What `safe_fetch` does

1. **Scheme and port allowlist.** Only `http`/`https` on 80/443 by default. That kills `file://`, `gopher://` (the classic way to smuggle commands into Redis or memcached), `dict://` and `ftp://`.
2. **No credentials in the URL.** `http://example.com@127.0.0.1/` means different hosts to different URL parsers, so it is rejected outright.
3. **Optional host allowlist.** The strongest control when the set of legitimate destinations is known, e.g. one webhook domain.
4. **Resolve once, check every address.** Only globally routable unicast IPs pass. The check uses Python's `ipaddress` rather than string matching, so `2130706433`, `0x7f.0.0.1`, `0177.0.0.1`, `127.1`, `[::ffff:127.0.0.1]` and NAT64 forms are all caught. If *any* DNS record is forbidden the host is refused, so mixing one public and one internal record doesn't work.
5. **Connect to the checked IP.** The request goes to the exact address that was checked, with the original `Host` header. For HTTPS the certificate is still verified against the original hostname (SNI + `assert_hostname`). This is what defeats DNS rebinding.
6. **Re-check every redirect hop**, with a hop limit.
7. **Limits.** It enforces a connect/read timeout and a maximum response size.
8. **Generic errors.** The caller gets "URL not allowed or not reachable" and the reason goes to the log, so the endpoint can't be used as a port scanner that reports what it found.

## Defence in depth (outside the code)

- **IMDSv2 on AWS.** Metadata requests need a token from a `PUT` with a custom header. A plain SSRF `GET` can't do that. Set the hop limit to 1 so containers can't reach it either. GCP and Azure require a `Metadata-Flavor: Google` or `Metadata: true` header for the same reason.
- **Egress controls.** Run the fetcher in its own service or network namespace, with a firewall or egress proxy that only allows the internet.
- **Least privilege.** The instance role should not be able to read what an attacker wants.

## Run it

```bash
pip install -r requirements-dev.txt
pytest tests/test_ssrf.py -v

# manual demo, three terminals
python -m ssrf.metadata_server          # fake metadata on 127.0.0.1:8169
python -m ssrf.app                      # the link-preview service on :5000
curl 'http://127.0.0.1:5000/vulnerable/fetch?url=http://127.0.0.1:8169/latest/meta-data/iam/security-credentials/demo-role'
curl 'http://127.0.0.1:5000/safe/fetch?url=http://127.0.0.1:8169/latest/meta-data/iam/security-credentials/demo-role'
```

The first `curl` returns the fake credentials. The second returns `{"error": "URL not allowed or not reachable"}`.

## How the tests simulate the attacks

- The fake metadata service listens on `127.0.0.2`, and an ordinary web app on `127.0.0.1` uses the same port. A test policy forbids only `127.0.0.2`, so `127.0.0.1` can play the public internet. (Linux routes all of `127.0.0.0/8` to loopback. Tests that need it are skipped on systems that don't.)
- DNS rebinding is simulated by replacing `socket.getaddrinfo` with a resolver that answers `127.0.0.1` once and `127.0.0.2` afterwards.
- HTTPS pinning is tested against a local TLS server with a throwaway certificate for `secure.test`.
- 25 real-world payloads (encoded loopback addresses, every major cloud's metadata address, private ranges, `gopher://`, credential tricks) are checked against the default policy without any network access.

## Limitations

- `safe_fetch` pins the IP per request. A client library that pools connections by hostname would need the same treatment.
- Proxies: if the server must go through an HTTP proxy, the proxy has to enforce the same rules, because the IP check here is bypassed.
- This is a teaching implementation. In production, also consider an egress proxy built for this (e.g. smokescreen) rather than in-app checks alone.
