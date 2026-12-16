"""A fake cloud metadata service (IMDSv1 style: no token needed) to give SSRF something to steal.

    python -m ssrf.metadata_server            # serves on 127.0.0.1:8169
    python -m ssrf.metadata_server 127.0.0.2 8169

The credentials are fake. Real ones live at http://169.254.169.254/ on AWS, GCP and Azure.
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FAKE_CREDENTIALS = {
    "Code": "Success",
    "Type": "AWS-HMAC",
    "AccessKeyId": "ASIAFAKEFAKEFAKEFAKE",
    "SecretAccessKey": "fake/secret/for/the/ssrf/lab/only",
    "Token": "FAKE-SESSION-TOKEN",
}
ROUTES = {
    "/latest/meta-data/": b"iam/\ninstance-id\n",
    "/latest/meta-data/instance-id": b"i-0123456789abcdef0",
    "/latest/meta-data/iam/security-credentials/": b"demo-role",
    "/latest/meta-data/iam/security-credentials/demo-role": json.dumps(FAKE_CREDENTIALS).encode(),
}


class Handler(BaseHTTPRequestHandler):
    hits = 0

    def do_GET(self):  # noqa: N802
        type(self).hits += 1
        body = ROUTES.get(self.path)
        self.send_response(200 if body else 404)
        self.end_headers()
        self.wfile.write(body or b"not found")

    def log_message(self, *args):
        pass


def make_server(host="127.0.0.1", port=8169):
    handler = type("MetadataHandler", (Handler,), {"hits": 0})
    return ThreadingHTTPServer((host, port), handler)


if __name__ == "__main__":
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 8169
    print(f"fake metadata service on http://{host}:{port}/latest/meta-data/")
    make_server(host, port).serve_forever()
