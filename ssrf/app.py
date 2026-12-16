"""A link-preview service with three versions of the same endpoint.

    python -m ssrf.app                      # http://127.0.0.1:5000
    curl 'http://127.0.0.1:5000/vulnerable/fetch?url=http://127.0.0.1:8169/latest/meta-data/iam/security-credentials/demo-role'
    curl 'http://127.0.0.1:5000/safe/fetch?url=http://127.0.0.1:8169/latest/meta-data/'

Run `python -m ssrf.metadata_server` in another terminal first to have something to steal.
"""
import logging

from flask import Flask, jsonify, request

from .fetchers import FetchError, FetchPolicy, naive_fetch, safe_fetch, vulnerable_fetch

PREVIEW_BYTES = 2048
log = logging.getLogger(__name__)


def create_app(policy: FetchPolicy | None = None) -> Flask:
    app = Flask(__name__)
    policy = policy or FetchPolicy()

    def url_param():
        url = request.args.get("url", "")
        if not url:
            return None, (jsonify(error="url parameter required"), 400)
        return url, None

    @app.get("/vulnerable/fetch")
    def vulnerable():
        url, err = url_param()
        if err:
            return err
        try:
            body = vulnerable_fetch(url)
        except Exception as e:  # leaks internal detail on purpose: that is part of the problem
            return jsonify(error=repr(e)), 502
        return jsonify(preview=body[:PREVIEW_BYTES].decode("utf-8", "replace"))

    @app.get("/naive/fetch")
    def naive():
        url, err = url_param()
        if err:
            return err
        try:
            body = naive_fetch(url, is_forbidden=policy.is_forbidden)
        except FetchError as e:
            return jsonify(error=str(e)), 400
        return jsonify(preview=body[:PREVIEW_BYTES].decode("utf-8", "replace"))

    @app.get("/safe/fetch")
    def safe():
        url, err = url_param()
        if err:
            return err
        try:
            result = safe_fetch(url, policy)
        except FetchError as e:
            log.warning("blocked fetch of %r: %s", url, e)   # detail goes to the log ...
            return jsonify(error="URL not allowed or not reachable"), 400   # ... not to the caller
        return jsonify(status=result.status, preview=result.body[:PREVIEW_BYTES].decode("utf-8", "replace"))

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5000)
