"""Tiny HTTP client for the DeskBridge server (standard library only)."""
import json
import urllib.error
import urllib.request
from urllib.parse import urlparse

import config


class ServerError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


class ApiClient:
    def __init__(self, base_url=None):
        self.base = (base_url or config.SERVER_URL).rstrip("/")
        self.token = None

    def is_insecure(self):
        """True when traffic would cross a network in plain HTTP."""
        u = urlparse(self.base)
        return u.scheme != "https" and u.hostname not in ("127.0.0.1", "localhost", "::1")

    def request(self, method, path, body=None, timeout=15):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        if self.token:
            req.add_header("Authorization", "Bearer " + self.token)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            try:
                msg = json.loads(e.read()).get("error", e.reason)
            except Exception:
                msg = e.reason
            raise ServerError(e.code, msg)
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise ServerError(0, f"Cannot reach the DeskBridge server at {self.base}: {getattr(e, 'reason', e)}")

    def get(self, path, timeout=15):
        return self.request("GET", path, None, timeout)

    def post(self, path, body=None, timeout=15):
        return self.request("POST", path, body if body is not None else {}, timeout)
