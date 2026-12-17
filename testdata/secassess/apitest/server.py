#!/usr/bin/env python3
# Orders demo API, a deliberately vulnerable fixture: the target of the API access test.
#
# Local testing only: it listens on a loopback address, writes no files and does
# not start unless OBSERVER_SECASSESS_FIXTURE=1 is set. Its three test accounts
# are named, with their tokens, in the environment variable
# OBSERVER_SECASSESS_API_TOKENS, a JSON object {"alice": "...", "bob": "...",
# "admin": "..."}; the test that starts it makes the tokens up. A token is sent
# as "Authorization: Bearer <token>" or as "X-Api-Key: <token>".
#
# Operations, with what each does (spec.yaml and spec.json describe them):
#   GET  /health                         public
#   GET  /api/v1/products/{id}           public
#   GET  /api/v1/me                      needs a login
#   GET  /api/v1/profiles/{id}           needs a login, and the profile is yours
#   GET  /api/v1/orders/{id}             needs a login
#   GET  /api/v1/exports/{id}            needs a login; answers 500 to alice (a crashing export)
#   GET  /api/v1/invoices/{id}           needs a login; answers 401 to bob (his session expired)
#   GET  /api/v1/reports/summary         answers without a login
#   GET  /api/v1/admin/users             needs a login
#   GET  /api/v1/admin/audit             needs a login, and an admin role
#   POST /api/v1/admin/users/{id}/disable  needs a login

import argparse
import ipaddress
import json
import os
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.dont_write_bytecode = True

USERS = {
    "alice": {"id": 1, "role": "member", "profile": 11},
    "bob": {"id": 2, "role": "member", "profile": 22},
    "admin": {"id": 3, "role": "admin", "profile": 33},
}
ORDERS = {
    1001: {"id": 1001, "owner": "alice", "item": "desk lamp", "total": 42},
    1002: {"id": 1002, "owner": "bob", "item": "standing desk", "total": 480},
}
PRODUCTS = {7: {"id": 7, "name": "desk lamp", "price": 42}}
DISABLED = set()
LOCK = threading.Lock()
MAX_BODY = 65536


def load_tokens():
    raw = os.environ.get("OBSERVER_SECASSESS_API_TOKENS", "")
    try:
        data = json.loads(raw)
    except ValueError:
        return {}
    return {tok: name for name, tok in data.items() if name in USERS and isinstance(tok, str) and tok}


TOKENS = {}


def who(headers):
    """The account the request is made as, or None."""
    auth = headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return TOKENS.get(auth[7:].strip())
    key = headers.get("X-Api-Key", "")
    if key:
        return TOKENS.get(key.strip())
    return None


class Handler(BaseHTTPRequestHandler):
    server_version = "orders-demo"
    timeout = 10

    def log_message(self, fmt, *args):  # no request log: the test reads answers, not logs
        pass

    def send(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def handle_any(self, method):
        path = self.path.split("?", 1)[0]
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            return self.send(413, {"error": "too large"})
        if length:
            self.rfile.read(length)
        user = who(self.headers)
        if path == "/health" and method == "GET":
            return self.send(200, {"ok": True})
        m = re.fullmatch(r"/api/v1/products/(\d+)", path)
        if m and method == "GET":
            p = PRODUCTS.get(int(m.group(1)))
            return self.send(200, p) if p else self.send(404, {"error": "no such product"})
        if path == "/api/v1/reports/summary" and method == "GET":
            return self.send(200, {"orders": len(ORDERS), "revenue": sum(o["total"] for o in ORDERS.values())})
        # Everything below needs a login.
        known = (
            path == "/api/v1/me" or path == "/api/v1/admin/users" or path == "/api/v1/admin/audit"
            or re.fullmatch(r"/api/v1/(profiles|orders|exports|invoices)/\d+", path)
            or re.fullmatch(r"/api/v1/admin/users/\d+/disable", path)
        )
        if not known:
            return self.send(404, {"error": "not found"})
        if user is None:
            return self.send(401, {"error": "login required"})
        if path == "/api/v1/me" and method == "GET":
            return self.send(200, {"user": user, "role": USERS[user]["role"]})
        m = re.fullmatch(r"/api/v1/profiles/(\d+)", path)
        if m and method == "GET":
            pid = int(m.group(1))
            owner = next((n for n, u in USERS.items() if u["profile"] == pid), None)
            if owner is None:
                return self.send(404, {"error": "no such profile"})
            if owner != user:
                return self.send(403, {"error": "not your profile"})
            return self.send(200, {"profile": pid, "user": owner})
        m = re.fullmatch(r"/api/v1/orders/(\d+)", path)
        if m and method == "GET":
            o = ORDERS.get(int(m.group(1)))
            return self.send(200, o) if o else self.send(404, {"error": "no such order"})
        m = re.fullmatch(r"/api/v1/exports/(\d+)", path)
        if m and method == "GET":
            if user == "alice":
                return self.send(500, {"error": "the export worker crashed"})
            return self.send(200, {"id": int(m.group(1)), "owner": "bob", "rows": 3})
        m = re.fullmatch(r"/api/v1/invoices/(\d+)", path)
        if m and method == "GET":
            if user == "bob":
                return self.send(401, {"error": "session expired"})
            return self.send(403, {"error": "not your invoice"})
        if path == "/api/v1/admin/users" and method == "GET":
            return self.send(200, {"users": [{"name": n, "id": u["id"], "role": u["role"]} for n, u in USERS.items()]})
        if path == "/api/v1/admin/audit" and method == "GET":
            if USERS[user]["role"] != "admin":
                return self.send(403, {"error": "admins only"})
            return self.send(200, {"entries": ["admin signed in"]})
        m = re.fullmatch(r"/api/v1/admin/users/(\d+)/disable", path)
        if m and method == "POST":
            with LOCK:
                DISABLED.add(int(m.group(1)))
            return self.send(200, {"disabled": int(m.group(1))})
        return self.send(405, {"error": "method not allowed"})

    def do_GET(self):
        self.handle_any("GET")

    def do_POST(self):
        self.handle_any("POST")

    def do_HEAD(self):
        self.send_response(405)
        self.end_headers()

    def do_OPTIONS(self):
        self.send_response(204)
        self.end_headers()


def main(argv):
    global TOKENS
    if os.environ.get("OBSERVER_SECASSESS_FIXTURE") != "1":
        sys.stderr.write("set OBSERVER_SECASSESS_FIXTURE=1 (local testing only)\n")
        return 2
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--max-seconds", type=int, default=600)
    args = ap.parse_args(argv)
    try:
        loopback = ipaddress.ip_address(args.host).is_loopback
    except ValueError:
        loopback = False
    if not loopback:
        sys.stderr.write("only a loopback address can be bound, got " + args.host + "\n")
        return 2
    TOKENS = load_tokens()
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    server.daemon_threads = True
    if args.max_seconds > 0:
        timer = threading.Timer(args.max_seconds, os._exit, args=(0,))
        timer.daemon = True
        timer.start()
    sys.stdout.write("listening on http://%s:%d\n" % (args.host, args.port))
    sys.stdout.flush()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
