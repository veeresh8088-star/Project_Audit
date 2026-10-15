# -*- coding: utf-8 -*-
"""The app image's stand-in for the registry end-to-end check (run_e2e.sh).

It answers where setup_registry.sh and update.sh look -- "/" on port 8000, and
/api/system/running-audits from inside the container -- and nothing else. The
running-audit count is read from /app/data/running_audits, so the check can
pretend an audit is running. STANDIN_LEGACY=1 answers like an app from before
that endpoint (404); STANDIN_BROKEN=1 exits at once, like a release that does
not start.
"""
import http.server
import json
import os
import sys

DATA = "/app/data"

if os.environ.get("STANDIN_BROKEN") == "1":
    print("stand-in app: this build does not start", flush=True)
    sys.exit(3)
LEGACY = os.environ.get("STANDIN_LEGACY") == "1"


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        code, body = 404, b'{"detail":"Not Found"}'
        if self.path == "/":
            code, body = 200, b"stand-in app"
        elif (self.path == "/api/system/running-audits" and not LEGACY
              and self.client_address[0] in ("127.0.0.1", "::1")):
            try:
                with open(os.path.join(DATA, "running_audits")) as fh:
                    n = int(fh.read().strip() or 0)
            except (OSError, ValueError):
                n = 0
            code, body = 200, json.dumps({"running": n}).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


os.makedirs(DATA, exist_ok=True)
print("stand-in app listening on 8000", flush=True)
http.server.ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
