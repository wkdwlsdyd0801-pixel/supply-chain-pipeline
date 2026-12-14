"""Tiny HTTP service that the pipeline builds, describes, signs and gates.

It is deliberately trivial: the point of this repository is what happens to
the *artifact* between source and deployment, not the app itself. Standard
library only, so its SBOM is small and every component in it is explainable.
"""
from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

# Build metadata is injected at build time (Dockerfile ARG -> ENV). The gate
# later checks that the digest the app reports matches the signed one.
VERSION = os.environ.get("APP_VERSION", "dev")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - name fixed by http.server
        if self.path != "/healthz":
            self.send_error(404)
            return
        body = json.dumps({"status": "ok", "version": VERSION}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args) -> None:
        # Quiet by default; structured logs are not the subject here.
        pass


def main() -> None:
    # Bind to localhost unless the container sets HOST=0.0.0.0 explicitly.
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "8080"))
    HTTPServer((host, port), Handler).serve_forever()


if __name__ == "__main__":
    main()
