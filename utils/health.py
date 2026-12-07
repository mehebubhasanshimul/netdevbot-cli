"""Tiny health-check HTTP server for hosted bot mode.

Render's free plan spins a service down after ~15 minutes without inbound
traffic, so a 3rd-party cron job (cron-job.org, UptimeRobot, …) can ping
this endpoint every few minutes to keep the bot awake.

Runs in a daemon thread on ``$PORT`` (Render sets it; default 10000) and
answers ``GET /`` and ``GET /health`` with ``200 OK`` + a short JSON body.
Only stdlib is used — no extra dependency. Started from ``bot.runner``.
"""

from __future__ import annotations

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from utils.logger import log


class _HealthHandler(BaseHTTPRequestHandler):
    """Respond 200 OK to health probes; 404 to anything else."""

    def do_GET(self) -> None:  # noqa: N802 — stdlib handler naming
        if self.path in ("/", "/health", "/healthz"):
            body = json.dumps({"status": "ok", "service": "netdevbot-cli"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, *args: object) -> None:  # silence default logging
        return


def start_health_server(port: int | None = None) -> ThreadingHTTPServer:
    """Start the health server in a daemon thread; return the server."""
    if port is None:
        try:
            port = int(os.getenv("PORT", "10000"))
        except ValueError:
            port = 10000
    server = ThreadingHTTPServer(("0.0.0.0", port), _HealthHandler)
    thread = threading.Thread(
        target=server.serve_forever, name="health-server", daemon=True
    )
    thread.start()
    log.info("Health endpoint listening on 0.0.0.0:%d (/ and /health)", port)
    return server
