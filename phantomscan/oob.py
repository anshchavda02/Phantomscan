"""
Out-of-Band (OOB) Reverse Server for PhantomScan.

This module spins up a lightweight, background HTTP server to catch
callbacks from blind vulnerabilities (like SSRF, RCE, or XXE). 
When an attack payload forces the target to hit this server, it records the unique ID.
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
import threading
import time
from typing import Any
import uuid


class OOBState:
    """Thread-safe shared state to track incoming callbacks."""

    lock = threading.Lock()
    hits: set[str] = set()
    hit_details: dict[str, list[dict[str, Any]]] = {}

    @classmethod
    def record_hit(cls, unique_id: str, client_ip: str = "", method: str = "GET", path: str = "") -> None:
        """Record an incoming callback hit in a thread-safe manner."""
        with cls.lock:
            cls.hits.add(unique_id)
            cls.hit_details.setdefault(unique_id, []).append({
                "timestamp": time.time(),
                "client_ip": client_ip,
                "method": method,
                "path": path,
            })

    @classmethod
    def has_hit(cls, unique_id: str) -> bool:
        """Check whether *unique_id* has been recorded."""
        with cls.lock:
            return unique_id in cls.hits


class OOBRequestHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        # Format: /callback/<uuid> (or any path containing <uuid> segment)
        path = self.path
        clean_path = path.split("?")[0].strip("/")
        unique_id = ""
        if "/callback/" in path:
            unique_id = path.split("/callback/")[-1].split("?")[0].strip("/").split("/")[0]
        elif clean_path:
            unique_id = clean_path.split("/")[-1]
        if unique_id:
            client_ip = self.client_address[0] if self.client_address else ""
            OOBState.record_hit(unique_id, client_ip=client_ip, method=self.command, path=path)

        self.send_response(200)
        self.send_header("Content-type", "text/plain")
        self.end_headers()
        self.wfile.write(b"ok")

    def do_POST(self):
        self.do_GET()

    def do_HEAD(self):
        self.do_GET()

    def log_message(self, format, *args):
        # Suppress standard logging to keep the console clean
        pass


class _ExclusiveOOBHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer without SO_REUSEADDR so port collisions are detected even on Windows."""

    allow_reuse_address = False


class OOBServer:
    """Lightweight background HTTP listener for Out-of-Band blind vulnerability callbacks."""

    def __init__(self, host: str = "0.0.0.0", port: int = 9090, callback_host: str | None = None):
        self.host = host
        self.port = port
        self._callback_host = callback_host or os.environ.get("PHANTOMSCAN_OOB_HOST")
        self.server = None
        self.thread = None
        self.is_running = False

    @property
    def callback_host(self) -> str:
        return self._callback_host or "127.0.0.1"

    @callback_host.setter
    def callback_host(self, val: str):
        self._callback_host = val

    def start(self) -> str:
        """Start the OOB server in a background thread and return the listener URL.

        Automatically falls back to an ephemeral OS port if the configured port is busy.
        """
        if self.is_running and self.server:
            return f"http://{self.callback_host}:{self.port}/callback"
        try:
            self.server = _ExclusiveOOBHTTPServer((self.host, self.port), OOBRequestHandler)
        except OSError:
            self.server = _ExclusiveOOBHTTPServer((self.host, 0), OOBRequestHandler)
        self.port = int(self.server.server_address[1])
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.is_running = True
        return f"http://{self.callback_host}:{self.port}/callback"

    def stop(self):
        """Stop the OOB server."""
        if self.server:
            self.server.shutdown()
            self.server.server_close()
            self.server = None
        self.is_running = False

    def check_hit(self, unique_id: str) -> bool:
        """Check if a specific UUID has called back to this server."""
        return OOBState.has_hit(unique_id)

    def get_hit_details(self, unique_id: str) -> list[dict[str, Any]]:
        """Return forensic metadata recorded for a specific callback UUID."""
        with OOBState.lock:
            return list(OOBState.hit_details.get(unique_id, []))

    def generate_payload_url(self) -> tuple[str, str]:
        """Returns (unique_id, full_callback_url) for injection."""
        uid = str(uuid.uuid4())
        return uid, f"http://{self.callback_host}:{self.port}/callback/{uid}"

# Global instance
oob_listener = OOBServer()
