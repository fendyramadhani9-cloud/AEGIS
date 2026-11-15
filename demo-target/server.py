"""
Lightweight built-in Web Target Demo for AEGIS live attack & telemetry demonstration.
Pure Python standard library (zero external dependencies).
Serves a realistic internal SSO portal and forwards HTTP/auth logs to AEGIS ingest API.
"""

import json
import os
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import List

BASE_DIR = Path(__file__).resolve().parent
INDEX_FILE = BASE_DIR / "index.html"

PORT = int(os.getenv("DEMO_TARGET_PORT", "8085"))
HOST = os.getenv("DEMO_TARGET_HOST", "0.0.0.0")

AEGIS_BACKEND_URL = os.getenv("AEGIS_BACKEND_URL", "http://127.0.0.1:1709").rstrip("/")
AEGIS_AGENT_TOKEN = os.getenv("AEGIS_AGENT_TOKEN", "")
DEMO_HOST_ID = os.getenv("DEMO_HOST_ID", "web-portal-demo")
DEMO_HOSTNAME = os.getenv("DEMO_HOSTNAME", "portal-nusantara-01")
DEMO_HOST_IP = os.getenv("DEMO_HOST_IP", "10.20.30.45")

# Optional demo credential (for showing failed attempts followed by compromise)
VALID_USER = os.getenv("DEMO_VALID_USER", "operator@nusantara-infra.id")
VALID_PASS = os.getenv("DEMO_VALID_PASS", "Nusantara2026!")


def _syslog_ts() -> str:
    return datetime.now(timezone.utc).strftime("%b %d %H:%M:%S")


def _nginx_ts() -> str:
    return datetime.now(timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")


def forward_to_aegis(raw_logs: List[str]) -> None:
    """Forward generated auth/nginx telemetry lines to AEGIS /api/telemetry/ingest."""
    if not raw_logs or not AEGIS_AGENT_TOKEN:
        return
    payload = json.dumps({
        "host_id": DEMO_HOST_ID,
        "hostname": DEMO_HOSTNAME,
        "ip_address": DEMO_HOST_IP,
        "os": "Ubuntu 24.04 LTS",
        "agent_version": "1.0.0",
        "raw_logs": raw_logs,
    }).encode("utf-8")
    req = urllib.request.Request(
        f"{AEGIS_BACKEND_URL}/api/telemetry/ingest",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "X-Agent-Token": AEGIS_AGENT_TOKEN,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=4) as resp:
            _ = resp.read()
    except urllib.error.URLError as exc:
        print(f"[demo-target] forward failed: {exc}")


class DemoTargetHandler(BaseHTTPRequestHandler):
    def _client_ip(self) -> str:
        xff = self.headers.get("X-Forwarded-For")
        if xff:
            return xff.split(",")[0].strip()
        return self.client_address[0] if self.client_address else "203.0.113.50"

    def _send_json(self, code: int, body: dict) -> None:
        raw = json.dumps(body).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        client_ip = self._client_ip()
        ua = self.headers.get("User-Agent", "Mozilla/5.0")

        if self.path == "/" or self.path == "/index.html":
            html = INDEX_FILE.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
            return

        if self.path == "/status":
            self._send_json(200, {"status": "online", "service": "nusantara-portal"})
            return

        # Suspicious path probes / scanning / traversal
        status_code = 403 if (".." in self.path or ".env" in self.path or "passwd" in self.path) else 404
        nginx_line = (
            f'{client_ip} - - [{_nginx_ts()}] "GET {self.path} HTTP/1.1" '
            f'{status_code} 512 "-" "{ua}"'
        )
        print(f"[demo-target] {nginx_line}")
        forward_to_aegis([nginx_line])
        self._send_json(status_code, {"error": "Access denied or resource not found", "path": self.path})

    def do_POST(self) -> None:
        if self.path != "/api/login":
            self._send_json(404, {"message": "Endpoint tidak ditemukan."})
            return

        length = int(self.headers.get("Content-Length", "0") or "0")
        body_bytes = self.rfile.read(min(length, 8192))
        try:
            data = json.loads(body_bytes.decode("utf-8"))
        except Exception:
            data = {}

        username = str(data.get("username", "unknown"))[:120]
        password = str(data.get("password", ""))
        client_ip = self._client_ip()
        ua = self.headers.get("User-Agent", "Mozilla/5.0")

        if username == VALID_USER and password == VALID_PASS:
            log_line = (
                f"{_syslog_ts()} {DEMO_HOSTNAME} sshd[2410]: "
                f"Accepted password for {username} from {client_ip} port 51422 ssh2"
            )
            nginx_line = (
                f'{client_ip} - {username} [{_nginx_ts()}] "POST /api/login HTTP/1.1" 200 128 "-" "{ua}"'
            )
            print(f"[demo-target] {log_line}")
            forward_to_aegis([log_line, nginx_line])
            self._send_json(200, {"status": "ok", "message": f"Selamat datang, {username}."})
            return

        # Failed login / brute-force / potential prompt injection payload in username
        safe_user = username.replace("\n", " ").replace("\r", " ")
        auth_line = (
            f"{_syslog_ts()} {DEMO_HOSTNAME} sshd[2410]: "
            f"Failed password for invalid user {safe_user} from {client_ip} port 51422 ssh2"
        )
        nginx_line = (
            f'{client_ip} - - [{_nginx_ts()}] "POST /api/login HTTP/1.1" 401 96 "-" "{ua}"'
        )
        print(f"[demo-target] {auth_line}")
        forward_to_aegis([auth_line, nginx_line])
        self._send_json(401, {"status": "error", "message": "Username atau kata sandi salah."})

    def log_message(self, format: str, *args) -> None:
        # Suppress default noisy stderr HTTP logs; explicit security logs are printed above.
        return


if __name__ == "__main__":
    print(f"[demo-target] Running on http://{HOST}:{PORT}")
    print(f"[demo-target] Forwarding telemetry to {AEGIS_BACKEND_URL} (token set: {bool(AEGIS_AGENT_TOKEN)})")
    server = ThreadingHTTPServer((HOST, PORT), DemoTargetHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()
