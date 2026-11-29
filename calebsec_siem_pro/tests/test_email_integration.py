import http.cookiejar
import json
import os
import re
import shlex
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPCookieProcessor, Request, build_opener

ROOT = Path(__file__).resolve().parents[2]


class EmailIntegrationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.db = Path(temporary.name) / "siem.db"
        self.cookies = http.cookiejar.CookieJar()
        self.client = build_opener(HTTPCookieProcessor(self.cookies))

    def start_app(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        self.base = f"http://127.0.0.1:{port}"
        manifest = (ROOT / "calebsec_siem_pro/render.yaml").read_text()
        startup = re.search(r"^\s*startCommand: (.+)$", manifest, re.MULTILINE)[1]
        env = {
            **os.environ,
            "PATH": f"{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}",
            "PORT": str(port),
            "SIEM_DB_PATH": str(self.db),
            "ENABLE_MACOS_INGEST": "false",
            "DEMO_MODE": "false",
            "ADMIN_USERNAME": "test-admin",
            "ADMIN_PASSWORD": "test-password",
            "SESSION_SECRET": "test-only-session-secret",
            "SESSION_COOKIE_SECURE": "false",
            "EMAIL_TRUSTED_AUTHSERV_IDS": "",
            "EMAIL_BLOCKLIST": "",
        }
        cwd, command = startup.removeprefix("cd ").split(" && ", 1)
        args = [str(port) if part == "$PORT" else part for part in shlex.split(command)]
        server_log = self.db.with_suffix(".log")
        with server_log.open("wb") as output:
            server = subprocess.Popen(
                args, cwd=ROOT / cwd, env=env, stdout=output, stderr=output
            )
        self.addCleanup(self.stop_app, server)
        for _ in range(100):
            if server.poll() is not None:
                break
            try:
                if self.request("/health")[0] == 200:
                    return server
            except URLError:
                time.sleep(0.05)
        self.fail(server_log.read_text())

    @staticmethod
    def stop_app(server):
        if server.poll() is None:
            server.terminate()
            server.wait(timeout=5)

    def request(self, path, fields=None, *, payload=None, content_type=None):
        if fields is not None:
            payload = urlencode(fields).encode()
        request = Request(self.base + path, data=payload)
        if content_type:
            request.add_header("Content-Type", content_type)
        try:
            response = self.client.open(request, timeout=5)
        except HTTPError as exc:
            response = exc
        with response:
            return response.code, response.url, response.read().decode()

    def test_email_workflow_survives_restart(self):
        server = self.start_app()

        status, url, _ = self.request("/email-analysis")
        self.assertEqual((status, url), (200, self.base + "/login"))
        self.assertEqual(
            self.request("/email-analysis/1/export")[1], self.base + "/login"
        )
        status, _, dashboard = self.request(
            "/login", {"username": "test-admin", "password": "test-password"}
        )
        self.assertEqual(status, 200)
        self.assertIn('href="/email-analysis">Email Headers', dashboard)
        self.assertEqual(self.request("/static/logo.css")[0], 200)
        status, _, page = self.request("/email-analysis")
        self.assertEqual(status, 200)
        token = re.search(r'name="csrf" value="([^"]+)"', page)[1]

        headers = "From: a@example.com\nSubject: <script>alert(1)</script>"
        fields = {"headers": headers, "csrf": token}
        self.assertEqual(
            self.request("/email-analysis", {**fields, "csrf": "wrong"})[0], 403
        )
        self.assertEqual(
            self.request("/email-analysis", {**fields, "headers": "invalid"})[0], 400
        )
        status, url, page = self.request("/email-analysis", fields)
        self.assertEqual((status, url), (200, self.base + "/email-analysis?ident=1"))
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)

        action = {"csrf": token, "action": "case"}
        for _ in range(2):
            self.assertEqual(self.request("/email-analysis/1/escalate", action)[0], 200)
        with closing(sqlite3.connect(self.db)) as connection:
            self.assertEqual(
                connection.execute("SELECT count(*) FROM alerts").fetchone()[0], 1
            )
            self.assertEqual(
                connection.execute("SELECT count(*) FROM cases").fetchone()[0], 1
            )
            self.assertEqual(
                connection.execute(
                    "SELECT actor FROM email_investigations WHERE id=1"
                ).fetchone(),
                ("test-admin",),
            )

        path = ROOT / "sample_logs/email_header_example.eml"
        payload = (
            (
                f'--calebsec-test\r\nContent-Disposition: form-data; name="csrf"\r\n\r\n{token}\r\n'
                '--calebsec-test\r\nContent-Disposition: form-data; name="upload"; filename="sample.eml"\r\n'
                "Content-Type: message/rfc822\r\n\r\n"
            ).encode()
            + path.read_bytes()
            + b"\r\n--calebsec-test--\r\n"
        )
        status, url, _ = self.request(
            "/email-analysis",
            payload=payload,
            content_type="multipart/form-data; boundary=calebsec-test",
        )
        self.assertEqual((status, url), (200, self.base + "/email-analysis?ident=2"))

        self.stop_app(server)
        self.start_app()
        status, _, data = self.request("/email-analysis/1/export")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data)["subject"], "<script>alert(1)</script>")
        self.assertEqual(self.request("/email-analysis/999/export")[0], 404)
