import base64
import hmac
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
import webhook
from webhook_store import store_directory


class WebhookTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.env = {**os.environ, "HOME": temp.name, "XDG_DATA_HOME": temp.name,
                    "LOCALAPPDATA": temp.name, "no_proxy": "127.0.0.1"}

    def call(self, action, **fields):
        proc = subprocess.run([sys.executable, str(SCRIPTS / "webhook.py")],
                              input=json.dumps(dict(action=action, **fields)).encode(),
                              env=self.env, capture_output=True, timeout=20)
        result = json.loads(proc.stdout)
        self.assertEqual(proc.returncode, int(result["status"] not in {"saved", "listed", "accepted"}))
        return result

    def test_registration_and_delivery(self):
        seen = []

        class Receiver(BaseHTTPRequestHandler):
            def do_POST(self):
                seen.append((self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
                self.send_response(307 if self.path == "/redirect" else 204)
                self.send_header("Location", "/other")
                self.end_headers()

            def log_message(self, *args):
                pass

        with HTTPServer(("127.0.0.1", 0), Receiver) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                url = f"http://127.0.0.1:{server.server_port}/hook?key=local-fixture"
                options = dict(alias="项目通知", url=url)
                with ThreadPoolExecutor(3) as pool:
                    results = list(pool.map(lambda _: self.call("save", **options), range(3)))
                self.assertEqual(results, [{"status": "saved", "alias": options["alias"]}] * 3)
                self.assertEqual(self.call("list")["aliases"], [options["alias"]])
                self.assertEqual(self.call("save", alias=options["alias"], url=url+"2")["status"],
                                 "alias_conflict")
                text = '已完成 🚀\n"$HOME"'
                self.assertEqual(self.call("send", alias=options["alias"], text=text)["status"], "accepted")
                self.assertEqual(self.call("send", alias=options["alias"], payload={"x": [text]})["http"], 204)
                self.call("save", alias="redirect", url=url.split("/hook")[0]+"/redirect")
                self.assertEqual(self.call("send", alias="redirect", text="x"),
                                 {"status": "http_error", "http": 307})
                self.assertEqual(seen, [("/hook?key=local-fixture", {"text": text}),
                                        ("/hook?key=local-fixture", {"x": [text]}),
                                        ("/redirect", {"text": "x"})])
            finally:
                server.shutdown()
        with patch.dict(os.environ, self.env):
            directory = store_directory()
            for record in directory.glob("*.json"):
                self.assertNotIn(b"local-fixture", record.read_bytes())
            if os.name != "nt":
                for path in directory.iterdir():
                    self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)

    def test_signature_and_provider_formats(self):
        parts = urlsplit("https://oapi.dingtalk.com/robot/send?access_token=fixture&sign=old")
        secret = "offline-fixture"
        with patch.object(webhook.time, "time_ns", return_value=123456789000000):
            query = parse_qs(urlsplit(webhook.delivery_url(parts, secret)).query)
        expected = base64.b64encode(hmac.digest(secret.encode(), b"123456789\noffline-fixture", "sha256"))
        self.assertEqual(query, {"access_token": ["fixture"], "timestamp": ["123456789"],
                                 "sign": [expected.decode()]})
        data = {"text": "hello"}
        self.assertEqual(webhook.message_body(parts.hostname, data),
                         {"msgtype": "text", "text": {"content": "hello"}})
        self.assertEqual(webhook.message_body("open.feishu.cn", data),
                         {"msg_type": "text", "content": data})
        self.assertEqual(webhook.message_body("discord.com", data), {"content": "hello"})

    @unittest.skipUnless(os.name == "nt", "legacy Windows DPAPI record")
    def test_legacy_powershell_record(self):
        name = "旧群-ß"
        url = "https://oapi.dingtalk.com/robot/send?access_token=offline-fixture"
        with patch.dict(os.environ, self.env):
            directory = store_directory()
            directory.mkdir(parents=True)
            script = """
                Add-Type -AssemblyName System.Security
                function protect($s) {
                    $raw = [Text.Encoding]::UTF8.GetBytes($s)
                    [Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Protect($raw,$null,'CurrentUser'))
                }
                $name = $env:FIXTURE_NAME
                $key = [Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($name.ToUpperInvariant()))
                $path = Join-Path $env:FIXTURE_DIR (([BitConverter]::ToString($key)).Replace('-','') + '.json')
                $record = @{alias=$name;endpoint=(protect $env:FIXTURE_URL);secret=(protect 'fixture')}
                [IO.File]::WriteAllText($path,($record | ConvertTo-Json))
            """
            subprocess.run(["powershell", "-NoProfile", "-EncodedCommand",
                            base64.b64encode(script.encode("utf-16le")).decode()],
                           env={**self.env, "FIXTURE_NAME": name, "FIXTURE_DIR": str(directory),
                                "FIXTURE_URL": url}, check=True, capture_output=True, timeout=20)
        self.assertEqual(self.call("save", alias=name, url=url, secret="fixture")["status"], "saved")
        self.assertEqual(len(list(directory.glob("*.json"))), 1)


if __name__ == "__main__":
    unittest.main()
