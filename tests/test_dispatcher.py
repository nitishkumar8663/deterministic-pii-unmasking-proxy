"""Tests for the dispatcher wrapper, against a mock /dispatch."""
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from pii_proxy.audit import AuditLog
from pii_proxy.dispatcher import DispatcherClient, DispatcherError
from pii_proxy.proxy import PostFlightProxy, PreFlightProxy
from pii_proxy.vault import TokenVault


def make_mock_server():
    """A mock dispatcher: echoes the redacted text back in reply."""

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            payload = json.loads(self.rfile.read(length) or b"{}")
            text = payload.get("text") or ""
            body = json.dumps({
                "route": "echo", "action": None,
                "reply": "You said: " + text,
                "reason": "mock",
            }).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


class TestDispatcherClient(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.vault = TokenVault(os.path.join(self.tmp.name, "vault.db"))
        self.audit = AuditLog(os.path.join(self.tmp.name, "audit.jsonl"))
        self.pre = PreFlightProxy(self.vault, self.audit)
        self.post = PostFlightProxy(self.vault, self.audit)
        self.server = make_mock_server()
        port = self.server.server_address[1]
        self.client = DispatcherClient(
            self.pre, self.post,
            base_url=f"http://127.0.0.1:{port}", timeout=10)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.vault.close()
        self.tmp.cleanup()

    def test_wrapped_call_redacts_then_restores(self):
        text = "Hi, my name is Aarav Sharma, card 4111 1111 1111 1111."
        result = self.client.call(text)
        # The mock echoes the redacted text: the raw reply must hold
        # no original PII, the restored reply must hold all of it.
        self.assertNotIn("Aarav Sharma", result["reply"])
        self.assertNotIn("4111 1111 1111 1111", result["reply"])
        self.assertIn("Aarav Sharma", result["restored_reply"])
        self.assertIn("4111 1111 1111 1111", result["restored_reply"])
        self.assertEqual(result["restored_count"], 2)
        self.assertNotIn("Aarav Sharma", result["redacted"])

    def test_unreachable_dispatcher_raises_and_sends_nothing(self):
        dead = DispatcherClient(
            self.pre, self.post,
            base_url="http://127.0.0.1:1", timeout=5)
        with self.assertRaises(DispatcherError):
            dead.call("Hi, my name is Aarav Sharma.")

    def test_no_pii_call_passes_through(self):
        result = self.client.call("What is 2 plus 2?")
        self.assertEqual(result["redacted"], "What is 2 plus 2?")
        self.assertEqual(result["restored_reply"],
                         "You said: What is 2 plus 2?")
        self.assertEqual(result["restored_count"], 0)


class TestDispatcherReplyNone(unittest.TestCase):
    def test_reply_none_becomes_empty_string(self):
        class NullHandler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(length)
                body = json.dumps({"route": "action", "action": "x",
                                   "reply": None,
                                   "reason": "mock"}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), NullHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                vault = TokenVault(os.path.join(tmp, "vault.db"))
                audit = AuditLog(os.path.join(tmp, "audit.jsonl"))
                pre = PreFlightProxy(vault, audit)
                post = PostFlightProxy(vault, audit)
                port = server.server_address[1]
                client = DispatcherClient(
                    pre, post, base_url=f"http://127.0.0.1:{port}",
                    timeout=10)
                result = client.call("Hello.")
                self.assertEqual(result["reply"], "")
                self.assertEqual(result["restored_reply"], "")
                vault.close()
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
