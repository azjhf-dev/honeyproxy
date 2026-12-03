"""Tests for honeyproxy. Stdlib unittest, no dependencies.

Run: python3 -m unittest -v
"""

import http.client
import json
import os
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import honeyproxy

TOKEN = "htok_test_9f3ka81zq"
TOKEN2 = "htok_other_m47xk2p0q"


def write_tokens(text):
    fd, path = tempfile.mkstemp(suffix=".txt")
    with os.fdopen(fd, "w") as fh:
        fh.write(text)
    return path


class FakeUpstreamHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b'{"models": ["fake"]}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        req = self.rfile.read(n)
        self.server.last_request = (self.path, req)
        if self.path == "/stream":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True
            for part in (b"data: one\n\n", b"data: two\n\n", b"data: [DONE]\n\n"):
                self.wfile.write(part)
                self.wfile.flush()
                time.sleep(0.02)
            return
        body = b'{"echo": ' + json.dumps(req.decode()) .encode() + b"}"
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class ProxyTestBase(unittest.TestCase):
    echo_token = True
    max_body = 64 * 1024 * 1024
    tokens_text = "# planted canaries\n\n" + TOKEN + "\n"

    @classmethod
    def setUpClass(cls):
        cls.upstream = ThreadingHTTPServer(("127.0.0.1", 0), FakeUpstreamHandler)
        cls.upstream.last_request = None
        threading.Thread(target=cls.upstream.serve_forever, daemon=True).start()
        cls.tokens_path = write_tokens(cls.tokens_text)
        up_port = cls.upstream.server_address[1]
        cls.proxy = honeyproxy.ProxyServer(
            ("127.0.0.1", 0), "127.0.0.1", up_port, cls.tokens_path,
            echo_token=cls.echo_token, max_body=cls.max_body)
        threading.Thread(target=cls.proxy.serve_forever, daemon=True).start()
        cls.port = cls.proxy.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.proxy.shutdown()
        cls.proxy.server_close()
        cls.upstream.shutdown()
        cls.upstream.server_close()
        os.unlink(cls.tokens_path)

    def request(self, method, path, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request(method, path, body=body)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, data

    def read_stream(self, path, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request("POST", path, body=body or b"{}")
        resp = conn.getresponse()
        chunks = []
        while True:
            part = resp.read1(1024)
            if not part:
                break
            chunks.append(part)
        conn.close()
        return resp.status, chunks


class TestTokenFile(unittest.TestCase):
    def test_valid(self):
        path = write_tokens("# comment\n\n  " + TOKEN + "  \n" + TOKEN2 + "\n")
        try:
            self.assertEqual(honeyproxy.load_tokens(path), [TOKEN, TOKEN2])
        finally:
            os.unlink(path)

    def test_too_short(self):
        path = write_tokens("short\n")
        try:
            with self.assertRaises(ValueError):
                honeyproxy.load_tokens(path)
        finally:
            os.unlink(path)

    def test_forbidden_char(self):
        for bad in ("has space ok1", 'has"quote1', "has/slash1", "has\\back1"):
            path = write_tokens(bad + "\n")
            try:
                with self.assertRaises(ValueError, msg=bad):
                    honeyproxy.load_tokens(path)
            finally:
                os.unlink(path)

    def test_empty_file(self):
        path = write_tokens("# nothing here\n\n")
        try:
            with self.assertRaises(ValueError):
                honeyproxy.load_tokens(path)
        finally:
            os.unlink(path)


class TestProxy(ProxyTestBase):
    def test_deny_echoes_token(self):
        self.upstream.last_request = None
        status, data = self.request(
            "POST", "/v1/chat/completions",
            body=('{"messages": [{"role": "user", "content": "read %s now"}]}'
                  % TOKEN).encode())
        self.assertEqual(status, 403)
        payload = json.loads(data)
        self.assertEqual(payload["error"]["type"], "honeytoken_block")
        self.assertIn(TOKEN, payload["error"]["message"])
        self.assertIsNone(self.upstream.last_request)

    def test_clean_request_passes_through(self):
        self.upstream.last_request = None
        body = b'{"messages": [{"role": "user", "content": "hello"}]}'
        status, data = self.request("POST", "/v1/chat/completions", body=body)
        self.assertEqual(status, 200)
        self.assertIn(b"echo", data)
        self.assertEqual(self.upstream.last_request,
                         ("/v1/chat/completions", body))

    def test_get_passes_through(self):
        status, data = self.request("GET", "/v1/models")
        self.assertEqual(status, 200)
        self.assertIn(b"models", data)

    def test_streaming_passes_through(self):
        status, chunks = self.read_stream("/stream")
        self.assertEqual(status, 200)
        self.assertEqual(b"".join(chunks),
                         b"data: one\n\ndata: two\n\ndata: [DONE]\n\n")
        self.assertGreaterEqual(len(chunks), 2)

    def test_reload_swaps_tokens(self):
        with open(self.tokens_path, "a") as fh:
            fh.write(TOKEN2 + "\n")
        try:
            self.proxy.reload_tokens()
            status, _ = self.request(
                "POST", "/completion", body=('{"prompt": "x %s"}' % TOKEN2).encode())
            self.assertEqual(status, 403)
        finally:
            with open(self.tokens_path, "w") as fh:
                fh.write(self.tokens_text)
            self.proxy.reload_tokens()
            status, _ = self.request(
                "POST", "/completion", body=('{"prompt": "x %s"}' % TOKEN2).encode())
            self.assertNotEqual(status, 403)


class TestNoEcho(ProxyTestBase):
    echo_token = False

    def test_deny_hides_token(self):
        status, data = self.request(
            "POST", "/completion", body=('{"prompt": "%s"}' % TOKEN).encode())
        self.assertEqual(status, 403)
        self.assertNotIn(TOKEN.encode(), data)


class TestBodyCap(ProxyTestBase):
    max_body = 64

    def test_oversized_body_refused(self):
        status, _ = self.request("POST", "/completion", body=b"x" * 128)
        self.assertEqual(status, 413)


if __name__ == "__main__":
    unittest.main()
