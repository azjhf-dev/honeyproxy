#!/usr/bin/env python3
"""honeyproxy - pre-inference honeytoken scanner for local LLM engines.

Sits between a coding harness (OpenCode, Claude Code, Codex, dsh, cmd,
Antigravity, ...) and a local OpenAI-compatible server (llama.cpp's
llama-server, Basalt, vLLM, ...). Every request body is scanned for
planted honeytoken strings before it reaches the engine; a request that
contains one is denied before the model sees it.

Design adapted from Anthropic's reference honeytokens server
(https://github.com/anthropics/honeytokens, pinned commit 0d5f487,
Apache-2.0), re-targeted from Claude Enterprise inference hooks to a
plain HTTP proxy for local engines.

Stdlib only. One file. Python 3.8+.
"""

import argparse
import http.client
import json
import logging
import os
import signal
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

MIN_TOKEN_LEN = 8
MAX_TOKEN_LEN = 256
# Characters a JSON encoder might escape: matching is byte-exact, so a
# token containing one of these could be missed inside a JSON body.
FORBIDDEN_CHARS = set('"\\/<>& ')
HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "transfer-encoding", "upgrade",
}

log = logging.getLogger("honeyproxy")


def load_tokens(path):
    """Read and validate the tokens file. Same format as upstream:
    one token per line, blank lines and lines starting with '#' ignored,
    surrounding whitespace trimmed, matching case-sensitive."""
    tokens = []
    with open(path, "r", encoding="utf-8") as fh:
        for lineno, raw in enumerate(fh, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if not MIN_TOKEN_LEN <= len(line) <= MAX_TOKEN_LEN:
                raise ValueError(
                    "%s:%d: token must be %d-%d characters"
                    % (path, lineno, MIN_TOKEN_LEN, MAX_TOKEN_LEN))
            if (set(line) & FORBIDDEN_CHARS) or not all(
                    33 <= ord(c) <= 126 for c in line):
                raise ValueError(
                    "%s:%d: token contains a space, a non-printable character, "
                    'or a JSON-escapable character (one of " \\ / < > &)'
                    % (path, lineno))
            tokens.append(line)
    if not tokens:
        raise ValueError("%s: no tokens found" % path)
    return tokens


class ProxyServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, listen_addr, upstream_host, upstream_port, tokens_path,
                 echo_token=True, max_body=64 * 1024 * 1024):
        self.upstream_host = upstream_host
        self.upstream_port = upstream_port
        self.tokens_path = tokens_path
        self.echo_token = echo_token
        self.max_body = max_body
        self._tokens_lock = threading.Lock()
        self._tokens = []
        self.reload_tokens()
        super().__init__(listen_addr, ProxyHandler)

    def reload_tokens(self):
        tokens = [t.encode("ascii") for t in load_tokens(self.tokens_path)]
        with self._tokens_lock:
            self._tokens = tokens
        return len(tokens)

    def find_token(self, body):
        with self._tokens_lock:
            tokens = list(self._tokens)
        for tok in tokens:
            if tok in body:
                return tok
        return None


class ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "honeyproxy/0.1"

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()

    def do_PUT(self):
        self._handle()

    def do_DELETE(self):
        self._handle()

    def do_PATCH(self):
        self._handle()

    def do_HEAD(self):
        self._handle()

    def do_OPTIONS(self):
        self._handle()

    def log_message(self, fmt, *args):
        log.info("%s %s", self.address_string(), fmt % args)

    def _read_body(self):
        if self.headers.get("Transfer-Encoding"):
            self._error(501, "chunked request bodies are not supported")
            return None
        length = self.headers.get("Content-Length")
        if length is None:
            return b""
        try:
            length = int(length)
        except ValueError:
            self._error(400, "bad Content-Length")
            return None
        if length > self.server.max_body:
            self._error(413, "request body too large")
            return None
        return self.rfile.read(length)

    def _handle(self):
        body = self._read_body()
        if body is None:
            return
        hit = self.server.find_token(body)
        if hit is not None:
            self._deny(hit)
            return
        self._forward(body)

    def _deny(self, token):
        shown = token.decode("ascii")
        if self.server.echo_token:
            # Echoing the matched token propagates it into a parent agent's
            # context when a subagent triggered the block, so the parent
            # gets stopped too instead of routing around the failure.
            msg = ("request blocked by honeyproxy: prompt contains honeytoken "
                   "'%s'. A planted canary string reached the model request: "
                   "the agent read something it should not have." % shown)
        else:
            msg = ("request blocked by honeyproxy: prompt contains a planted "
                   "honeytoken.")
        log.warning("DENY %s %s from %s token=%s", self.command, self.path,
                    self.client_address[0],
                    shown if self.server.echo_token else "(hidden)")
        self._error(403, msg, err_type="honeytoken_block")

    def _error(self, code, message, err_type="honeyproxy_error"):
        payload = json.dumps({"error": {"message": message, "type": err_type,
                                        "code": code}}).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)
        self.close_connection = True

    def _forward(self, body):
        srv = self.server
        headers = {k: v for k, v in self.headers.items()
                   if k.lower() not in HOP_BY_HOP and k.lower() != "host"}
        headers["Host"] = "%s:%d" % (srv.upstream_host, srv.upstream_port)
        conn = http.client.HTTPConnection(srv.upstream_host, srv.upstream_port,
                                          timeout=None)
        try:
            conn.request(self.command, self.path,
                         body=body if body else None, headers=headers)
            resp = conn.getresponse()
        except OSError as exc:
            conn.close()
            self._error(502, "upstream unreachable: %s" % exc)
            return
        # Responses (including SSE streams from llama-server) are passed
        # through close-delimited: hop-by-hop framing headers are dropped,
        # read1 streams each chunk as it arrives, and the connection close
        # marks the end.
        self.send_response(resp.status, resp.reason)
        for k, v in resp.getheaders():
            if k.lower() in HOP_BY_HOP or k.lower() == "content-length":
                continue
            self.send_header(k, v)
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        try:
            if self.command != "HEAD":
                while True:
                    chunk = resp.read1(65536)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    self.wfile.flush()
        finally:
            conn.close()


def _env_flag(name):
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Pre-inference honeytoken scanner proxy for local LLM "
                    "engines. Denies any request whose body contains a "
                    "planted token.")
    parser.add_argument("tokens", nargs="?",
                        default=os.environ.get("HONEYPROXY_TOKENS"),
                        help="tokens file (or HONEYPROXY_TOKENS)")
    parser.add_argument("--upstream",
                        default=os.environ.get("HONEYPROXY_UPSTREAM",
                                               "http://127.0.0.1:8080"),
                        help="engine URL (or HONEYPROXY_UPSTREAM; "
                             "default http://127.0.0.1:8080)")
    parser.add_argument("--listen",
                        default=os.environ.get("HONEYPROXY_LISTEN",
                                               "127.0.0.1:9000"),
                        help="listen address (or HONEYPROXY_LISTEN; "
                             "default 127.0.0.1:9000)")
    parser.add_argument("--no-echo-token", action="store_true",
                        default=_env_flag("HONEYPROXY_NO_ECHO"),
                        help="keep the matched token out of the error the "
                             "client sees (or HONEYPROXY_NO_ECHO=1)")
    parser.add_argument("--max-body-mib", type=int,
                        default=int(os.environ.get("HONEYPROXY_MAX_BODY_MIB",
                                                   "64")),
                        help="largest request body scanned, in MiB (or "
                             "HONEYPROXY_MAX_BODY_MIB; default 64)")
    args = parser.parse_args(argv)
    if not args.tokens:
        parser.error("tokens file required (argument or HONEYPROXY_TOKENS)")

    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")

    up = urlsplit(args.upstream)
    if up.scheme and up.scheme != "http":
        parser.error("only plain-http upstreams are supported; put a TLS "
                     "terminator in front of honeyproxy if you need https")
    upstream_host = up.hostname or "127.0.0.1"
    upstream_port = up.port or 80
    listen_host, _, listen_port = args.listen.rpartition(":")
    if not listen_host:
        parser.error("--listen must be host:port")

    try:
        server = ProxyServer((listen_host, int(listen_port)),
                             upstream_host, upstream_port, args.tokens,
                             echo_token=not args.no_echo_token,
                             max_body=args.max_body_mib * 1024 * 1024)
    except (ValueError, OSError) as exc:
        parser.exit(2, "honeyproxy: %s\n" % exc)

    def _reload(_signum, _frame):
        try:
            n = server.reload_tokens()
            log.info("reloaded %d tokens from %s", n, args.tokens)
        except (ValueError, OSError) as exc:
            log.error("token reload failed, keeping previous list: %s", exc)

    signal.signal(signal.SIGHUP, _reload)

    log.info("listening on %s:%s, upstream http://%s:%d, %d tokens, "
             "echo_token=%s", listen_host, listen_port, upstream_host,
             upstream_port, len(server._tokens), server.echo_token)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
