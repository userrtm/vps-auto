"""Loopback-only test for check_exit.probe. Run with python3 -B test_exit443.py /path/to/gost."""
import contextlib
import http.client
import http.server
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

import check_exit
import test_native443 as harness
import ug_tls443 as app

HOST, DOMAIN = harness.HOST, harness.DOMAIN
REPORTED = "192.0.2.19"  # Test response only, never a network destination.


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append(self.path)
        body = (REPORTED + "\n").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class CheckExit(unittest.TestCase):
    executable = os.environ.get("GOST_BIN")
    bind = harness.NativeTest.bind
    reserve_front = harness.NativeTest.reserve_front
    peer = harness.NativeTest.peer
    wait_port = harness.NativeTest.wait_port

    def https_server(self):
        root = self.root
        key = root / "ip.key"
        cert = root / "ip.pem"
        subprocess.run(["openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-x509", "-nodes", "-days", "1", "-subj", "/CN=127.0.0.1",
                        "-addext", "subjectAltName=IP:127.0.0.1",
                        "-addext", "basicConstraints=critical,CA:FALSE",
                        "-addext", "keyUsage=critical,digitalSignature",
                        "-addext", "extendedKeyUsage=serverAuth",
                        "-keyout", key, "-out", cert], check=True, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
        self.ca = root / "trust-bundle.pem"
        self.ca.write_bytes((root / "test-ca.pem").read_bytes() + cert.read_bytes())
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        server = http.server.ThreadingHTTPServer((HOST, 0), Handler)
        self.addCleanup(server.server_close)
        server.requests = []
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(worker.join, 2)
        self.addCleanup(server.shutdown)
        return server

    def test_tls_exit(self):
        self.check_mode(False, "aes-256-gcm")

    def test_native_exit(self):
        self.check_mode(True, "chacha20-ietf-poly1305")

    def check_mode(self, native, cipher):
        if not self.executable:
            self.skipTest("Pass GOST_BIN or a binary path")
        self.binary = Path(self.executable).resolve(strict=True)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        harness.issue_certs(self.root)
        https = self.https_server()
        url = f"https://{HOST}:{https.server_port}/"
        self.reserved = []
        tls, public, bridge, ss = (self.reserve_front() for _ in range(4))
        for sock in self.reserved:
            sock.close()
        auth = {"username": cipher, "password": secrets.token_hex(24)}
        entry = app.entry_config(self.root, HOST, HOST, tls, public, bridge)
        if native:
            entry = app.native_config(entry, public_port=public, bridge_port=bridge)
        node = app.node_config(self.root, DOMAIN, HOST, tls, HOST, bridge, ss)

        with contextlib.ExitStack() as stack:
            env = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}
            env.update(SSL_CERT_FILE=str(self.ca))
            stack.enter_context(mock.patch.dict(os.environ, env, clear=True))
            stack.enter_context(self.peer("ss-server", harness.ss_server(ss, auth), ss))
            stack.enter_context(self.peer("edge", entry, public))
            stack.enter_context(self.peer("node", node, bridge))

            def probe(domain=DOMAIN, password=auth["password"], expected=REPORTED):
                args = (self.binary, domain, HOST, public, cipher, password, url, expected)
                if native:
                    return check_exit.probe(*args, native=True)
                return check_exit.probe(*args)

            self.assertEqual(probe(), REPORTED)
            self.assertEqual(https.requests, ["/"])
            with self.assertRaises(RuntimeError) as error:
                probe(expected="192.0.2.20")
            self.assertIn(REPORTED, str(error.exception))
            self.assertIn("192.0.2.20", str(error.exception))
            self.assertEqual(https.requests, ["/", "/"])
            errors = (OSError, RuntimeError, http.client.HTTPException)
            with self.assertRaises(errors):
                probe(password=secrets.token_hex(24))
            self.assertEqual(https.requests, ["/", "/"])
            if not native:
                with self.assertRaises(errors):
                    probe(domain="mismatch.test")
                self.assertEqual(https.requests, ["/", "/"])

            # Keep the entry CA trusted, but remove trust in the HTTPS test service.
            with mock.patch.dict(os.environ, SSL_CERT_FILE=str(self.root / "test-ca.pem")):
                with self.assertRaises(ssl.SSLCertVerificationError):
                    probe()
            self.assertEqual(https.requests, ["/", "/"])


if __name__ == "__main__":
    if len(sys.argv) == 2 and not sys.argv[1].startswith("-"):
        CheckExit.executable = sys.argv.pop()
    if not CheckExit.executable:
        sys.exit("Usage: python3 test_exit443.py /path/to/gost")
    unittest.main(verbosity=2)
