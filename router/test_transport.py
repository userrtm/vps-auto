"""Run with python3 test_transport.py /path/to/gost. No root or external services."""
import contextlib
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import ug_router as app

HOST = "127.0.0.1"
DOMAIN = "router.test"


class Transport(unittest.TestCase):
    executable = os.environ.get("GOST_BIN")

    def bind(self, port=0, kind=socket.SOCK_STREAM):
        sock = socket.socket(socket.AF_INET, kind)
        self.addCleanup(sock.close)
        sock.settimeout(4)
        sock.bind((HOST, port))
        return sock

    @contextlib.contextmanager
    def peer(self, role, config):
        location = self.root / role
        location.mkdir(mode=0o700, exist_ok=True)
        (location / "gost.json").write_text(json.dumps(config))
        # Exercise system trust in the Go client without installing the test CA.
        env = dict(os.environ, HOME=str(location), SSL_CERT_FILE=str(self.ca))
        with (location / "run.log").open("wb") as stream:
            proc = subprocess.Popen([self.binary, "-C", "gost.json"], cwd=location,
                                    env=env, stdout=stream, stderr=subprocess.STDOUT)
            try:
                yield proc
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3)

    def connect(self, port):
        deadline = time.monotonic() + 16
        while True:
            try:
                return socket.create_connection((HOST, port), timeout=4)
            except ConnectionRefusedError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.1)

    def reject(self, identity, reason, old_tls=False):
        ctx = ssl.create_default_context(cafile=str(self.ca))
        ctx.load_cert_chain(identity / "client.pem", identity / "client.key")
        if old_tls:
            ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        with self.connect(self.tls_port) as raw:
            with self.assertRaises(ssl.SSLError) as error:
                with ctx.wrap_socket(raw, server_hostname=DOMAIN) as tls:
                    tls.recv(1)
            self.assertEqual(error.exception.reason, reason)

    def reject_other_source(self):
        ctx = ssl.create_default_context(cafile=str(self.ca))
        ctx.load_cert_chain(self.root / "client.pem", self.root / "client.key")
        with socket.create_connection((HOST, self.tls_port), timeout=3,
                                      source_address=("127.0.0.2", 0)) as raw:
            with self.assertRaises((ConnectionResetError, ssl.SSLEOFError, BrokenPipeError)):
                with ctx.wrap_socket(raw, server_hostname=DOMAIN):
                    self.fail("Client outside the allowed /32 completed its TLS handshake")

    def check_traffic(self):
        with self.connect(self.front) as client:
            client.sendall(b"hello")
            with self.tcp.accept()[0] as peer:
                peer.settimeout(4)
                self.assertEqual(peer.recv(5, socket.MSG_WAITALL), b"hello")
                peer.sendall(b"reply")
                self.assertEqual(client.recv(5, socket.MSG_WAITALL), b"reply")

        endpoint = HOST, self.front
        clients = {os.urandom(1200): self.bind(0, socket.SOCK_DGRAM) for _ in range(4)}
        # Wait for the independent UDP listener before the interleaved round trip.
        probe = next(iter(clients.values()))
        self.udp.settimeout(0.25)
        for _ in range(64):
            probe.sendto(b"ready", endpoint)
            try:
                self.assertEqual(self.udp.recvfrom(1024)[0], b"ready")
                break
            except socket.timeout:
                pass
        else:
            self.fail("UDP bind timed out")
        self.udp.settimeout(4)
        for payload, client in clients.items():
            client.sendto(payload, endpoint)
        received = dict(self.udp.recvfrom(2048) for _ in clients)
        self.assertEqual(received.keys(), clients.keys())
        self.assertEqual(len(set(received.values())), len(clients))
        for payload, addr in reversed(received.items()):
            self.udp.sendto(payload[::-1], addr)
        for payload, client in clients.items():
            self.assertEqual(client.recvfrom(2048), (payload[::-1], endpoint))

    def test_reverse_transport(self):
        if not self.executable:
            self.skipTest("Pass GOST_BIN or a binary path to test_transport.py")
        self.binary = Path(self.executable).resolve(strict=True)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        app.loopback(self.binary, self.root)
        self.ca = self.root / "test-ca.pem"
        foreign = self.root / "foreign"
        foreign.mkdir()
        app.client_identity(foreign)
        self.tcp = self.bind()
        self.tcp.listen()
        target = self.tcp.getsockname()[1]
        self.udp = self.bind(target, socket.SOCK_DGRAM)
        with self.bind() as tls, self.bind() as front:
            self.tls_port, self.front = tls.getsockname()[1], front.getsockname()[1]
            self.bind(self.front, socket.SOCK_DGRAM).close()

        entry = app.entry_config(self.root, HOST, HOST, self.tls_port)

        def node(name):
            return app.node_config(self.root, name, HOST, self.tls_port, HOST, self.front, target)

        with contextlib.ExitStack() as peers:
            with self.peer("server", entry):
                with mock.patch.object(app, "ROOT", self.root), mock.patch.object(app, "TLS_PORT", self.tls_port), \
                        mock.patch.dict(os.environ, {"SSL_CERT_FILE": str(self.ca)}):
                    self.reject(foreign, "TLSV1_ALERT_UNKNOWN_CA")
                    app.verified_tunnel(DOMAIN, HOST)
                self.reject(self.root, "TLSV1_ALERT_PROTOCOL_VERSION", old_tls=True)
                self.reject_other_source()
                with self.peer("wrong-name", node("wrong.test")):
                    log = self.root / "wrong-name" / "run.log"
                    for _ in range(50):
                        if "valid for router.test, not wrong.test" in log.read_text():
                            break
                        time.sleep(0.1)
                    else:
                        self.fail(f"DNS mismatch not reported: {log.read_text()[-500:]}")
                client = peers.enter_context(self.peer("trusted", node(DOMAIN)))
                self.check_traffic()
            time.sleep(0.3)
            with self.peer("server", entry):
                self.check_traffic()
                self.assertIsNone(client.poll(), "Node process terminated on disconnect")


if __name__ == "__main__":
    if len(sys.argv) == 2 and not sys.argv[1].startswith("-"):
        Transport.executable = sys.argv.pop()
    if not Transport.executable:
        sys.exit("Usage: python3 test_transport.py /path/to/gost")
    unittest.main(verbosity=2)
