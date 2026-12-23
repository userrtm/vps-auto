"""Run with python3 test_tls443.py /path/to/gost. No root or external services."""
import contextlib
import json
import os
from pathlib import Path
import select
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest

import ug_tls443 as app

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

    def reject(self, port, reason, identity=None, old_tls=False):
        ctx = ssl.create_default_context(cafile=str(self.ca))
        if identity:
            ctx.load_cert_chain(identity / "client.pem", identity / "client.key")
        if old_tls:
            ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        with self.connect(port) as raw:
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

    def reject_other_router(self, port):
        endpoint = HOST, port
        with socket.create_connection(endpoint, timeout=3, source_address=("127.0.0.2", 0)) as tcp:
            try:
                tcp.sendall(b"unlisted")
                self.assertEqual(tcp.recv(1), b"")
            except ConnectionResetError:
                pass
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.bind(("127.0.0.2", 0))
            udp.sendto(b"unlisted", endpoint)
            self.assertFalse(select.select([self.tcp, self.udp], [], [], 0.3)[0],
                             "Unlisted router reached the target")

    def check_public_tls(self):
        # The public endpoint accepts regular TLS, unlike the node mTLS endpoint.
        self.reject(self.public, "TLSV1_ALERT_PROTOCOL_VERSION", old_tls=True)
        ctx = ssl.create_default_context(cafile=str(self.ca))
        with self.connect(self.public) as raw, ctx.wrap_socket(raw, server_hostname=DOMAIN) as conn:
            self.assertEqual(conn.version(), "TLSv1.3")
        with self.connect(self.public) as raw:
            try:
                raw.sendall(b"not-a-tls-record")
                self.assertEqual(raw.recv(128), b"")
            except ConnectionResetError:
                pass
        self.assertFalse(select.select([self.tcp], [], [], 0.1)[0], "Plaintext reached the target")

    def wrong_hostname(self, role, config, port=None):
        with self.peer(role, config):
            if port:
                with self.connect(port) as incoming:
                    incoming.sendall(b"hello")
                    try:
                        self.assertEqual(incoming.recv(1), b"")
                    except ConnectionResetError:
                        pass
            log = self.root / role / "run.log"
            for _ in range(50):
                if "valid for router.test, not wrong.test" in log.read_text():
                    return
                time.sleep(0.1)
            self.fail(f"DNS mismatch not reported: {log.read_text()[-500:]}")

    def tcp_echo(self, port):
        with self.connect(port) as client:
            client.sendall(b"hello")
            with self.tcp.accept()[0] as peer:
                peer.settimeout(4)
                self.assertEqual(peer.recv(5, socket.MSG_WAITALL), b"hello")
                peer.sendall(b"reply")
                self.assertEqual(client.recv(5, socket.MSG_WAITALL), b"reply")

    def check_traffic(self, port):
        self.tcp_echo(port)
        endpoint = HOST, port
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

    def reserve_front(self):
        port = self.bind()
        number = port.getsockname()[1]
        self.reserved.extend([port, self.bind(number, socket.SOCK_DGRAM)])
        return number

    def test_certified_transport(self):
        if not self.executable:
            self.skipTest("Pass GOST_BIN or a binary path to test_tls443.py")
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
        other = self.bind()
        other.listen()
        alternate = other.getsockname()[1]
        other_udp = self.bind(alternate, socket.SOCK_DGRAM)
        self.reserved = []
        self.tls_port, self.public, bridge, front, invalid, alternate_front = (
            self.reserve_front() for _ in range(6))
        for sock in self.reserved:
            sock.close()
        entry = app.entry_config(self.root, HOST, HOST, self.tls_port, self.public, bridge)

        def node(name):
            return app.node_config(self.root, name, HOST, self.tls_port, HOST, bridge, target)

        def gateway(name, port):
            return app.gateway_config(name, HOST, self.public, HOST, port, HOST)

        with contextlib.ExitStack() as peers:
            with self.peer("server", entry):
                self.reject(self.tls_port, "TLSV1_ALERT_UNKNOWN_CA", foreign)
                self.reject(self.tls_port, "TLSV13_ALERT_CERTIFICATE_REQUIRED")
                self.reject(self.tls_port, "TLSV1_ALERT_PROTOCOL_VERSION", self.root, old_tls=True)
                self.reject_other_source()
                self.wrong_hostname("bad-node", node("wrong.test"))
                client = peers.enter_context(self.peer("trusted", node(DOMAIN)))
                self.tcp_echo(bridge)
                self.check_public_tls()
                self.wrong_hostname("bad-gateway", gateway("wrong.test", invalid), invalid)
                router = peers.enter_context(self.peer("router-client", gateway(DOMAIN, front)))
                self.check_traffic(front)
                self.reject_other_router(front)
                # A client asking for a different destination must reach only our bridge.
                alternate_request = gateway(DOMAIN, alternate_front)
                for service in alternate_request["services"]:
                    service["forwarder"] = {"nodes": [{"name": "other", "addr": f"{HOST}:{alternate}"}]}
                with self.peer("alternate-request", alternate_request):
                    self.check_traffic(alternate_front)
                    self.assertFalse(select.select([other, other_udp], [], [], 0.1)[0])
            time.sleep(0.3)
            with self.peer("server", entry):
                self.tcp_echo(bridge)
                self.check_traffic(front)
                self.assertIsNone(client.poll(), "Node process terminated on disconnect")
                self.assertIsNone(router.poll(), "Gateway process terminated on disconnect")


if __name__ == "__main__":
    if len(sys.argv) == 2 and not sys.argv[1].startswith("-"):
        Transport.executable = sys.argv.pop()
    if not Transport.executable:
        sys.exit("Usage: python3 test_tls443.py /path/to/gost")
    unittest.main(verbosity=2)
