"""Offline SS integration test: python3 -B test_native443.py /path/to/gost."""
import contextlib
import copy
import json
import os
from pathlib import Path
import secrets
import select
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import ug_tls443 as app

HOST, DOMAIN = "127.0.0.1", "router.test"
METHOD = "chacha20-ietf-poly1305"


def issue_certs(root):
    """Use a disposable local issuer. No system CA files or DNS are changed."""
    app.client_identity(root)

    def issue(*args):
        subprocess.run(["openssl", *args], cwd=root, check=True, timeout=10,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    issue("req", "-x509", *key, "-days", "1", "-subj", "/CN=Test CA",
          "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign",
          "-keyout", "test-ca.key", "-out", "test-ca.pem")
    issue("req", "-new", *key, "-subj", f"/CN={DOMAIN}", "-keyout", "server.key", "-out", "test.csr")
    (root / "test.ext").write_text(f"subjectAltName=DNS:{DOMAIN}\nbasicConstraints=critical,CA:FALSE\n"
                                   "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n")
    issue("x509", "-req", "-in", "test.csr", "-days", "1", "-CA", "test-ca.pem",
          "-CAkey", "test-ca.key", "-CAcreateserial", "-extfile", "test.ext", "-out", "server.pem")
    (root / "test-ca.key").unlink()


def ss_server(port, auth):
    return {"services": [
        {"name": method, "addr": f"{HOST}:{port}", "listener": {"type": proto},
         "handler": {"type": method, "auth": auth}}
        for proto, method in (("tcp", "ss"), ("udp", "ssu"))]}


def ss_client(public, socks, forward, echo, auth):
    # Plain Shadowsocks and Shadowsocks UDP clients connect directly to the entry.
    # No TLS wrapper, relay protocol, plugin or auxiliary gateway on the client.
    services = [{"name": "socks", "addr": f"{HOST}:{socks}",
                 "listener": {"type": "tcp"}, "handler": {"type": "socks5", "chain": "tcp"}},
                {"name": "udp", "addr": f"{HOST}:{forward}",
                 "listener": {"type": "udp"}, "handler": {"type": "udp", "chain": "udp"},
                 "forwarder": {"nodes": [{"name": "echo", "addr": f"{HOST}:{echo}"}]}}]
    chains = []
    for proto, method in (("tcp", "ss"), ("udp", "ssu")):
        hop = {"name": method, "addr": f"{HOST}:{public}", "connector": {"type": method, "auth": auth},
               "dialer": {"type": proto}}
        chains.append({"name": proto, "hops": [{"name": "local", "nodes": [hop]}]})
    return {"services": services, "chains": chains}


class NativeTest(unittest.TestCase):
    executable = os.environ.get("GOST_BIN")

    def bind(self, port=0, kind=socket.SOCK_STREAM):
        sock = socket.socket(socket.AF_INET, kind)
        self.addCleanup(sock.close)
        sock.settimeout(4)
        sock.bind((HOST, port))
        return sock

    def reserve_front(self):
        sock = self.bind()
        port = sock.getsockname()[1]
        self.reserved.extend([sock, self.bind(port, socket.SOCK_DGRAM)])
        return port

    @contextlib.contextmanager
    def peer(self, role, config, port):
        location = self.root / role
        location.mkdir(mode=0o700)
        (location / "gost.json").write_text(json.dumps(config))
        env = dict(os.environ, HOME=str(location), SSL_CERT_FILE=str(self.ca))
        with subprocess.Popen([self.binary, "-C", "gost.json"], cwd=location, env=env,
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) as proc:
            try:
                self.wait_port(proc, port)
                yield proc
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=3)

    def wait_port(self, proc, port):
        deadline = time.monotonic() + 24
        while proc.poll() is None and time.monotonic() < deadline:
            try:
                with socket.create_connection((HOST, port), timeout=1):
                    return
            except ConnectionRefusedError:
                time.sleep(0.1)
        self.fail(f"Loopback port {port} did not become ready")

    @contextlib.contextmanager
    def socks_connection(self, port):
        with socket.create_connection((HOST, port), timeout=4) as conn:
            conn.sendall(b"\x05\x01\x00")
            self.assertEqual(self.read_exact(conn, 2), b"\x05\x00")
            conn.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(HOST) + struct.pack("!H", self.target))
            reply = self.read_exact(conn, 4)
            self.assertEqual(reply[:3], b"\x05\x00\x00")
            self.read_exact(conn, {1: 4, 4: 16}[reply[3]] + 2)
            yield conn

    def read_exact(self, sock, count):
        chunks = bytearray()
        while len(chunks) < count:
            chunk = sock.recv(count - len(chunks))
            if not chunk:
                self.fail("Early EOF")
            chunks.extend(chunk)
        return bytes(chunks)

    def check_traffic(self, socks, forward):
        with self.socks_connection(socks) as conn:
            payload = os.urandom(65536)
            conn.sendall(payload)
            with self.echo.accept()[0] as peer:
                peer.settimeout(4)
                self.assertTrue(self.read_exact(peer, len(payload)) == payload)
                peer.sendall(payload[::-1])
                self.assertTrue(self.read_exact(conn, len(payload)) == payload[::-1])

        # Wait for the independent reverse UDP bind, including after an entry restart.
        endpoint = HOST, forward
        self.echo_udp.settimeout(0.25)
        probe = self.bind(0, socket.SOCK_DGRAM)
        for _ in range(96):
            probe.sendto(b"ready", endpoint)
            try:
                payload, addr = self.echo_udp.recvfrom(65535)
            except socket.timeout:
                continue
            self.assertEqual(payload, b"ready")
            self.echo_udp.sendto(b"ok", addr)
            self.assertEqual(probe.recvfrom(65535), (b"ok", endpoint))
            break
        else:
            self.fail("Native Shadowsocks UDP not ready")

        self.echo_udp.settimeout(4)
        clients = {os.urandom(1200): self.bind(0, socket.SOCK_DGRAM) for _ in range(4)}
        for packet, client in clients.items():
            client.sendto(packet, endpoint)
        received = dict(self.echo_udp.recvfrom(65535) for _ in clients)
        self.assertTrue(received.keys() == clients.keys())
        self.assertEqual(len(set(received.values())), len(clients))
        for packet, addr in reversed(received.items()):
            self.echo_udp.sendto(packet[::-1], addr)
        for packet, client in clients.items():
            self.assertTrue(client.recvfrom(65535) == (packet[::-1], endpoint))

    def test_native(self):
        if not self.executable:
            self.skipTest("Provide GOST_BIN or a binary path")
        self.binary = Path(self.executable).resolve(strict=True)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        issue_certs(self.root)
        self.ca = self.root / "test-ca.pem"
        self.echo = self.bind()
        self.echo.listen()
        self.target = self.echo.getsockname()[1]
        self.echo_udp = self.bind(self.target, socket.SOCK_DGRAM)
        self.reserved = []
        tls, public, bridge, ss, socks, forward, bad_tcp, bad_udp = (
            self.reserve_front() for _ in range(8))
        for sock in self.reserved:
            sock.close()

        old = app.entry_config(self.root, HOST, HOST, tls, public, bridge)
        entry = app.native_config(copy.deepcopy(old), public_port=public, bridge_port=bridge)
        self.assertEqual(entry["admissions"], old["admissions"])
        self.assertIn(next(s for s in old["services"] if s["name"] == "entry"), entry["services"])
        listeners = [s for s in entry["services"] if s["addr"] == f"{HOST}:{public}"]
        self.assertEqual(sorted(s["listener"]["type"] for s in listeners), ["tcp", "udp"])
        self.assertEqual(len(entry["services"]), 3)
        for service in listeners:
            self.assertEqual(service["handler"]["type"], service["listener"]["type"])
            self.assertEqual([x["addr"] for x in service["forwarder"]["nodes"]], [f"{HOST}:{bridge}"])
        node_config = app.node_config(self.root, DOMAIN, HOST, tls, HOST, bridge, ss)
        auth = {"username": METHOD, "password": secrets.token_hex(24)}
        client_config = ss_client(public, socks, forward, self.target, auth)
        wrong = ss_client(public, bad_tcp, bad_udp, self.target,
                          {"username": METHOD, "password": secrets.token_hex(24)})

        with contextlib.ExitStack() as peers:
            peers.enter_context(self.peer("ss-server", ss_server(ss, auth), ss))
            with self.peer("old-tls-entry", old, public):
                node = peers.enter_context(self.peer("node", node_config, bridge))
            with self.peer("edge", entry, public) as edge:
                self.wait_port(node, bridge)
                ctx = ssl.create_default_context(cafile=str(self.ca))
                with socket.create_connection((HOST, tls), timeout=3) as raw:
                    with self.assertRaises(ssl.SSLError) as exc:
                        with ctx.wrap_socket(raw, server_hostname=DOMAIN) as conn:
                            conn.recv(1)
                    self.assertEqual(exc.exception.reason, "TLSV13_ALERT_CERTIFICATE_REQUIRED")
                router = peers.enter_context(self.peer("client", client_config, socks))
                self.check_traffic(socks, forward)
                # Exercise the actual ss(8) socket checks with this temporary entry PID.
                output = app.output
                def query(*args):
                    return str(edge.pid) if args[0] == "systemctl" else output(*args)
                with mock.patch.multiple(app, output=query, TLS_PORT=tls, VPN_PORT=public, BRIDGE=bridge):
                    self.assertTrue(app.sockets_ok("entry", public, native=True))
                with self.peer("bad-client", wrong, bad_tcp), self.socks_connection(bad_tcp) as conn:
                    conn.sendall(os.urandom(256))
                    self.bind(0, socket.SOCK_DGRAM).sendto(os.urandom(256), (HOST, bad_udp))
                    self.assertFalse(select.select([self.echo, self.echo_udp], [], [], 0.6)[0],
                                     "Wrong Shadowsocks key reached echo")
            time.sleep(0.3)
            with self.peer("edge-restarted", entry, public):
                self.wait_port(node, bridge)
                self.check_traffic(socks, forward)
                self.assertIsNone(node.poll())
                self.assertIsNone(router.poll())


if __name__ == "__main__":
    if len(sys.argv) == 2 and not sys.argv[1].startswith("-"):
        NativeTest.executable = sys.argv.pop()
    if not NativeTest.executable:
        sys.exit("Usage: python3 test_native443.py /path/to/gost")
    unittest.main(verbosity=2)
