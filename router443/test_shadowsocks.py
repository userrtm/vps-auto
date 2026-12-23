"""Loopback application check. Run python3 test_shadowsocks.py /path/to/gost."""
import contextlib
import json
import os
from pathlib import Path
import secrets
import select
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest

import ug_tls443 as app

HOST, DOMAIN = "127.0.0.1", "router.test"


class Shadowsocks(unittest.TestCase):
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
    def peer(self, role, config):
        location = self.root / role
        location.mkdir(mode=0o700)
        (location / "gost.json").write_text(json.dumps(config))
        env = dict(os.environ, HOME=str(location), SSL_CERT_FILE=str(self.ca))
        with subprocess.Popen([self.binary, "-C", "gost.json"], cwd=location, env=env,
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) as proc:
            try:
                yield proc
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=3)

    @contextlib.contextmanager
    def socks_connection(self, port, target):
        with socket.create_connection((HOST, port), timeout=4) as conn:
            conn.sendall(b"\x05\x01\x00")
            self.assertEqual(self.read_exact(conn, 2), b"\x05\x00")
            conn.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(HOST) + struct.pack("!H", target))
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

    def test_application(self):
        if not Shadowsocks.executable:
            self.skipTest("Provide GOST_BIN or a binary path")
        self.binary = Path(Shadowsocks.executable).resolve(strict=True)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        app.loopback(self.binary, self.root)
        self.ca = self.root / "test-ca.pem"
        echo = self.bind()
        echo.listen()
        target = echo.getsockname()[1]
        echo_udp = self.bind(target, socket.SOCK_DGRAM)
        self.reserved = []
        tls, public, bridge, front, ss, socks, forward, bad_tcp, bad_udp = (
            self.reserve_front() for _ in range(9))
        for sock in self.reserved:
            sock.close()

        auth = {"username": "aes-256-gcm", "password": secrets.token_hex(24)}
        log = {"level": "error", "output": "stderr"}
        server = {"services": [], "log": log}
        client = {"services": [], "chains": [], "log": log}
        for proto, method in (("tcp", "ss"), ("udp", "ssu")):
            server["services"].append({"name": method, "addr": f"{HOST}:{ss}",
                                       "listener": {"type": proto}, "handler": {"type": method, "auth": auth}})
            hop = {"name": method, "addr": f"{HOST}:{front}", "connector": {"type": method, "auth": auth},
                   "dialer": {"type": proto}}
            client["chains"].append({"name": proto, "hops": [{"name": "local", "nodes": [hop]}]})
        client["services"].append({"name": "socks", "addr": f"{HOST}:{socks}",
                                   "listener": {"type": "tcp"}, "handler": {"type": "socks5", "chain": "tcp"}})
        client["services"].append({"name": "udp", "addr": f"{HOST}:{forward}",
                                   "listener": {"type": "udp"}, "handler": {"type": "udp", "chain": "udp"},
                                   "forwarder": {"nodes": [{"name": "echo", "addr": f"{HOST}:{target}"}]}})
        with contextlib.ExitStack() as stack:
            def start(name, config, port):
                proc = stack.enter_context(self.peer(name, config))
                deadline = time.monotonic() + 8
                while proc.poll() is None and time.monotonic() < deadline:
                    try:
                        with socket.create_connection((HOST, port), timeout=1):
                            return
                    except ConnectionRefusedError:
                        time.sleep(0.1)
                self.fail(f"{name} not ready")

            start("ss-server", server, ss)
            start("edge", app.entry_config(self.root, HOST, HOST, tls, public, bridge), public)
            start("node-peer", app.node_config(self.root, DOMAIN, HOST, tls, HOST, bridge, ss), bridge)
            start("gateway-peer", app.gateway_config(DOMAIN, HOST, public, HOST, front, HOST), front)
            start("ss-client", client, socks)
            with self.socks_connection(socks, target) as conn:
                payload = os.urandom(65536)
                conn.sendall(payload)
                with echo.accept()[0] as peer:
                    peer.settimeout(4)
                    self.assertTrue(self.read_exact(peer, len(payload)) == payload)
                    peer.sendall(payload[::-1])
                    self.assertTrue(self.read_exact(conn, len(payload)) == payload[::-1])

            udp_client = self.bind(0, socket.SOCK_DGRAM)
            packet = os.urandom(1024)
            echo_udp.settimeout(0.4)
            for _ in range(10):
                udp_client.sendto(packet, (HOST, forward))
                try:
                    data, addr = echo_udp.recvfrom(65535)
                except socket.timeout:
                    continue
                self.assertTrue(data == packet)
                echo_udp.sendto(data[::-1], addr)
                self.assertTrue(udp_client.recvfrom(65535) == (packet[::-1], (HOST, forward)))
                break
            else:
                self.fail("Shadowsocks UDP packet did not reach local echo")

            # A second SS client with the wrong password must never reach either target.
            auth["password"] = secrets.token_hex(24)
            for service, port in zip(client["services"], (bad_tcp, bad_udp)):
                service["addr"] = f"{HOST}:{port}"
            start("wrong-ss-client", client, bad_tcp)
            with self.socks_connection(bad_tcp, target) as conn:
                conn.sendall(os.urandom(256))
                udp_client.sendto(packet, (HOST, bad_udp))
                self.assertFalse(select.select([echo, echo_udp], [], [], 0.6)[0],
                                 "Wrong Shadowsocks key reached the echo service")


if __name__ == "__main__":
    if len(sys.argv) == 2 and not sys.argv[1].startswith("-"):
        Shadowsocks.executable = sys.argv.pop()
    if not Shadowsocks.executable:
        sys.exit("Usage: python3 test_shadowsocks.py /path/to/gost")
    unittest.main(verbosity=2)
