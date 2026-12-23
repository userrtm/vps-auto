"""Four independent GOST mTLS tunnels to a single native SS target, all on loopback."""
import contextlib
import os
from pathlib import Path
import secrets
import select
import socket
import ssl
import sys
import tempfile
import unittest
from unittest import mock

import test_native443 as harness
import ug_tls443 as app

HOST = harness.HOST


class MultiEntryData(unittest.TestCase):
    executable = os.environ.get("GOST_BIN")
    bind = harness.NativeTest.bind
    reserve_front = harness.NativeTest.reserve_front
    peer = harness.NativeTest.peer
    wait_port = harness.NativeTest.wait_port
    socks_connection = harness.NativeTest.socks_connection
    read_exact = harness.NativeTest.read_exact
    check_traffic = harness.NativeTest.check_traffic

    def test_independent_tunnels(self):
        if not self.executable:
            self.skipTest("Pass GOST_BIN or a binary path")
        self.binary = Path(self.executable).resolve(strict=True)
        peers = contextlib.ExitStack()
        self.addCleanup(peers.close)
        self.root = Path(peers.enter_context(tempfile.TemporaryDirectory()))
        self.echo = self.bind()
        self.echo.listen()
        self.target = self.echo.getsockname()[1]
        self.echo_udp = self.bind(self.target, socket.SOCK_DGRAM)

        # A single ephemeral port stands in for 1194. The four VPSs share one
        # test host, so their public, mTLS and reverse listeners get distinct ports.
        self.reserved = []
        ss = self.reserve_front()
        ports = [tuple(self.reserve_front() for _ in range(5)) for _ in range(4)]
        for sock in self.reserved:
            sock.close()
        auth = {"username": harness.METHOD, "password": secrets.token_hex(24)}
        self.ca = self.root / "all-ca.pem"
        certs = []
        for i in range(len(ports)):
            folder = self.root / f"edge-{i}.test"
            folder.mkdir(mode=0o700)
            with mock.patch.object(harness, "DOMAIN", folder.name):
                harness.issue_certs(folder)
            certs.append(folder)
        self.ca.write_bytes(b"".join((c / "test-ca.pem").read_bytes() for c in certs))
        server = peers.enter_context(self.peer("shared-ss", harness.ss_server(ss, auth), ss))
        nodes, streams, udp = {}, {}, {}
        for i, (tls, public, bridge, socks, forward) in enumerate(ports):
            folder = certs[i]
            cfg = app.entry_config(folder, HOST, HOST, tls, public, bridge)
            edge = app.native_config(cfg, public, bridge)
            peers.enter_context(self.peer(f"entry-{i}", edge, public))
            node = app.node_config(folder, folder.name, HOST, tls, HOST, bridge, ss)
            for service in node["services"]:
                self.assertEqual(service["forwarder"]["nodes"][0]["addr"], f"{HOST}:{ss}")
            nodes[i] = peers.enter_context(self.peer(f"node-{i}", node, bridge))
            client = harness.ss_client(public, socks, forward, self.target, auth)
            peers.enter_context(self.peer(f"customer-{i}", client, socks))

            # A client certificate from another tunnel is rejected even when
            # presented to the right server using its correct TLS hostname.
            wrong = certs[i - 1]
            ctx = ssl.create_default_context(cafile=str(self.ca))
            ctx.load_cert_chain(wrong / "client.pem", wrong / "client.key")
            with socket.create_connection((HOST, tls), timeout=3) as raw:
                with self.assertRaises(ssl.SSLError):
                    with ctx.wrap_socket(raw, server_hostname=folder.name) as conn:
                        conn.recv(1)

            conn = peers.enter_context(self.socks_connection(socks))
            conn.sendall(bytes([i]))
            target = peers.enter_context(self.echo.accept()[0])
            target.settimeout(4)
            self.assertEqual(self.read_exact(target, 1), bytes([i]))
            streams[i] = conn, target
            udp[i] = self.bind(0, socket.SOCK_DGRAM), (HOST, forward)

        def exchange():
            # Keep all sessions open. Send every packet before reading any reply.
            packets = {i: os.urandom(1200) for i in streams}
            for i, packet in packets.items():
                streams[i][0].sendall(packet)
                udp[i][0].sendto(packet, udp[i][1])
            received = dict(self.echo_udp.recvfrom(65535) for _ in packets)
            self.assertEqual(set(received), set(packets.values()))
            self.assertEqual(len(set(received.values())), len(packets))
            for i in reversed(packets):
                payload = packets[i]
                target = streams[i][1]
                self.assertEqual(self.read_exact(target, len(payload)), payload)
                target.sendall(payload[::-1])
                self.echo_udp.sendto(payload[::-1], received[payload])
            for i, packet in packets.items():
                self.assertEqual(self.read_exact(streams[i][0], len(packet)), packet[::-1])
                self.assertEqual(udp[i][0].recvfrom(65535), (packet[::-1], udp[i][1]))

        exchange()
        nodes[1].terminate()
        nodes[1].wait(timeout=4)
        del streams[1]
        exchange()
        self.assertIsNone(server.poll())
        for i in streams:
            self.assertIsNone(nodes[i].poll())
            self.check_traffic(*ports[i][3:])

        # The stopped entry must not fall through to a sibling tunnel.
        with self.socks_connection(ports[1][3]) as conn:
            conn.sendall(os.urandom(256))
            udp[1][0].sendto(os.urandom(256), udp[1][1])
            self.assertFalse(select.select([self.echo, self.echo_udp], [], [], 0.6)[0])


if __name__ == "__main__":
    if len(sys.argv) == 2 and not sys.argv[1].startswith("-"):
        MultiEntryData.executable = sys.argv.pop()
    if not MultiEntryData.executable:
        sys.exit("Usage: python3 test_multi_data443.py /path/to/gost")
    unittest.main(verbosity=2)
