"""Loopback-only test for authenticated entry IP changes with both entries online."""
import contextlib
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import sys
import tempfile
import unittest
from unittest import mock

import test_native443 as harness
import ug_tls443 as app

OLD, NEW, UNTRUSTED, UNPAIRED = "127.0.0.1", "127.0.0.2", "127.0.0.3", "127.0.0.4"
DOMAIN = harness.DOMAIN


class RoamTest(unittest.TestCase):
    executable = os.environ.get("GOST_BIN")
    bind = harness.NativeTest.bind
    reserve_front = harness.NativeTest.reserve_front
    peer = harness.NativeTest.peer
    wait_port = harness.NativeTest.wait_port
    socks_connection = harness.NativeTest.socks_connection
    read_exact = harness.NativeTest.read_exact
    check_traffic = harness.NativeTest.check_traffic

    def test_move(self):
        if not self.executable:
            self.skipTest("Provide GOST_BIN or a binary path")
        self.binary = Path(self.executable).resolve(strict=True)
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        fresh, foreign = self.root / "replacement", self.root / "untrusted"
        for path in (fresh, foreign):
            path.mkdir()
        for path in (self.root, fresh, foreign):
            harness.issue_certs(path)
        # Two separate issuances for the same DNS name, both trusted by the Node.
        self.ca = self.root / "trust-bundle.pem"
        self.ca.write_bytes(b"".join((p / "test-ca.pem").read_bytes() for p in (self.root, fresh)))
        stack.enter_context(mock.patch.dict(os.environ, SSL_CERT_FILE=str(self.ca)))

        self.echo = self.bind()
        self.echo.listen()
        self.target = self.echo.getsockname()[1]
        self.echo_udp = self.bind(self.target, socket.SOCK_DGRAM)
        self.reserved = []
        tls, ss, bridge, socks, forward, socks2, forward2 = (self.reserve_front() for _ in range(7))
        public = {ip: self.reserve_front() for ip in (OLD, NEW, UNTRUSTED, UNPAIRED)}
        for sock in self.reserved:
            sock.close()

        auth = {"username": harness.METHOD, "password": secrets.token_hex(24)}
        stack.enter_context(self.peer("ss", harness.ss_server(ss, auth), ss))
        entries = {}
        for ip, certs in [(OLD, self.root), (NEW, fresh), (UNTRUSTED, foreign), (UNPAIRED, fresh)]:
            # Separate native ports on localhost, distinct IPv4 addresses for the mTLS endpoints.
            cfg = app.entry_config(certs, OLD, OLD, tls, public[ip], bridge)
            cfg = app.native_config(cfg, public[ip], bridge)
            uplink = cfg["services"][-1]
            uplink["addr"] = f"{ip}:{tls}"
            issuer = foreign if ip == UNPAIRED else self.root
            uplink["listener"]["tls"]["caFile"] = str(issuer / "ca.pem")
            entries[ip] = stack.enter_context(self.peer("entry-" + ip, cfg, public[ip]))

        node = stack.enter_context(contextlib.ExitStack())
        config_file = self.root / "config.json"
        state_file = self.root / "state.json"
        state = dict(role="node", domain=DOMAIN, ip=OLD, port=443)
        state_file.write_text(json.dumps(state))

        def node_config(ip):
            return app.node_config(self.root, DOMAIN, ip, tls, OLD, bridge, ss)

        config_file.write_text(json.dumps(node_config(OLD), indent=2))
        old_files = (config_file.read_bytes(), state_file.read_bytes())
        generations = []

        def start():
            node.close()
            cfg = json.loads(config_file.read_bytes())
            proc = node.enter_context(self.peer(f"node-{len(generations)}", cfg, bridge))
            generations.append(proc)

        original_cmd = app.cmd

        def systemctl(*args, **kwargs):
            if args[0] != "systemctl":
                self.assertIn(args[0], ("openssl", "ss"))
                return original_cmd(*args, **kwargs)
            self.assertEqual(args, ("systemctl", "restart", app.SERVICE))
            start()

        original_output = app.output

        def output(*args):
            if args[0] == "systemctl":
                self.assertIn("MainPID", args)
                return str(generations[-1].pid)
            return original_output(*args)

        def assert_owner(ip):
            # The two disposable entries share one loopback namespace. Check the actual
            # process owning both reverse sockets to rule out traffic through the old VPS.
            with mock.patch.multiple(app, VPN_PORT=public[ip],
                                     output=lambda *a: (str(entries[ip].pid) if a[0] == "systemctl"
                                                        else original_output(*a))):
                self.assertTrue(app.sockets_ok("entry", public[ip], native=True))

        stack.enter_context(mock.patch.multiple(app, ROOT=self.root, CRED=self.root, BRIDGE=bridge,
                                                TLS_PORT=tls, TARGET=ss, cmd=systemctl, output=output,
                                                service_active=lambda: generations[-1].poll() is None))
        verification = stack.enter_context(mock.patch.object(app, "verified_tunnel", wraps=app.verified_tunnel))
        start()
        stack.enter_context(self.peer("first-client", harness.ss_client(public[OLD], socks, forward,
                                                                       self.target, auth), socks))
        self.check_traffic(socks, forward)
        assert_owner(OLD)
        for ip in (UNTRUSTED, UNPAIRED):
            with self.assertRaises((ssl.SSLError, ConnectionError, RuntimeError, ValueError)):
                app.retarget_node(state.copy(), ip)
            verification.assert_called_with(DOMAIN, ip)
            self.assertEqual(len(generations), 1)
            self.assertEqual((config_file.read_bytes(), state_file.read_bytes()), old_files)
            self.assertIsNone(generations[0].poll())
        self.check_traffic(socks, forward)

        # Fail the second readiness check after the new relay has opened. The old
        # two tunnels must be restored by a real Node process using the old settings.
        with mock.patch.object(app, "node_ready", side_effect=[True, False]):
            with self.assertRaises((RuntimeError, ValueError)):
                app.retarget_node(state.copy(), NEW)
        self.assertEqual(len(generations), 3)
        self.assertEqual((config_file.read_bytes(), state_file.read_bytes()), old_files)
        self.assertFalse((self.root / "pending-ip.json").exists())
        self.check_traffic(socks, forward)
        assert_owner(OLD)

        self.assertTrue(app.retarget_node(state.copy(), NEW))
        verification.assert_called_with(DOMAIN, NEW)
        self.assertEqual(len(generations), 4)
        self.assertEqual(json.loads(config_file.read_bytes()), node_config(NEW))
        self.assertEqual(json.loads(state_file.read_bytes())["ip"], NEW)
        self.assertIsNone(entries[OLD].poll())
        self.assertIsNone(entries[NEW].poll())
        stack.enter_context(self.peer("second-client", harness.ss_client(public[NEW], socks2, forward2,
                                                                        self.target, auth), socks2))
        self.check_traffic(socks2, forward2)
        assert_owner(NEW)
        self.assertFalse((self.root / "pending-ip.json").exists())
        self.assertFalse(app.retarget_node(json.loads(state_file.read_bytes()), NEW))
        self.assertEqual(len(generations), 4)


if __name__ == "__main__":
    if len(sys.argv) == 2 and not sys.argv[1].startswith("-"):
        RoamTest.executable = sys.argv.pop()
    if not RoamTest.executable:
        sys.exit("Usage: python3 test_roam443.py /path/to/gost")
    unittest.main(verbosity=2)
