"""Loopback worker activation and IP change with one shared Shadowsocks server."""
import contextlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import test_native443 as harness
import ug_tls443 as app

HOST = harness.HOST


class WorkerTest(unittest.TestCase):
    executable = os.environ.get("GOST_BIN")
    bind = harness.NativeTest.bind
    reserve_front = harness.NativeTest.reserve_front
    peer = harness.NativeTest.peer
    wait_port = harness.NativeTest.wait_port
    socks_connection = harness.NativeTest.socks_connection
    read_exact = harness.NativeTest.read_exact
    check_traffic = harness.NativeTest.check_traffic

    def test_worker_activation_and_move(self):
        if not self.executable:
            self.skipTest("Pass GOST_BIN or a binary path")
        self.binary = Path(self.executable).resolve(strict=True)
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        registry = self.root / "node-data"
        links = registry / "links"
        links.mkdir(parents=True)
        (registry / "multi.json").write_text(json.dumps({"node_ip": HOST}))
        self.echo = self.bind()
        self.echo.listen()
        self.target = self.echo.getsockname()[1]
        self.echo_udp = self.bind(self.target, socket.SOCK_DGRAM)
        self.reserved = []
        tls, ss = self.reserve_front(), self.reserve_front()
        names = ["first.test", "second.test"]
        keys = [app.link_id(name) for name in names]
        ips = ["127.0.0.2", "127.0.0.3", "127.0.0.4"]
        dns = dict(zip(names, ips))
        # The two simulated VPSs have distinct bridge ports in one network namespace.
        bridges = {key: self.reserve_front() for key in keys}
        ports = {ip: tuple(self.reserve_front() for _ in range(3)) for ip in ips}
        # A previous client's outbound UDP socket can otherwise consume a later
        # listener's ephemeral port before that listener is started.
        reserved = {}
        for sock in self.reserved:
            reserved.setdefault(sock.getsockname()[1], []).append(sock)

        def release(*numbers):
            for number in numbers:
                for sock in reserved.pop(number, []):
                    sock.close()

        release(ss)

        certs = {}
        for ip, domain in zip(ips, names + names[:1]):
            folder = self.root / f"cert-{ip}"
            folder.mkdir(mode=0o700)
            with mock.patch.object(harness, "DOMAIN", domain):
                harness.issue_certs(folder)
            certs[ip] = folder
        self.ca = self.root / "server-trust.pem"
        self.ca.write_bytes(b"".join((c / "test-ca.pem").read_bytes() for c in certs.values()))
        stack.enter_context(mock.patch.dict(os.environ, SSL_CERT_FILE=str(self.ca)))
        auth = {"username": harness.METHOD, "password": secrets.token_hex(24)}
        shared = stack.enter_context(self.peer("shared-ss", harness.ss_server(ss, auth), ss))
        services = {app.link_service(k): k for k in keys}
        timers = {app.link_timer(k) for k in keys}
        workers = {key: stack.enter_context(contextlib.ExitStack()) for key in keys}
        processes, starts = {}, []
        real_run = subprocess.run

        def run(args, **kwargs):
            if args[0] != "systemctl":
                self.assertIn(args[0], ("openssl", "ss"))
                return real_run(args, **kwargs)
            action, service = args[1], args[-1]
            if service in timers:
                self.assertIn(action, ("enable", "is-active", "disable"))
                return subprocess.CompletedProcess(args, 0)
            key = services[service]
            self.assertEqual((app.SERVICE, app.ROOT, app.CRED), (service, links / key, links / key))
            if action == "is-active":
                return subprocess.CompletedProcess(args, 0 if processes[key].poll() is None else 3)
            if action == "show":
                self.assertIn("MainPID", args)
                return subprocess.CompletedProcess(args, 0, stdout=str(processes[key].pid))
            self.assertIn(action, ("enable", "disable", "stop", "restart"))
            workers[key].close()
            if action in ("enable", "restart"):
                cfg = json.loads((links / key / "config.json").read_bytes())
                for item in cfg["services"]:
                    self.assertEqual(item["forwarder"]["nodes"][0]["addr"], f"{HOST}:{ss}")
                starts.append(key)
                release(bridges[key])
                processes[key] = workers[key].enter_context(
                    self.peer(f"worker-{len(starts)}", cfg, bridges[key]))
            return subprocess.CompletedProcess(args, 0)

        stack.enter_context(mock.patch.object(subprocess, "run", side_effect=run))
        stack.enter_context(mock.patch.multiple(
            app, ROOT=registry, CRED=self.root / "base-creds", UNIT=self.root / app.SERVICE,
            LOCK_DIR=self.root, TLS_PORT=tls, TARGET=ss, resolve_entry=dns.__getitem__,
            link_credentials=lambda key: links / key, print_setup_command=mock.Mock()))
        base = app.ROOT, app.CRED, app.SERVICE

        def sync(key):
            try:
                with mock.patch.object(app, "BRIDGE", bridges[key]):
                    app.sync_link(key)
            finally:
                self.assertEqual((app.ROOT, app.CRED, app.SERVICE), base)
                self.assertFalse((links / key / "claim.json").exists())

        def entry(index, ip):
            domain, key = names[index], keys[index]
            public, socks, forward = ports[ip]
            code = app.pairing_code(links / key, domain, app.VPN_PORT)
            paired = certs[ip] / "pair"
            paired.mkdir()
            self.assertEqual(app.unpack_code(code, paired), (domain, app.VPN_PORT))
            edge = app.entry_config(certs[ip], HOST, HOST, tls, public, bridges[key])
            edge = app.native_config(edge, public, bridges[key])
            edge["services"][-1]["addr"] = f"{ip}:{tls}"
            edge["services"][-1]["listener"]["tls"]["caFile"] = str(paired / "ca.pem")
            release(public)
            stack.enter_context(self.peer(f"entry-{ip}", edge, public))
            client = harness.ss_client(public, socks, forward, self.target, auth)
            release(socks, forward)
            stack.enter_context(self.peer(f"customer-{ip}", client, socks))

        for name, key in zip(names, keys):
            with mock.patch.object(app, "BRIDGE", bridges[key]):
                app.add_link(name)
            self.assertTrue((links / key / "waiting").exists())
        self.assertNotEqual(*[(links / key / "ca.pem").read_bytes() for key in keys])
        self.assertFalse(starts)
        # There is no entry yet. A failed timer pass must leave the worker queued.
        with self.assertRaises(ConnectionRefusedError):
            sync(keys[0])
        self.assertTrue((links / keys[0] / "waiting").exists())
        self.assertFalse(starts)
        for i, key in enumerate(keys):
            entry(i, ips[i])
            sync(key)
            self.assertFalse((links / key / "waiting").exists())
            self.check_traffic(*ports[ips[i]][1:])
        self.assertEqual(starts, keys)
        sibling = processes[keys[1]]
        # Conflicting DNS must never steal the second worker's assigned address.
        dns[names[0]] = ips[1]
        with self.assertRaises(ValueError):
            sync(keys[0])
        self.assertEqual(starts, keys)
        self.check_traffic(*ports[ips[0]][1:])
        # Issue a fresh certificate for the first name and move only that worker.
        entry(0, ips[2])
        dns[names[0]] = ips[2]
        sync(keys[0])
        sync(keys[1])
        self.assertEqual(starts, keys + [keys[0]])
        self.assertEqual([app.read_link(k)["ip"] for k in keys], [ips[2], ips[1]])
        self.assertIs(processes[keys[1]], sibling)
        self.assertIsNone(sibling.poll())
        self.assertIsNone(shared.poll())
        for ip in ips[1:]:
            self.check_traffic(*ports[ip][1:])


if __name__ == "__main__":
    if len(sys.argv) == 2 and not sys.argv[1].startswith("-"):
        WorkerTest.executable = sys.argv.pop()
    if not WorkerTest.executable:
        sys.exit("Usage: python3 test_worker443.py /path/to/gost")
    unittest.main(verbosity=2)
