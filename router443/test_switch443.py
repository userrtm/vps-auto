"""Entry migration tests. All managed paths live in a TemporaryDirectory."""
import contextlib
import json
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch, call

import ug_tls443 as app


class Switch(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        home = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(patch.multiple(
            app, ROOT=home / "conf", BIN=home / "bin", MANAGER=home / "manager",
            HOOK=home / "renew", LE=home / "live", UNIT=home / app.SERVICE))
        app.ROOT.mkdir(mode=0o700)
        self.backup = app.ROOT / "before-native.json"
        domain = "router.test"
        state = dict(role="entry", domain=domain, ip="192.0.2.3", port=443)
        self.cfg = app.entry_config(app.CRED, "192.0.2.4", app.ANY, 8443, 443, 12910)
        self.old = {"manager": Path(app.__file__).read_bytes(),
                    "state": json.dumps(state).encode(),
                    "unit": app.unit_text("entry", domain, 443).encode(),
                    "config": json.dumps(self.cfg, indent=2).encode()}
        for name, (path, mode) in app.managed_paths().items():
            path.write_bytes(self.old[name])
            path.chmod(mode)
        self.hook = app.hook_text(domain)
        app.HOOK.write_text(self.hook)
        (app.ROOT / "ca.pem").write_bytes(b"fixture")
        self.run = stack.enter_context(patch.object(app, "cmd"))
        self.local = stack.enter_context(patch.object(app, "loopback"))
        self.active = stack.enter_context(patch.object(app, "service_active", return_value=True))
        self.ports = stack.enter_context(patch.object(app, "sockets_ok", return_value=True))
        self.status = stack.enter_context(patch.object(app, "show_status", return_value=True))
        self.socket = stack.enter_context(patch.object(app.socket, "socket"))
        stack.enter_context(patch("builtins.print"))

    def current(self):
        return {key: p.read_bytes() for key, (p, _) in app.managed_paths().items()}

    def assert_restored(self):
        self.assertEqual(self.current(), self.old)
        self.assertEqual(app.HOOK.read_text(), self.hook)
        self.assertEqual((app.ROOT / "ca.pem").read_bytes(), b"fixture")
        self.assertFalse(self.backup.exists())

    def test_apply_repeat_rollback(self):
        self.assertTrue(app.switch_entry())
        now = self.current()
        self.assertEqual(stat.S_IMODE(self.backup.stat().st_mode), 0o600)
        self.assertEqual(now["unit"].replace(b"SocketBindAllow=udp:443\n", b""), self.old["unit"])
        self.assertIn(b"SocketBindAllow=udp:443\n", now["unit"])
        self.assertTrue(json.loads(now["state"])["native"])
        edge = json.loads(now["config"])
        self.assertEqual(edge["admissions"], self.cfg["admissions"])
        self.assertEqual(edge["services"][2], self.cfg["services"][1])
        self.assertEqual(app.HOOK.read_text(), self.hook)
        self.assertEqual((app.ROOT / "ca.pem").read_bytes(), b"fixture")
        self.assertEqual({s["listener"]["type"] for s in edge["services"][:2]}, {"tcp", "udp"})
        for s in edge["services"][:2]:
            self.assertEqual(s["addr"], "0.0.0.0:443")
            self.assertEqual(s["forwarder"]["nodes"], [{"name": "ss-only", "addr": "127.0.0.1:12910"}])
        self.assertEqual(self.run.call_args_list, [call("systemctl", "daemon-reload", timeout=45),
                                                  call("systemctl", "restart", app.SERVICE, timeout=50)])
        self.assertTrue(app.switch_entry())
        self.assertEqual(self.run.call_count, 2)
        self.assertEqual(self.current(), now)
        self.assertTrue(app.switch_entry(rollback=True))
        self.assert_restored()

    def test_reject_node(self):
        statefile = app.ROOT / "state.json"
        statefile.write_text(json.dumps({**json.loads(statefile.read_bytes()), "role": "node"}))
        initial = self.current()
        for rollback in (True, False):
            with self.assertRaises(ValueError):
                app.switch_entry(rollback)
        self.assertEqual(self.current(), initial)
        self.run.assert_not_called()

    def test_offline_tunnel_aborts(self):
        self.ports.return_value = False
        with self.assertRaises(ValueError):
            app.switch_entry()
        self.run.assert_not_called()
        self.assert_restored()

    def test_port_conflict(self):
        self.socket.return_value.__enter__.return_value.bind.side_effect = OSError("in use")
        with self.assertRaisesRegex(RuntimeError, "443/UDP"):
            app.switch_entry()
        self.run.assert_not_called()
        self.assert_restored()

    def test_refuse_local_customizations(self):
        for name, (path, _) in app.managed_paths().items():
            if name == "state":
                continue
            data = self.old[name] + b"\n"
            if name == "config":
                data = json.dumps({**self.cfg, "other": 1}).encode()
            path.write_bytes(data)
            with self.assertRaises(ValueError):
                app.switch_entry()
            self.assertEqual(path.read_bytes(), data)
            path.write_bytes(self.old[name])
        self.run.assert_not_called()

    def test_automatic_recovery_if_node_does_not_reconnect(self):
        self.status.side_effect = [False, True]
        with self.assertRaisesRegex(ValueError, "doğrulanamadı"):
            app.switch_entry()
        self.assertEqual(self.run.call_count, 4)
        self.assert_restored()

    def test_partial_writes_are_undone(self):
        real = app.atomic_write
        def fail(path, data, mode):
            if path == app.UNIT and b"udp:443" in data:
                raise OSError("write failed")
            real(path, data, mode)
        with patch.object(app, "atomic_write", side_effect=fail), self.assertRaises(OSError):
            app.switch_entry()
        self.assert_restored()

    def test_interrupted_restart(self):
        self.run.side_effect = [None, KeyboardInterrupt(), None, None]
        with self.assertRaises(KeyboardInterrupt):
            app.switch_entry()
        self.assert_restored()

    def test_refuse_rollback_over_edits(self):
        app.switch_entry()
        app.UNIT.write_bytes(b"new local edits")
        with self.assertRaisesRegex(ValueError, "yerel değişiklik"):
            app.switch_entry(True)
        self.assertEqual(app.UNIT.read_bytes(), b"new local edits")
        self.assertTrue(self.backup.is_file())

    def test_udp_ownership_required(self):
        def listing(tool, flags, expr):
            return "owner pid=55," if flags == "-Hlntp" else "owner pid=66,"
        with patch.object(app, "output", side_effect=listing):
            self.assertTrue(app.owns_listeners("55", native=False))
            self.assertFalse(app.owns_listeners("55", native=True))


if __name__ == "__main__":
    unittest.main(verbosity=2)
