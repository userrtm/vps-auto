"""Domain-first setup, Node command generation, rollback, timer and removal without a live VPS."""
import argparse
import contextlib
import hashlib
import io
import json
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest
from unittest.mock import patch, call

import ug_tls443 as app


class Automation(unittest.TestCase):
    def setUp(self):
        stack = self.stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        home = self.home = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(patch.multiple(app, ROOT=home / "conf", BIN=home / "lib" / "ug-tls443",
                                          MANAGER=home / "sbin" / "ug-tls443", HOOK=home / "hooks" / "deploy",
                                          LE=home / "live", UNIT=home / app.SERVICE))
        stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.domain = "server.example.org"
        self.ip = "192.0.2.31"
        self.nodeip = "1.1.1.1"  # Syntax check only. No external traffic.
        self.state = dict(role="node", domain=self.domain, ip=self.ip, port=443)
        self.args = argparse.Namespace(node_ip=self.nodeip, email="admin@example.org",
                                       agree_tos=True, ref="a" * 40, pair=None)
        self.system = stack.enter_context(patch.object(app, "cmd"))
        self.active = stack.enter_context(patch.object(app, "service_active", return_value=True))

    def prepare_node(self):
        work = self.home / "work"
        work.mkdir()
        (work / "gost").write_bytes(b"fixture")
        (work / "ca.pem").write_text(app.ssl.DER_cert_to_PEM_cert(b"public-only"))
        for leaf in ("client.pem", "client.key"):
            (work / leaf).write_bytes(b"test-private-data")
        app.publish_files(work, self.state, app.node_settings(self.domain, self.ip))
        self.system.reset_mock()

    def test_follow_and_mobile_command(self):
        self.prepare_node()
        orig = (app.ROOT / "config.json").read_bytes()
        with patch.object(app, "report") as log:
            app.enable_follow(self.args)
        line = log.call_args.args[0]
        self.assertIn("/" + self.args.ref + "/router443/", line)
        self.assertIn(hashlib.sha256(app.MANAGER.read_bytes()).hexdigest(), line)
        self.assertNotIn("test-private-data", line)
        parts = shlex.split(line.split(" && ")[-1])
        self.assertEqual(parts[:5], ["sudo", "/usr/bin/python3", "-I", "ug443.py", "setup"])
        self.assertEqual(parts[parts.index("--pair")+1], app.pairing_code(app.ROOT, self.domain, 443))
        self.assertEqual(parts[parts.index("--email")+1], self.args.email)
        self.assertIn("--agree-tos", parts)
        self.assertEqual((app.ROOT / "follow.json").stat().st_mode & 0o777, 0o600)
        self.assertTrue(all(path.is_file() for path in app.dns_units()))
        app.enable_follow(self.args)
        self.assertEqual((app.ROOT / "config.json").read_bytes(), orig)
        self.assertFalse(any(app.SERVICE in c.args for c in self.system.call_args_list))
        app.disable_follow()
        self.assertTrue(all(not path.exists() for path in app.dns_units()))
        self.assertFalse((app.ROOT / "follow.json").exists())
        self.assertTrue((app.ROOT / "client.key").is_file())

    def test_timer_failure_restores_manager(self):
        self.prepare_node()
        before = app.MANAGER.read_bytes()
        self.system.side_effect = [None, RuntimeError("timer failed")]
        with patch.object(app.subprocess, "run"), self.assertRaises(RuntimeError):
            app.enable_follow(self.args)
        self.assertEqual(app.MANAGER.read_bytes(), before)
        self.assertTrue(all(not path.exists() for path in app.dns_units()))
        self.assertFalse((app.ROOT / "follow.json").exists())

    def test_do_not_remove_node_for_entry_command(self):
        self.prepare_node()
        with self.assertRaisesRegex(ValueError, "Node korunuyor"):
            app.manage("remove-entry")
        self.system.assert_not_called()
        self.assertTrue((app.ROOT / "client.key").exists())

    def test_full_node_remove_cleans_watcher(self):
        self.prepare_node()
        app.enable_follow(self.args)
        with patch.object(app, "say_yes"):
            app.manage("remove")
        self.assertFalse(app.ROOT.exists())
        self.assertFalse(app.MANAGER.exists())
        self.assertTrue(all(not path.exists() for path in app.dns_units()))

    def test_stopped_service_and_stable_dns(self):
        self.prepare_node()
        with patch.object(app, "resolve_entry", return_value=self.ip) as dns, patch.object(app, "retarget_node") as move:
            self.active.return_value = False
            app.sync_node()
            dns.assert_not_called()
            self.active.return_value = True
            app.sync_node()
            dns.assert_called_once_with(self.domain)
            move.assert_not_called()
            dns.return_value = "192.0.2.32"
            app.sync_node()
            move.assert_called_once_with(self.state, "192.0.2.32")

    def test_interrupted_switch_restores_committed_ip(self):
        self.prepare_node()
        other = "192.0.2.32"
        journal = app.ROOT / "pending-ip.json"
        journal.write_text(json.dumps(dict(old=self.ip, new=other, domain=self.domain)))
        cfg = app.ROOT / "config.json"
        cfg.write_text(json.dumps(app.node_settings(self.domain, other)))
        app.recover_target(self.state)
        self.assertEqual(json.loads(cfg.read_text()), app.node_settings(self.domain, self.ip))
        self.assertFalse(journal.exists())
        self.system.assert_called_once_with("systemctl", "restart", app.SERVICE, timeout=50)

    def test_domain_first_reject_mismatch_without_changes(self):
        self.args.pair = "UG443:wrong.example.org:443:AA=="
        with patch("builtins.input", return_value=self.domain) as ask, patch.object(app, "resolve_entry") as dns, \
                self.assertRaisesRegex(ValueError, "eşleştirmesiyle"):
            app.setup_entry(self.args)
        ask.assert_called_once_with("Giriş VPS alan adı: ")
        dns.assert_not_called()
        self.system.assert_not_called()
        self.assertFalse(app.ROOT.exists())

    def test_fresh_entry_refresh_and_removal(self):
        self.args.pair = "UG443:" + self.domain + ":443:cHVibGlj"
        def unpack(code, folder):
            self.assertEqual(code, self.args.pair)
            (folder / "ca.pem").write_text(app.ssl.DER_cert_to_PEM_cert(b"public"))
            return self.domain, 443
        def output(*argv):
            if argv[:2] == ("systemctl", "--version"):
                return "systemd 252"
            return "42"
        def fake_download(p):
            p.write_bytes(b"fake")
        self.stack.enter_context(patch.multiple(app, output=output, unpack_code=unpack, download_gost=fake_download,
                                                owns_listeners=lambda *a: True, loopback=lambda *a: None,
                                                confirm_address=lambda ip: None, prerequisites=lambda role: None,
                                                check_free=lambda *a, **k: None))
        query = subprocess.CompletedProcess([], 0, stdout="not-found")
        with patch.object(app.subprocess, "run", return_value=query), patch.object(app.time, "sleep"), \
                patch("builtins.input", return_value=self.domain) as ask, \
                patch.object(app, "resolve_entry", return_value=self.ip) as dns, \
                patch.object(app, "automatic_certificate", return_value=False) as certificate, \
                patch.object(app, "show_status", return_value=True):
            self.assertTrue(app.setup_entry(self.args))
            ask.assert_called_once_with("Giriş VPS alan adı: ")
            certificate.assert_called_once_with(self.domain, self.args.email, True)
            before = (app.ROOT / "config.json").read_bytes()
            self.system.reset_mock()
            dns.return_value = "192.0.2.32"
            self.assertTrue(app.setup_entry(self.args))
            self.assertEqual(before, (app.ROOT / "config.json").read_bytes())
            self.assertEqual(json.loads((app.ROOT / "state.json").read_bytes())["ip"], "192.0.2.32")
            self.system.assert_not_called()
            self.assertEqual(certificate.call_count, 2)
        app.LE.mkdir()
        (app.LE / "cert.pem").write_bytes(b"retained")
        with patch.object(app, "say_yes"):
            app.manage("remove-entry")
        self.assertFalse(any(p.exists() for p in (app.HOOK, app.ROOT, app.MANAGER, app.BIN, app.UNIT)))
        self.assertTrue((app.LE / "cert.pem").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
