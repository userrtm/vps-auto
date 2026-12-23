"""Management tests use a private fake Node. No live systemd or external DNS."""
import json
import os
import unittest
from unittest.mock import patch

import test_automation443 as fixture
import ug_tls443 as app


class Multi(unittest.TestCase):
    prepare_node = fixture.Automation.prepare_node

    def setUp(self):
        fixture.Automation.setUp(self)
        self.prepare_node()
        self.addresses = {self.domain: self.ip}
        self.stack.enter_context(patch.multiple(app, LOCK_DIR=self.home, check_target=lambda: None,
                                                resolve_entry=self.addresses.__getitem__, say_yes=lambda q: None))
        def fake_identity(folder):
            (folder / "ca.pem").write_text(app.ssl.DER_cert_to_PEM_cert(os.urandom(96)))
            (folder / "client.pem").write_bytes(os.urandom(32))
            (folder / "client.key").write_bytes(os.urandom(32))
        self.stack.enter_context(patch.object(app, "client_identity", side_effect=fake_identity))
        self.log = self.stack.enter_context(patch.object(app, "report"))

    def add(self, n):
        name = f"edge{n}.example.org"
        self.addresses[name] = f"198.51.100.{n}"
        app.add_link(name)
        return name

    def test_existing_tunnel_not_restarted(self):
        old = [(p, p.read_bytes()) for p in (app.ROOT / "config.json", app.ROOT / "client.key", app.UNIT)]
        app.enable_multi(self.args)
        app.enable_multi(self.args)
        self.assertEqual(list(app.records()), [(app.BASE_LINK, self.state)])
        for p, data in old:
            self.assertEqual(p.read_bytes(), data)
        self.assertFalse(any(app.SERVICE in c.args for c in self.system.call_args_list))

    def test_many_fixed_targets_and_distinct_pairing(self):
        app.enable_multi(self.args)
        keys = set()
        for i in range(1, 21):
            name = self.add(i)
            key = app.lookup(name)
            folder = app.link_folder(key)
            cfg = json.loads((folder / "config.json").read_bytes())
            self.assertEqual(cfg, app.node_config(app.link_credentials(key), name, self.addresses[name],
                                                  8443, "127.0.0.1", 12910, 1194))
            for s in cfg["services"]:
                self.assertEqual(s["forwarder"]["nodes"], [{"name": "ss", "addr": "127.0.0.1:1194"}])
            keys.add((folder / "client.key").read_bytes())
            app.multi_action("command", name)
            line = self.log.call_args.args[0]
            self.assertIn(f"--pair UG443:{name}:443:", line)
            self.assertNotIn("client.key", line)
        self.assertEqual(len(keys), 20)
        self.assertEqual(len(list(app.records())), 21)

    def test_pending_then_first_activation(self):
        app.enable_multi(self.args)
        name = self.add(1)
        key = app.lookup(name)
        folder = app.link_folder(key)
        with patch.object(app, "verified_tunnel", side_effect=OSError("pending")), self.assertRaises(OSError):
            app.sync_link(key)
        self.assertTrue((folder / "waiting").exists())
        self.assertFalse((folder / "claim.json").exists())
        self.system.reset_mock()
        self.addresses[name] = "198.51.100.141"
        with patch.object(app, "verified_tunnel") as auth, patch.object(app, "node_ready", return_value=True), \
                patch.object(app.time, "sleep"):
            app.sync_link(key)
            auth.assert_called_once_with(name, self.addresses[name])
        self.assertFalse((folder / "waiting").exists())
        self.assertEqual(app.read_link(key)["ip"], self.addresses[name])
        self.system.assert_called_once_with("systemctl", "enable", "--now", app.link_service(key), timeout=50)
        self.assertEqual(app.node_state(), self.state)

    def test_domain_and_ip_collisions(self):
        app.enable_multi(self.args)
        name = self.add(1)
        with self.assertRaises(ValueError):
            app.add_link(name.upper())
        self.addresses["alias.example.org"] = self.addresses[name]
        with self.assertRaises(ValueError):
            app.add_link("alias.example.org")
        other = self.add(2)
        self.addresses[other] = self.ip
        with self.assertRaises(ValueError):
            app.sync_link(app.lookup(other))
        with app.claim_address(app.lookup(name), "198.51.100.123"):
            with self.assertRaises(ValueError):
                with app.claim_address(app.lookup(other), "198.51.100.123"):
                    self.fail("duplicate claim")
        with self.assertRaises(ValueError):
            app.multi_action("worker", "../../etc")
        self.assertEqual(len(list(app.records())), 3)

    def test_delete_secondary_primary_and_add_again(self):
        app.enable_multi(self.args)
        one, two = self.add(1), self.add(2)
        folder = app.link_folder(app.lookup(two))
        original = (folder / "client.key").read_bytes()
        self.system.reset_mock()
        app.delete_link(one)
        self.assertFalse(any(app.SERVICE in c.args for c in self.system.call_args_list))
        with self.assertRaises(ValueError):
            app.remove_manager()
        app.delete_link(self.domain)
        self.assertTrue(app.MANAGER.is_file())
        self.assertTrue((app.BIN / "gost").is_file())
        self.assertFalse(app.UNIT.exists())
        self.assertEqual(original, (folder / "client.key").read_bytes())
        self.assertEqual(len(list(app.records())), 1)
        app.delete_link(two)
        self.assertEqual(list(app.records()), [])
        self.add(1)
        app.delete_link(one)
        app.remove_manager()
        self.assertFalse(app.MANAGER.exists())
        self.assertFalse(app.ROOT.exists())

    def test_refused_confirmation(self):
        app.enable_multi(self.args)
        name = self.add(1)
        self.system.reset_mock()
        with patch.object(app, "say_yes", side_effect=ValueError("declined")), self.assertRaises(ValueError):
            app.delete_link(name)
        self.system.assert_not_called()
        self.assertEqual(len(list(app.records())), 2)

    def test_scoped_operations_never_stop_sibling(self):
        app.enable_multi(self.args)
        one, two = self.add(1), self.add(2)
        key = app.lookup(one)
        (app.link_folder(key) / "waiting").unlink()
        self.system.reset_mock()
        with patch.object(app, "verified_tunnel"), patch.object(app, "show_status", return_value=True):
            for action in ("stop", "start", "restart", "logs"):
                app.multi_action(action, one)
        self.assertTrue(all(app.link_service(key) in c.args for c in self.system.call_args_list))
        self.assertEqual(len(list(app.records())), 3)
        self.assertTrue((app.link_folder(app.lookup(two)) / "waiting").exists())

    def test_already_tracking_old_release(self):
        app.enable_follow(self.args)
        self.args.ref = None
        app.enable_multi(self.args)
        self.assertEqual(app.multi_settings()["ref"], "router-mtls")
        self.assertEqual(app.dns_units()[app.UNIT.parent / app.DNS_TIMER],
                         (app.UNIT.parent / app.DNS_TIMER).read_bytes())

    def test_worker_units_are_isolated(self):
        unit = app.unit_text("node", self.domain, 443, worker=True)
        self.assertIn("RuntimeDirectory=ug443-%i", unit)
        self.assertIn("WorkingDirectory=/run/ug443-%i", unit)
        self.assertIn("/run/credentials/ug443@%i.service/config.json", unit)
        self.assertIn("links/%i/client.key", unit)
        self.assertNotIn("RuntimeDirectory=ug-tls443", unit)

    def test_edited_target_is_not_accepted(self):
        app.enable_multi(self.args)
        name = self.add(1)
        key = app.lookup(name)
        file = app.link_folder(key) / "config.json"
        file.write_text(file.read_text().replace(":1194", ":9999"))
        with self.assertRaisesRegex(ValueError, "Sabit Node"):
            app.sync_link(key)

    def test_timer_error_does_not_remove_existing_tunnel(self):
        app.enable_multi(self.args)
        self.system.side_effect = RuntimeError("timer unavailable")
        with patch.object(app.subprocess, "run"), self.assertRaises(RuntimeError):
            self.add(1)
        self.assertEqual(list(app.records()), [(app.BASE_LINK, self.state)])
        self.assertTrue((app.ROOT / "client.key").is_file())


if __name__ == "__main__":
    unittest.main(verbosity=2)
