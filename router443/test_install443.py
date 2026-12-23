"""Installer checks. No system configuration, external connections or root needed."""
import io
import socket
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import ug_tls443 as app


class Installer(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = self.home = Path(tmp.name)
        patches = patch.multiple(app, ROOT=home / "conf", BIN=home / "lib/ug-tls443",
                                 MANAGER=home / "sbin/ug-tls443", HOOK=home / "deploy/hook",
                                 LE=home / "live", UNIT=home / app.SERVICE)
        patches.start()
        self.addCleanup(patches.stop)
        self.node = dict(domain="router.test", port=443, role="node", ip="192.0.2.1")
        self.entry = dict(self.node, role="entry")
        (home / "gost").write_bytes(b"fake")

    def test_public_and_internal_ports(self):
        edge = app.entry_config(self.home, "192.0.2.1", app.ANY, app.TLS_PORT, app.VPN_PORT, app.BRIDGE)
        public, backbone = edge["services"]
        self.assertEqual(public["addr"], "0.0.0.0:443")
        self.assertEqual(backbone["addr"], "0.0.0.0:8443")
        self.assertIn("caFile", backbone["listener"]["tls"])
        self.assertNotIn("caFile", public["listener"]["tls"])
        self.assertFalse(public["handler"]["metadata"]["bind"])
        self.assertEqual(public["forwarder"]["nodes"][0]["addr"], "127.0.0.1:12910")
        node = app.node_config(self.home, "router.test", "192.0.2.1", app.TLS_PORT,
                               app.LOCAL, app.BRIDGE, app.TARGET)
        for service in node["services"]:
            self.assertEqual(service["addr"], "127.0.0.1:12910")
            self.assertEqual(service["forwarder"]["nodes"][0]["addr"], "127.0.0.1:1194")

    def test_client_settings(self):
        import json
        with patch.object(app, "resolve_entry", return_value="192.0.2.3"), \
                patch("builtins.input", side_effect=["router.test", "evet"]), \
                patch("ug_tls443.Path", return_value=self.home / "client.json"):
            app.client_file()
        config = json.loads((self.home / "client.json").read_text())
        node = config["chains"][0]["hops"][0]["nodes"][0]
        self.assertEqual(node["addr"], "192.0.2.3:443")
        self.assertTrue(node["dialer"]["tls"]["secure"])
        self.assertEqual(node["dialer"]["tls"]["serverName"], "router.test")
        self.assertNotIn("keyFile", node["dialer"]["tls"])
        for service in config["services"]:
            self.assertEqual(service["addr"], "127.0.0.1:10443")

    def test_domain_and_port(self):
        self.assertEqual(app.domain_name(" Edge.Example.com. "), "edge.example.com")
        for value in ("", "x", "https://a.com", "x\ny.com", "1.1.1.1", "x.y:443", "--x.test", "a..b"):
            with self.assertRaises(ValueError):
                app.domain_name(value)
        for value in (0, 22, 80, 8443, 65536, -22, "443;echo"):
            with self.assertRaises(ValueError):
                app.vpn_port(value)
        self.assertEqual(app.vpn_port("443"), 443)

    def test_corrupt_download(self):
        broken = io.BytesIO(b"corrupt")
        broken.geturl = lambda: "https://example.test/"
        with patch.object(app.urllib.request, "urlopen", return_value=broken):
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                app.download_gost(self.home / "discard")
        self.assertFalse((self.home / "discard").exists())

    def test_pairing(self):
        app.client_identity(self.home)
        token = app.pairing_code(self.home, "router.test", 443)
        other = self.home / "other"
        other.mkdir()
        self.assertEqual(app.unpack_code(token, other), ("router.test", 443))
        self.assertEqual((self.home / "ca.pem").read_bytes(), (other / "ca.pem").read_bytes())
        self.assertEqual(list(other.iterdir()), [other / "ca.pem"])
        self.assertEqual(list(self.home.glob("*.key")), [self.home / "client.key"])
        for bad in (token[:-10], token.replace(":443:", ":291:"), token + "?", "UG1:bad:test"):
            with self.assertRaises((ValueError, subprocess.CalledProcessError)):
                app.unpack_code(bad, other)

    def test_port_conflicts(self):
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            with socket.socket(type=kind) as s:
                s.bind(("127.0.0.1", 0))
                with self.assertRaises(RuntimeError):
                    app.check_free(s.getsockname()[1], udp=True)

    def test_listener_preflight(self):
        lines = "tcp LISTEN 0 64 *:1194 *:*\nudp UNCONN 0 0 [::]:1194 [::]:*"
        with patch.object(app, "output", return_value=lines), patch.object(app.socket, "create_connection"):
            app.check_target()
        with patch.object(app, "output", return_value=lines.splitlines()[0]):
            with self.assertRaisesRegex(ValueError, "udp"):
                app.check_target()

    def test_private_modes_and_removal(self):
        app.client_identity(self.home)
        with patch.object(app, "cmd"), patch.object(app, "say_yes"):
            app.publish_files(self.home, self.node, {})
            for item, mode in [(app.ROOT, 0o700), (app.ROOT / "client.key", 0o600),
                               (app.BIN / "gost", 0o755), (app.MANAGER, 0o755)]:
                self.assertEqual(stat.S_IMODE(item.stat().st_mode), mode)
            with self.assertRaises(ValueError):
                app.install("node", 443)
            app.remove(self.node)
            self.assertFalse(any(f.exists() for f in (app.MANAGER, app.BIN, app.ROOT, app.UNIT)))

    def test_entry_start_failure_rolls_back(self):
        (self.home / "ca.pem").write_text("fixture")
        with patch.object(app, "cmd"), patch.object(app.subprocess, "run"), \
                patch.object(app, "service_active", return_value=False), patch.object(app.time, "sleep"):
            with self.assertRaises(ValueError):
                app.publish_files(self.home, self.entry, {})
        for item in (app.BIN, app.ROOT, app.MANAGER, app.UNIT, app.HOOK):
            self.assertFalse(item.exists())

    def test_renewal_hook_scope(self):
        hook = app.hook_text("router.test").replace("/usr/bin/systemctl", "echo")
        for value in ("", "/other", str(app.LE / "ug-tls443-router.test")):
            result = subprocess.run(["sh", "-c", hook], text=True, capture_output=True, check=True,
                                    env={"RENEWED_LINEAGE": value})
            expected = "try-restart ug-tls443.service" if value.endswith("-router.test") else ""
            self.assertEqual(result.stdout.strip(), expected)


if __name__ == "__main__":
    unittest.main(verbosity=2)
