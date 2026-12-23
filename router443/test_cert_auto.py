"""Loopback-free Certbot simulation using real, disposable OpenSSL certificates."""
import contextlib
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import ug_tls443 as app


class Certificate(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.path = root / "live" / "ug-tls443-router.test"
        self.conf = root / "renewal" / "ug-tls443-router.test.conf"
        self.ca, self.key = root / "test-ca.pem", root / "test-ca.key"
        self.openssl("req", "-new", "-x509", *self.key_args(), "-days", "120",
                     "-subj", "/CN=Local Test CA", "-keyout", self.key, "-out", self.ca,
                     "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")
        stack.enter_context(patch.object(app, "LE", root / "live"))
        stack.enter_context(patch.dict(os.environ, SSL_CERT_FILE=str(self.ca)))
        self.commands = []
        self.real_cmd = app.cmd
        self.busy = False
        self.skip_renew = False
        self.free = stack.enter_context(patch.object(app, "check_free"))
        self.consent = stack.enter_context(patch.object(app, "say_yes"))
        stack.enter_context(patch.object(app, "cmd", side_effect=self.fake_cmd))
        stack.enter_context(patch("builtins.input", side_effect=AssertionError("unexpected prompt")))
        stack.enter_context(patch("builtins.print"))

    @staticmethod
    def key_args():
        return ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]

    @staticmethod
    def openssl(*args):
        subprocess.run(["openssl", *args], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    def issue(self, days=90, host="router.test"):
        dest = self.path
        dest.mkdir(parents=True, exist_ok=True)
        self.conf.parent.mkdir(exist_ok=True)
        self.conf.write_text("test-only")
        self.openssl("req", "-new", *self.key_args(), "-subj", "/CN=" + host,
                     "-keyout", dest / "privkey.pem", "-out", dest / "csr")
        (dest / "ext").write_text(f"subjectAltName=DNS:{host}\nextendedKeyUsage=serverAuth\n")
        self.openssl("x509", "-req", "-in", dest / "csr", "-days", str(days), "-CA", self.ca,
                     "-CAkey", self.key, "-CAcreateserial", "-extfile", dest / "ext", "-out", dest / "cert.pem")
        (dest / "chain.pem").write_bytes(self.ca.read_bytes())
        (dest / "fullchain.pem").write_bytes((dest / "cert.pem").read_bytes() + self.ca.read_bytes())

    def fake_cmd(self, *args, **kwargs):
        if args[0] == "openssl":
            return self.real_cmd(*args, **dict(kwargs, stdout=subprocess.PIPE, stderr=subprocess.PIPE))
        self.commands.append(args)
        if args[0] == "/usr/bin/certbot":
            if self.busy:
                raise subprocess.CalledProcessError(1, args)
            if args[1] == "certonly" or not self.skip_renew:
                self.issue()
        elif args != ("systemctl", "enable", "--now", "certbot.timer"):
            self.fail("unexpected system command")

    def test_auto_issue(self):
        self.assertTrue(app.automatic_certificate("router.test", "admin@example.org", True))
        self.free.assert_called_once_with(80)
        self.consent.assert_not_called()
        cert, timer = self.commands
        self.assertEqual(cert[1], "certonly")
        for token in ("--standalone", "--preferred-challenges", "http", "--non-interactive",
                      "--agree-tos", "--keep-until-expiring", "--email", "admin@example.org",
                      "--cert-name", self.path.name, "-d", "router.test"):
            self.assertIn(token, cert)
        self.assertEqual(timer[-1], "certbot.timer")

    def test_new_requires_explicit_consent(self):
        self.consent.side_effect = ValueError("declined")
        with self.assertRaisesRegex(ValueError, "declined"):
            app.automatic_certificate("router.test", "admin@example.org", False)
        self.assertFalse(self.commands)

    def test_bad_email_and_busy_port(self):
        with self.assertRaises(ValueError):
            app.automatic_certificate("router.test", "--abc@example.org", True)
        self.free.side_effect = RuntimeError("port busy")
        with self.assertRaisesRegex(RuntimeError, "port busy"):
            app.automatic_certificate("router.test", "admin@example.org", True)
        self.assertFalse(self.commands)

    def test_ip_change_reuses_valid_cert(self):
        self.issue()
        self.assertFalse(app.automatic_certificate("router.test", None, False))
        self.assertEqual(self.commands, [("systemctl", "enable", "--now", "certbot.timer")])
        self.free.assert_not_called()
        self.consent.assert_not_called()

    def test_renew_only_this_lineage(self):
        self.issue(days=3)
        self.assertTrue(app.automatic_certificate("router.test", None, False))
        self.assertEqual(self.commands[0], ("/usr/bin/certbot", "renew", "--cert-name",
                                            self.path.name, "--non-interactive"))

    def test_renew_not_due(self):
        self.issue(days=15)
        self.skip_renew = True
        self.assertFalse(app.automatic_certificate("router.test", None, True))

    def test_renew_lock_failure_preserves_leaf(self):
        self.issue(days=5)
        old = (self.path / "cert.pem").read_bytes()
        self.busy = True
        with self.assertRaises(subprocess.CalledProcessError):
            app.automatic_certificate("router.test", None, True)
        self.assertEqual((self.path / "cert.pem").read_bytes(), old)
        self.assertEqual(len(self.commands), 1)

    def test_refuse_wrong_domain_key_or_lineage(self):
        self.issue(host="another.test")
        with self.assertRaises(subprocess.CalledProcessError):
            app.automatic_certificate("router.test", None, False)
        self.issue()
        (self.path / "privkey.pem").write_bytes(self.key.read_bytes())
        with self.assertRaises(ssl.SSLError):
            app.automatic_certificate("router.test", None, False)
        self.conf.unlink()
        with self.assertRaises(ValueError):
            app.automatic_certificate("router.test", None, False)
        self.assertFalse(self.commands)

    def test_refuse_mismatched_fullchain(self):
        self.issue()
        (self.path / "fullchain.pem").write_bytes(self.ca.read_bytes())
        with self.assertRaises(ValueError):
            app.automatic_certificate("router.test", None, False)
        self.assertFalse(self.commands)


if __name__ == "__main__":
    unittest.main(verbosity=2)
