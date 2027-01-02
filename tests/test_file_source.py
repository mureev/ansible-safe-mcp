"""Run the public file source reader locally against an isolated fixture tree."""

import hashlib
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
import file_source as source  # noqa: E402
from test_certificate_source import OPENSSL, issue  # noqa: E402

PATH = "/srv/example/data.bin"
LOCAL = ["/bin/sh", "-c"]


def digest(data):
    return hashlib.sha256(data).hexdigest()


class FileSource(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.file = Path(temp.name + PATH)
        self.file.parent.mkdir(parents=True)
        self.file.touch()
        self.file.chmod(0o644)
        script = source._REMOTE.replace('os.open("/",', f"os.open({temp.name!r},")
        remote = patch.object(
            source, "_REMOTE", script.replace("st_uid == 0", "st_uid == os.getuid()")
        )
        remote.start()
        self.addCleanup(remote.stop)

    def test_exact_bytes(self):
        for data in (b"x", b'{"a": 1}\n', bytes(range(256)) * 256):
            self.file.write_bytes(data)
            self.assertTrue(source.read(LOCAL, PATH, digest(data)) == data)

    def test_no_output_even_with_matching_digest(self):
        key = subprocess.run(
            [OPENSSL, "genpkey", "-algorithm", "ED25519", "-outform", "DER"],
            check=True,
            capture_output=True,
        ).stdout
        for data in (
            key,
            ssl.PEM_cert_to_DER_cert(issue().decode()),
            b"prefix\n-----BEGIN PRIVATE KEY-----",
            b"-----END CERTIFICATE-----",
            b"openssh-key-v1\x00",
            b'{"kty": "RSA"}',
            b"password = fixture",
            b"x" * 65537,
            b"",
        ):
            self.assert_refused_before_output(data, digest(data))

    def assert_refused_before_output(self, data, pin):
        self.file.write_bytes(data)
        with patch.object(
            source.certificate_source, "_receive", return_value=b""
        ) as recv:
            with self.assertRaises(ValueError):
                source.read(LOCAL, PATH, pin)
        result = subprocess.run(recv.call_args.args[0], capture_output=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(result.stdout or result.stderr)

    def test_source_checks(self):
        self.assert_refused_before_output(b"fixture", digest(b"other"))
        os.link(self.file, self.file.with_name("alias"))
        with self.assertRaises(ValueError):
            source.read(LOCAL, PATH, digest(b"fixture"))

    def test_untrusted_transport(self):
        for data in (
            b"marker",
            b"-----BEGIN PRIVATE KEY-----marker",
            b"marker" * 11000,
        ):
            pin = digest(b"other" if data == b"marker" else data)
            with (
                patch.object(source.certificate_source, "_receive", return_value=data),
                self.assertRaises(ValueError) as error,
            ):
                source.read(LOCAL, PATH, pin)
            self.assertNotIn("marker", str(error.exception))

    def test_fields(self):
        pin = digest(b"fixture")
        for root in ("etc", "opt", "srv", "var/lib"):
            source.validate(f"/{root}/example/settings.json", pin)
        for path in (
            "/etc/test.txt",
            "/tmp/example/data.bin",
            "/srv/../data.bin",
            "/etc/example/.hidden.json",
            "/etc/example/x.pem.txt",
            "/opt/credentials/data.txt",
            "/srv/example/app.log",
            "/var/lib/example/app.log.bin",
            "/etc/example/KEY.json",
            "/srv/example/id_ed25519.txt",
            "/srv/example/data.bin\n",
            None,
        ):
            with self.assertRaises(ValueError):
                source.validate(path, pin)
        for bad in (pin.upper(), pin[:-1], None):
            with self.assertRaises(ValueError):
                source.validate(PATH, bad)


if __name__ == "__main__":
    unittest.main()
