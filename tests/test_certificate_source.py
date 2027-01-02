"""Run the source program as a local unprivileged user with a synthetic root."""

import hashlib
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
import certificate_source as source  # noqa: E402

OPENSSL = next(
    p
    for p in (
        "/opt/homebrew/opt/openssl@3/bin/openssl",
        "/usr/local/opt/openssl@3/bin/openssl",
        shutil.which("openssl"),
    )
    if p and Path(p).exists()
)
PATH = "/etc/example/source.pem"


def issue(role="server", san="IP:192.0.2.1", days=30, ca="FALSE"):
    return subprocess.run(
        [
            OPENSSL,
            "req",
            "-new",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-noenc",
            "-days",
            str(days),
            "-config",
            os.devnull,
            "-subj",
            "/CN=fixture",
            "-addext",
            "basicConstraints=critical,CA:" + ca,
            "-addext",
            "keyUsage=critical,digitalSignature",
            "-addext",
            "extendedKeyUsage=" + role + "Auth",
            "-addext",
            "subjectAltName=" + san,
            "-keyout",
            os.devnull,
        ],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ).stdout


def fingerprint(pem):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem.decode())).hexdigest()


class CertificateSource(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.file = Path(temp.name + PATH)
        self.file.parent.mkdir(parents=True)
        self.file.parent.chmod(0o711)
        self.pem = issue()
        self.pin = fingerprint(self.pem)
        self.file.write_bytes(self.pem)
        self.file.chmod(0o644)
        script = (
            source._REMOTE.replace('os.open("/",', f"os.open({temp.name!r},")
            .replace("st_uid == 0", "st_uid == os.getuid()")
            .replace("/usr/bin/openssl", OPENSSL)
        )
        remote = patch.object(source, "_REMOTE", script)
        remote.start()
        self.addCleanup(remote.stop)

    def fetch(self, pin=None, role="server", identity="192.0.2.1"):
        return source.read(["/bin/sh", "-c"], PATH, pin or self.pin, role, identity)

    def test_both_roles(self):
        self.assertTrue(self.fetch() == self.pem)
        pem = issue("client", "DNS:client.example")
        self.file.write_bytes(pem)
        self.assertTrue(self.fetch(fingerprint(pem), "client", "client.example") == pem)

    def test_refuse_source_before_output(self):
        for pem in (
            self.pem * 2,
            self.pem + b"\n",
            b"-----BEGIN PRIVATE KEY-----\nfixture\n" + self.pem,
            b"x" * 4097,
            b"",
        ):
            self.file.write_bytes(pem)
            with patch.object(source, "_receive", return_value=b"") as receive:
                with self.assertRaises(ValueError):
                    self.fetch()
            result = subprocess.run(
                receive.call_args.args[0], capture_output=True, timeout=5
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(result.stdout)
        for pem in (
            issue(days=2),
            issue(ca="TRUE"),
            issue(san="IP:192.0.2.1,DNS:extra"),
            issue("client"),
        ):
            self.file.write_bytes(pem)
            with self.assertRaises(ValueError):
                self.fetch(fingerprint(pem))

    def test_substitution(self):
        with self.assertRaises(ValueError):
            self.fetch(identity="192.0.2.2")
        with self.assertRaises(ValueError):
            self.fetch("0" * 64)
        der = bytearray(ssl.PEM_cert_to_DER_cert(self.pem.decode()))
        der[-1] ^= 1
        self.file.write_bytes(ssl.DER_cert_to_PEM_cert(der).encode())
        with self.assertRaises(ValueError):
            self.fetch(hashlib.sha256(der).hexdigest())

    def test_unsafe_path(self):
        wrong_owner = source._REMOTE.replace(
            "st_uid == os.getuid() and not", "st_uid == -1 and not"
        )
        with (
            patch.object(source, "_REMOTE", wrong_owner),
            self.assertRaises(ValueError),
        ):
            self.fetch()
        wrong_file = source._REMOTE.replace(
            "st_uid == os.getuid() and info.st_nlink", "st_uid == -1 and info.st_nlink"
        )
        with patch.object(source, "_REMOTE", wrong_file), self.assertRaises(ValueError):
            self.fetch()
        self.file.chmod(0o666)
        with self.assertRaises(ValueError):
            self.fetch()
        self.file.chmod(0o644)
        self.file.parent.chmod(0o777)
        with self.assertRaises(ValueError):
            self.fetch()
        self.file.parent.chmod(0o755)
        other = self.file.with_name("other")
        os.link(self.file, other)
        with self.assertRaises(ValueError):
            self.fetch()
        self.file.unlink()
        self.file.symlink_to(other)
        with self.assertRaises(ValueError):
            self.fetch()
        self.file.unlink()
        os.mkfifo(self.file)
        with self.assertRaises(ValueError):
            self.fetch()
        self.file.unlink()
        other.rename(self.file)
        moved = self.file.parent.rename(self.file.parent.with_name("moved"))
        self.file.parent.symlink_to(moved)
        with self.assertRaises(ValueError):
            self.fetch()

    def test_bad_arguments(self):
        for index, value in (
            (0, "/etc/../source.pem"),
            (0, "/etc/example/file.key"),
            (1, "A" * 64),
            (2, "other"),
            (3, "*.example"),
            (3, "192.0.2.256"),
            (3, None),
        ):
            args = [PATH, self.pin, "server", "192.0.2.1"]
            args[index] = value
            with (
                self.assertRaises(ValueError),
                patch.object(source, "_receive") as receive,
            ):
                source.read([], *args)
            receive.assert_not_called()

    def test_untrusted_transport(self):
        bad = issue("client", "DER:3011820f" + b"client.example ".hex())
        with (
            patch.object(source, "_receive", return_value=bad),
            self.assertRaises(ValueError),
        ):
            self.fetch(fingerprint(bad), "client", "client.example")
        for data in (issue(days=2), issue(ca="TRUE"), issue("client")):
            with (
                patch.object(source, "_receive", return_value=data),
                self.assertRaises(ValueError),
            ):
                self.fetch(fingerprint(data))
        for data in (self.pem * 2, self.pem + b"\n", issue(), b"private-marker\xff"):
            with (
                patch.object(source, "_receive", return_value=data),
                self.assertRaises(ValueError) as error,
            ):
                self.fetch()
            self.assertNotIn("private-marker", str(error.exception))
        for code in (
            "print('x'*5000)",
            "raise SystemExit(2)",
            "import time; time.sleep(5)",
        ):
            with patch.object(source, "_TIMEOUT", 0.3), self.assertRaises(ValueError):
                source._receive([sys.executable, "-c", code])


if __name__ == "__main__":
    unittest.main()
