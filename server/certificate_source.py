"""Read one pinned public leaf via the inventory look account. No output logging."""

import hashlib
import ipaddress
import os
import re
import selectors
import shlex
import ssl
import sys
import subprocess
import time

_LIMIT = 4096
_TIMEOUT = 30

# Run unprivileged on the Linux source. Nothing reaches stdout before validation.
FILE_READER = r"""
import os, stat

def require(ok):
    if not ok:
        raise SystemExit(1)

flags = getattr(os, "O_PATH", os.O_RDONLY) | os.O_DIRECTORY | os.O_NOFOLLOW
parent = os.open("/", flags)
parts = path.split("/")[1:]
for part in parts[:-1]:
    new = os.open(part, flags, dir_fd=parent)
    os.close(parent)
    parent = new
    info = os.fstat(parent)
    require(info.st_uid == 0 and not info.st_mode & 0o022)

fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
info = os.fstat(fd)
require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1)
require(stat.S_IMODE(info.st_mode) == 0o644 and 0 < info.st_size <= limit)
with os.fdopen(fd, "rb") as stream:
    pem = stream.read(limit + 1)
require(len(pem) == info.st_size)

"""
_PROFILE = r"""
def openssl(*args, fds=()):
    return subprocess.run(["/usr/bin/openssl", *args], input=pem, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, timeout=4, check=True, pass_fds=fds).stdout

require(openssl("x509", "-outform", "PEM") == pem)
der = openssl("x509", "-outform", "DER")
require(hashlib.sha256(der).hexdigest() == pin)

def extension(name, value):
    lines = openssl("x509", "-noout", "-ext", name).decode("ascii").splitlines()
    require(len(lines) == 2 and lines[1].lstrip() == value)

names=openssl("x509","-noout","-nameopt","RFC2253","-issuer","-subject").splitlines()
require(len(names)==2 and names[0].partition(b"=")[2]==names[1].partition(b"=")[2])
extension("basicConstraints", "CA:FALSE")
extension("extendedKeyUsage", "TLS Web " + role.capitalize() + " Authentication")
extension("subjectAltName", san)
openssl("x509", "-noout", "-checkend", "604800")

# Feed the same immutable bytes as trust anchor and leaf, without a temporary file.
reader, writer = os.pipe()
os.set_blocking(writer, False)
require(os.write(writer, pem) == len(pem))
os.close(writer)
openssl("verify", "-no-CAfile", "-no-CApath", "-no-CAstore", "-trusted",
        "/dev/fd/%d" % reader, "-check_ss_sig", "-purpose", "ssl" + role, fds=(reader,))
"""
_REMOTE = (
    """
import hashlib, subprocess, sys
path, pin, role, san, limit = sys.argv[1:]
limit = int(limit)
"""
    + FILE_READER
    + _PROFILE
    + "sys.stdout.buffer.write(pem)"
)
_LOCAL = (
    """
import hashlib, os, subprocess, sys
pin, role, san = sys.argv[1:]
def require(ok):
    if not ok:
        raise SystemExit(1)
pem=sys.stdin.buffer.read()
"""
    + _PROFILE
)


def validate(path: str, pin: str, role: str, identity: str) -> str:
    """Check route fields and return the exact OpenSSL SAN representation."""
    if not all(type(v) is str for v in (path, pin, role, identity)):
        raise ValueError("invalid certificate fields")
    if len(path) > 1024 or not re.fullmatch(
        r"/etc/(?:[A-Za-z0-9_][A-Za-z0-9_.-]{0,254}/)+[A-Za-z0-9_][A-Za-z0-9_.-]{0,250}\.pem",
        path,
    ):
        raise ValueError("invalid certificate path")
    if role not in ("server", "client") or not re.fullmatch("[0-9a-f]{64}", pin):
        raise ValueError("invalid certificate role or pin")
    if re.fullmatch("[0-9.]+", identity):
        try:
            return "IP Address:" + str(ipaddress.IPv4Address(identity))
        except ValueError:
            raise ValueError("invalid certificate IP") from None
    if len(identity) > 253 or not all(
        re.fullmatch("[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
        for label in identity.split(".")
    ):
        raise ValueError("invalid certificate DNS name")
    return "DNS:" + identity


def _receive(command, limit=_LIMIT):
    deadline = time.monotonic() + _TIMEOUT
    data = bytearray()
    with subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as proc:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ)
                while selector.select(deadline - time.monotonic()):
                    chunk = os.read(proc.stdout.fileno(), limit + 1)
                    if not chunk:
                        if proc.wait(timeout=max(0, deadline - time.monotonic())) == 0:
                            return bytes(data)
                        break
                    data.extend(chunk)
                    if len(data) > limit or time.monotonic() >= deadline:
                        break
            raise ValueError("certificate source rejected or unavailable")
        finally:
            if proc.poll() is None:
                proc.kill()


def read(ssh_argv: list[str], path: str, pin: str, role: str, identity: str) -> bytes:
    """Use a trusted ssh_base argv with its destination already appended."""
    san = validate(path, pin, role, identity)
    args = [_REMOTE, path, pin, role, san, str(_LIMIT)]
    command = shlex.join(["/usr/bin/python3", "-I", "-S", "-c", *args])
    try:
        pem = _receive([*ssh_argv, command])
        der = ssl.PEM_cert_to_DER_cert(pem.decode("ascii"))
        if (
            hashlib.sha256(der).hexdigest() == pin
            and ssl.DER_cert_to_PEM_cert(der).encode("ascii") == pem
        ):
            profile = _LOCAL
            for prefix in ("/opt/homebrew", "/usr/local"):
                binary = prefix + "/opt/openssl@3/bin/openssl"
                if sys.platform == "darwin" and os.path.isfile(binary):
                    profile = profile.replace("/usr/bin/openssl", binary)
                    break
            subprocess.run(
                [sys.executable, "-I", "-S", "-c", profile, pin, role, san],
                input=pem,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=True,
                timeout=10,
            )
            return pem
    except (OSError, ValueError, subprocess.SubprocessError):
        raise ValueError("certificate source validation or transport failed") from None
    raise ValueError("certificate source mismatch")
