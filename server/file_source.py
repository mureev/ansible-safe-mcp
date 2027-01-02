"""Read one operator-classified public file. A digest alone cannot prove publicity."""

import hashlib
import re
import shlex
import subprocess

import certificate_source

_LIMIT = 65536
_PATH = re.compile(
    r"/(?:etc|var/lib|opt|srv)/(?:[A-Za-z0-9_][A-Za-z0-9_.-]{0,254}/)+"
    r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,247}\."
    r"(?:txt|json|yaml|yml|toml|ini|conf|cfg|xml|csv|bin|dat|html|css|md|sha256)"
)
_RESERVED = re.compile(
    r"(?:^|[./_-])(?:certs?|certificates?|pem|crt|cer|der|p12|pfx|keys?|keyrings?|"
    r"ssh|ssl|tls|private|secrets?|credentials?|tokens?|passwd|passwords?|shadow|"
    r"logs?|journal|id_rsa|id_ed25519|id_ecdsa|id_dsa|gnupg|pki)(?=$|[./_-])",
    re.ASCII | re.I,
)

# Defense in depth for renamed files. DER certificates, key containers and
# private keys start with a SEQUENCE containing a SEQUENCE, INTEGER or OID.
_BLOCKED = (
    rb"-----\s*(?:BEGIN|END)|openssh-key-v1|PuTTY-User-Key-File-|"
    rb"(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-\S{1,64})\s+AAAA|"
    rb"""["']kty["']\s*:|(?:password|passwd|private[_-]?key|secret|token)["']?\s*[:=]|"""
    rb"\A\x30(?:[\x01-\x7f]|\x81.|\x82..)[\x30\x02\x06]"
)
_REMOTE = (
    """
import hashlib, re, sys
path, pin, limit = sys.argv[1:]
limit = int(limit)
"""
    + certificate_source.FILE_READER
    + f"""
require(hashlib.sha256(pem).hexdigest() == pin)
require(not re.search({_BLOCKED!r}, pem, re.I | re.S))
sys.stdout.buffer.write(pem)
"""
)


def validate(path: str, pin: str) -> None:
    if (
        type(path) is not str
        or len(path) > 1024
        or not _PATH.fullmatch(path)
        or _RESERVED.search(path)
    ):
        raise ValueError("invalid public file path")
    if type(pin) is not str or not re.fullmatch("[0-9a-f]{64}", pin):
        raise ValueError("invalid public file SHA-256")


def read(ssh_argv: list[str], path: str, pin: str) -> bytes:
    """Use a trusted ssh_base argv with its destination already appended."""
    validate(path, pin)
    command = shlex.join(
        ["/usr/bin/python3", "-I", "-S", "-c", _REMOTE, path, pin, str(_LIMIT)]
    )
    try:
        data = certificate_source._receive([*ssh_argv, command], limit=_LIMIT)
    except (OSError, ValueError, subprocess.SubprocessError):
        raise ValueError("public file validation or transport failed") from None
    if (
        not 0 < len(data) <= _LIMIT
        or hashlib.sha256(data).hexdigest() != pin
        or re.search(_BLOCKED, data, re.I | re.S)
    ):
        raise ValueError("public file source mismatch")
    return data
