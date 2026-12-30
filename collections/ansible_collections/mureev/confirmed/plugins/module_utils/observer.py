"""Controller-only observation protocol. Never send this configuration to the managed device."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import secrets
import socket
import time


def request(endpoint, scope, phase, timeout=5):
    """One bounded round trip on an owner-protected local socket. Refuse ambiguous replies."""
    if (
        not endpoint
        or not os.path.isabs(endpoint)
        or phase not in ("prepare", "verify", "settle")
    ):
        return False
    body = (
        json.dumps(
            dict(protocol=1, phase=phase, scope=scope, nonce=secrets.token_hex(32)),
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        + b"\n"
    )
    expected = b"PASS " + hashlib.sha256(body).hexdigest().encode() + b"\n"
    deadline = time.monotonic() + timeout
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(timeout)
            conn.connect(endpoint)
            conn.settimeout(max(0, deadline - time.monotonic()))
            conn.sendall(body)
            conn.shutdown(socket.SHUT_WR)
            reply = b""
            while len(reply) <= len(expected):
                conn.settimeout(max(0, deadline - time.monotonic()))
                data = conn.recv(len(expected) + 1 - len(reply))
                if not data:
                    return reply == expected and time.monotonic() < deadline
                reply += data
    except (OSError, ValueError) as exc:
        logging.getLogger(__name__).warning(
            "Observer request failed (%s)", type(exc).__name__
        )
        return False
    return False
