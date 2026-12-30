"""Exact identities for reviewed runs and owner-selected fresh approvals."""

import hashlib
import json
import logging
import os
import re
import stat


MAX_FILE_BYTES = 8192


def digest(project, rel, version, host, inventory_record):
    scope = [
        "local-check-grant-v1",
        os.path.realpath(project),
        rel,
        version,
        host,
        inventory_record,
    ]
    body = json.dumps(scope, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(body.encode()).hexdigest()


def apply_review_id(version, params, window):
    # Keep the original format so existing fresh-approval policies still match.
    scope = ["phone-apply-v1", version, params, window]
    body = json.dumps(scope, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(body.encode()).hexdigest()


def apply_digest(project, review_id):
    return hashlib.sha256(
        json.dumps(
            ["local-apply-grant-v1", os.path.realpath(project), review_id],
            separators=(",", ":"),
        ).encode()
    ).hexdigest()


def plan_id(version, targets, params, window):
    body = json.dumps(
        ["plan-v1", version, sorted(targets), params, window],
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(body.encode()).hexdigest()


def _read_private(path):
    """Owner policy files live in the controller's install directory, outside the project."""
    try:
        directory = os.stat(os.path.dirname(path), follow_symlinks=False)
        if (
            not stat.S_ISDIR(directory.st_mode)
            or directory.st_uid != os.getuid()
            or directory.st_mode & 0o077
        ):
            return None
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as policy_file:
            file = os.fstat(policy_file.fileno())
            if (
                not stat.S_ISREG(file.st_mode)
                or file.st_uid != os.getuid()
                or file.st_mode & 0o077
            ):
                return None
            raw = policy_file.read(MAX_FILE_BYTES + 1)
        if len(raw) > MAX_FILE_BYTES:
            return None
        data = json.loads(raw)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        logging.getLogger(__name__).warning(
            "Read approval policy failed (%s)", type(exc).__name__
        )
        return None


def chat_digests(path):
    """Existing owner-selected runs that always require a fresh chat decision."""
    data = _read_private(path)
    digests = data.get("digests") if data is not None else None
    if not isinstance(digests, list) or any(
        not isinstance(entry, str) or not re.fullmatch(r"[0-9a-f]{64}", entry)
        for entry in digests
    ):
        raise ValueError("chat approval policy is unreadable or invalid")
    return frozenset(digests)
