"""Short-lived owner grants for exact, previously reviewed Linux operations."""
import hashlib
import hmac
import json
import os
import re
import stat
import time


MAX_LIFETIME = 24 * 60 * 60
MAX_FILE_BYTES = 8192


def digest(project, rel, version, host, inventory_record):
    scope = ['local-check-grant-v1', os.path.realpath(project), rel, version, host, inventory_record]
    body = json.dumps(scope, sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(body.encode()).hexdigest()


def apply_review_id(version, params, window):
    # Keep the original format so existing owner grants and chat policy entries still match.
    scope = ['phone-apply-v1', version, params, window]
    body = json.dumps(scope, sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(body.encode()).hexdigest()


def apply_digest(project, review_id):
    return hashlib.sha256(json.dumps(
        ['local-apply-grant-v1', os.path.realpath(project), review_id],
        separators=(',', ':')).encode()).hexdigest()


def _read_private(path):
    """Owner policy files live in the controller's install directory, outside the project."""
    try:
        directory = os.stat(os.path.dirname(path), follow_symlinks=False)
        if not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.getuid() or directory.st_mode & 0o077:
            return None
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as grant_file:
            file = os.fstat(grant_file.fileno())
            if not stat.S_ISREG(file.st_mode) or file.st_uid != os.getuid() or file.st_mode & 0o077:
                return None
            raw = grant_file.read(MAX_FILE_BYTES + 1)
        if len(raw) > MAX_FILE_BYTES:
            return None
        data = json.loads(raw)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError, TypeError, RecursionError):
        return None


def chat_digests(path):
    """Read an opted-in policy. An empty list deliberately selects no operations."""
    data = _read_private(path)
    digests = data.get('digests') if data is not None else None
    if not isinstance(digests, list) or any(
            not isinstance(entry, str) or not re.fullmatch(r'[0-9a-f]{64}', entry) for entry in digests):
        raise ValueError('chat approval policy is missing, unreadable or invalid')
    return frozenset(digests)


def permits(path, fingerprint):
    grant = _read_private(path)
    if grant is None:
        return False
    try:
        digests = grant.get('digests', [grant.get('digest')])
        if not isinstance(digests, list) or not digests or any(type(entry) is not str for entry in digests):
            return False
        now = time.time()
        issued, expires = grant['issued'], grant['expires']
        return (type(issued) is int and type(expires) is int and issued <= now < expires
                and expires - issued <= MAX_LIFETIME
                and any(hmac.compare_digest(entry, fingerprint) for entry in digests))
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        return False
