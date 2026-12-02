"""Short-lived owner grants for exact, previously reviewed Linux operations."""
import hashlib
import hmac
import json
import os
import stat
import time


MAX_LIFETIME = 24 * 60 * 60
MAX_FILE_BYTES = 8192


def digest(project, rel, version, host, inventory_record):
    scope = ['local-check-grant-v1', os.path.realpath(project), rel, version, host, inventory_record]
    body = json.dumps(scope, sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(body.encode()).hexdigest()


def apply_digest(project, review_id):
    return hashlib.sha256(json.dumps(
        ['local-apply-grant-v1', os.path.realpath(project), review_id],
        separators=(',', ':')).encode()).hexdigest()


def permits(path, fingerprint):
    """The grant file lives in the controller's installation directory, outside the project."""
    try:
        directory = os.stat(os.path.dirname(path), follow_symlinks=False)
        if not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.getuid() or directory.st_mode & 0o077:
            return False
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as grant_file:
            file = os.fstat(grant_file.fileno())
            if not stat.S_ISREG(file.st_mode) or file.st_uid != os.getuid() or file.st_mode & 0o077:
                return False
            raw = grant_file.read(MAX_FILE_BYTES + 1)
        if len(raw) > MAX_FILE_BYTES:
            return False
        grant = json.loads(raw)
        digests = grant.get('digests', [grant.get('digest')]) if isinstance(grant, dict) else None
        if not isinstance(digests, list) or not digests or any(type(entry) is not str for entry in digests):
            return False
        now = time.time()
        issued, expires = grant['issued'], grant['expires']
        return (type(issued) is int and type(expires) is int and issued <= now < expires
                and expires - issued <= MAX_LIFETIME
                and any(hmac.compare_digest(entry, fingerprint) for entry in digests))
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        return False
