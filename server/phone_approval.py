"""Private queue shared by the desktop MCP processes and the phone approval service."""
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import re
import secrets
import sqlite3
import os
import stat
import time
from urllib.parse import urlsplit


REQUEST_TTL = 300
IDENTIFIER = r'[A-Za-z0-9_-]{43}'
REVIEW_ID = r'[a-f0-9]{64}'


def https_origin(origin):
    url = urlsplit(origin)
    host = url.hostname or ''
    label = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
    port = url.port
    authority = host + (f':{port}' if port is not None and port != 443 else '')
    if (origin != f'https://{authority}' or len(host) > 253 or not re.fullmatch(rf'{label}(?:\.{label})*', host)
            or not re.search(r'[a-z]', host.split('.')[-1]) or port == 0):
        raise ValueError('origin must be an HTTPS DNS origin, without a path or default port')
    return host, authority


def review_id(version, params, window):
    """The staged version already binds playbook, inventory, targets, tags and rollback options."""
    identity = json.dumps(['phone-apply-v1', version, params, window], sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(identity.encode()).hexdigest()


class Store:
    def __init__(self, path):
        self.path = Path(path).expanduser().absolute()
        self.db = self.path / 'approvals.sqlite3'
        self._private(self.path, stat.S_ISDIR)
        self._private(self.db, stat.S_ISREG)
        with self.connect() as db:
            self.origin = db.execute('SELECT origin FROM settings').fetchone()[0]
        self.rp_id, self.authority = https_origin(self.origin)

    @staticmethod
    def _private(path, kind):
        info = path.lstat()
        if path.resolve() != path or not kind(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError(f'{path} must be a private, owner-controlled path without symlinks')

    @classmethod
    def initialize(cls, path, origin):
        https_origin(origin)
        path = Path(path).expanduser().absolute()
        path.mkdir(mode=0o700)
        cls._private(path, stat.S_ISDIR)
        database = path / 'approvals.sqlite3'
        os.close(os.open(database, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        db = sqlite3.connect(database)
        try:
            db.executescript('''
                CREATE TABLE settings (origin TEXT NOT NULL);
                CREATE TABLE eligible (id TEXT PRIMARY KEY, summary TEXT NOT NULL);
                CREATE TABLE credential (slot INTEGER PRIMARY KEY CHECK(slot = 1), id BLOB NOT NULL,
                                         public_key BLOB NOT NULL, sign_count INTEGER NOT NULL);
                CREATE TABLE request (id TEXT PRIMARY KEY, review TEXT NOT NULL, display TEXT NOT NULL, expires REAL NOT NULL,
                                      decision TEXT, challenge BLOB, choice TEXT);
            ''')
            db.execute('INSERT INTO settings VALUES (?)', (origin,))
            db.commit()
        finally:
            db.close()
        return cls(path)

    @contextmanager
    def connect(self):
        db = sqlite3.connect(f'{self.db.as_uri()}?mode=rw', uri=True)
        try:
            with db:
                yield db
        finally:
            db.close()

    def allow(self, review, summary):
        if not re.fullmatch(REVIEW_ID, review) or not summary.strip() or len(summary) > 2000:
            raise ValueError('a 64-character review ID and a short owner-written summary are required')
        with self.connect() as db:
            db.execute('INSERT INTO eligible VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET summary=excluded.summary',
                       (review, summary.strip()))

    def allowed(self, review):
        with self.connect() as db:
            return db.execute('SELECT 1 FROM eligible WHERE id = ?', (review,)).fetchone() is not None

    def disallow(self, review):
        with self.connect() as db:
            db.execute('DELETE FROM eligible WHERE id = ?', (review,))
            db.execute('DELETE FROM request WHERE review = ?', (review,))

    def publish(self, review, display, ttl=REQUEST_TTL):
        """Return None for operations outside the owner's exact allowlist."""
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            allowed = db.execute('SELECT summary FROM eligible WHERE id = ?', (review,)).fetchone()
            if allowed is None:
                return None
            if not db.execute('SELECT 1 FROM credential').fetchone():
                raise ValueError('no phone passkey is enrolled')
            now = time.time()
            db.execute('DELETE FROM request WHERE expires <= ?', (now,))
            identifier = secrets.token_urlsafe(32)
            display = {**display, 'summary': allowed[0]}
            db.execute('INSERT INTO request(id, review, display, expires) VALUES (?, ?, ?, ?)',
                       (identifier, review, json.dumps(display), now + ttl))
        return identifier

    def pending(self, identifier):
        with self.connect() as db:
            row = db.execute('SELECT display FROM request WHERE id = ? AND decision IS NULL AND expires > ?',
                             (identifier, time.time())).fetchone()
        return json.loads(row[0]) if row else None

    def claim(self, identifier):
        """A result can be consumed only once, by the MCP worker with this request ID."""
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT decision, expires FROM request WHERE id = ?', (identifier,)).fetchone()
            if row is None:
                return 'expired'
            decision = row[0] if row[1] > time.time() else 'expired'
            if decision:
                db.execute('DELETE FROM request WHERE id = ?', (identifier,))
        return decision

    def drop(self, identifier):
        with self.connect() as db:
            db.execute('DELETE FROM request WHERE id = ?', (identifier,))

    def challenge(self, identifier, choice):
        value = secrets.token_bytes(32)
        with self.connect() as db:
            count = db.execute('UPDATE request SET challenge = ?, choice = ? '
                               'WHERE id = ? AND decision IS NULL AND expires > ?',
                               (value, choice, identifier, time.time())).rowcount
        return value if count == 1 else None

    def decide(self, identifier, choice, verify):
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            request = db.execute('SELECT challenge FROM request WHERE id = ? AND choice = ? '
                                 'AND decision IS NULL AND expires > ?',
                                 (identifier, choice, time.time())).fetchone()
            credential = self.credential(db)
            if not request or not request[0] or not credential:
                return False
            counter = verify(request[0], credential)
            if counter is None or db.execute('UPDATE request SET decision = ?, challenge = NULL, choice = NULL '
                                             'WHERE id = ? AND expires > ?',
                                             (choice, identifier, time.time())).rowcount != 1:
                return False
            db.execute('UPDATE credential SET sign_count = ? WHERE slot = 1', (counter,))
        return True

    @staticmethod
    def credential(db):
        return db.execute('SELECT id, public_key, sign_count FROM credential WHERE slot = 1').fetchone()

    def enroll(self, credential_id, public_key, sign_count):
        with self.connect() as db:
            return db.execute('INSERT OR IGNORE INTO credential VALUES (1, ?, ?, ?)',
                              (credential_id, public_key, sign_count)).rowcount == 1
