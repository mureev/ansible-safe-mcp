"""One approval on a dedicated stdio connection. Never issue a transferable grant."""

from contextlib import contextmanager
import hashlib
import json
import logging
from pathlib import Path
import re
import socket
import tempfile
import threading
import time


def duration(value, chat, endpoint):
    if value is None:
        return None
    if not (
        chat
        and endpoint
        and endpoint.startswith("/")
        and re.fullmatch("[1-9][0-9]{0,3}", value)
        and 30 <= int(value) <= 3600
    ):
        raise ValueError(
            "ASM_TASK_SECONDS requires 30..3600, chat and an absolute observer socket"
        )
    return int(value)


def claim(directory, outcome):
    # Exclusive creation arbitrates between all updated clients, including after restart.
    try:
        with (Path(directory) / "task-decision").open("x") as stream:
            stream.write(outcome)
        return True
    except FileExistsError:
        return False


class Window:
    def __init__(self, seconds, approved, closed):
        wall, tick = approved
        self.expires = int(wall + seconds)
        self.stop = tick + seconds
        self.closed = closed

    def live(self):
        return (
            not self.closed.is_set()
            and time.time() < self.expires
            and time.monotonic() < self.stop
        )

    def available(self, directory):
        return self.live() and not (Path(directory) / "task-decision").exists()

    @contextmanager
    def gate(self, directory, scope, *, writer_window=None):
        """One short-lived socket. A detached verifier must return here after external proof."""
        with (
            tempfile.TemporaryDirectory(dir="/tmp") as tmp,
            socket.socket(socket.AF_UNIX) as listener,
        ):
            address = tmp + "/decision"
            listener.bind(address)
            listener.listen(1)
            listener.settimeout(0.1)
            done = threading.Event()

            def serve():
                reserve = writer_window
                try:
                    while not done.is_set() and self.available(directory):
                        try:
                            conn, _ = listener.accept()
                        except TimeoutError:
                            continue
                        with conn:
                            if reserve is not None:
                                # The first command runs after arm. Budget even a full
                                # device interval from here, independent of clock offset.
                                if (
                                    not done.is_set()
                                    and self.available(directory)
                                    and time.monotonic() + reserve < self.stop
                                    and time.time() + reserve < self.expires
                                ):
                                    conn.sendall(b"Y")
                                    reserve = 0
                                    continue
                                return
                            until = time.monotonic() + 1
                            line = b""
                            while len(line) <= 4096:
                                conn.settimeout(max(0, until - time.monotonic()))
                                chunk = conn.recv(4097 - len(line))
                                if not chunk:
                                    break
                                line += chunk
                            if len(line) > 4096 or not line.endswith(b"\n"):
                                return
                            packet = json.loads(line)
                            if (
                                isinstance(packet, dict)
                                and packet.get("protocol") == 1
                                and packet.get("phase") == "verify"
                                and packet.get("scope") == scope
                                and not done.is_set()
                                and self.live()
                                and claim(directory, "dispatch")
                                and self.live()
                            ):
                                conn.sendall(
                                    b"PASS "
                                    + hashlib.sha256(line).hexdigest().encode()
                                    + b"\n"
                                )
                        return
                except (ValueError, OSError) as exc:
                    logging.getLogger(__name__).warning(
                        "Task decision refused (%s)", type(exc).__name__
                    )

            worker = threading.Thread(target=serve, daemon=True)
            worker.start()
            try:
                yield address
            finally:
                done.set()
                worker.join()


class Session:
    """One trusted client process, one conversation, one host and one clock."""

    def __init__(self, seconds):
        self.seconds = seconds
        self.closed = threading.Event()
        self.lock = threading.Lock()
        self.window = None
        self.scope = None
        self.busy = False
        self.current = None

    def begin(self, thread, project, host, inventory, attempt, approve):
        scope = (thread, project, host, json.dumps(inventory, sort_keys=True))
        with self.lock:
            if not isinstance(thread, str) or not thread or self.closed.is_set():
                raise ValueError("missing conversation or closed session")
            if self.busy or (self.scope and self.scope != scope):
                raise ValueError(
                    "busy session or different conversation, project or destination"
                )
            if self.window and not self.window.live():
                raise ValueError("session expired")
            try:
                (Path(attempt) / "task-requested").mkdir()
            except FileExistsError as exc:
                raise ValueError("plan attempt already requested") from exc
            self.busy = True
            self.scope = scope
        if not self.window:
            try:
                self.window = Window(self.seconds, approve(), self.closed)
            finally:
                if not self.window:
                    self.closed.set()
        if not self.window.live():
            raise ValueError("session expired or disconnected")
        return self.window

    def finish(self, settled):
        with self.lock:
            if not settled:
                self.closed.set()
            self.current = None
            self.busy = False

    def revoke(self, thread):
        with self.lock:
            if not self.scope or self.scope[0] != thread or self.closed.is_set():
                raise ValueError("no open session for this conversation")
            self.closed.set()
            return self.current
