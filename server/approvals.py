"""Chat authorization lifetime, scope and cancellation for one connection."""

import hashlib
import os
import re
import threading
import time

from chat_approval import approval_stop, hour_message
import redact
import task_window


class ToolError(Exception):
    pass


def access_scope(hosts, inventory):
    if (
        not isinstance(hosts, list)
        or not hosts
        or not all(
            isinstance(h, str)
            and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}", h)
            and h in inventory
            and inventory[h].get("asm_kind") != "jump"
            for h in hosts
        )
        or len(set(hosts)) != len(hosts)
    ):
        raise ToolError("list distinct registered device names for access changes")
    return tuple(sorted(hosts))


def access_message(project, hosts):
    if not project or not project.isprintable():
        raise ToolError("cannot display the project safely")
    message = (
        f"Ansible Safe · Project {project} · This chat only\n"
        f"Only these devices: {', '.join(hosts)}\n"
        "Allow admin playbooks, commands and checks, including access changes and public file transfers.\n"
        "New host keys and mandatory decisions stay separate. Say “Revoke access” to stop new runs."
    )
    if len(message) > 800 or redact.redact(message) != message:
        raise ToolError("cannot display the full access scope safely")
    return message


class ChatHour:
    """One explicit, non-transferable decision on this stdio connection."""

    def __init__(self):
        self.lock = threading.Lock()
        self.thread = None
        self.window = None
        self.closed = threading.Event()
        self.stopped = False

    def stop(self, thread=None):
        with self.lock:
            if thread is not None and thread != self.thread:
                raise ToolError("wrong conversation")
            self.stopped = self.stopped or thread is None
            self.closed.set()

    def authorize(self, cfg, hosts=()):
        thread = getattr(cfg, "thread", None)
        chat = getattr(cfg, "ask_in_chat", None)
        if not isinstance(thread, str) or not thread or not chat:
            raise ToolError("a trusted chat connection and thread ID are required")
        scope = chat_scope(cfg)
        with self.lock:
            if self.stopped or self.thread not in (None, thread):
                raise ToolError("wrong conversation or disconnected")
            if self.thread and not self.closed.is_set():
                if self.window is None:
                    raise ToolError("a session decision is pending")
                if self.window.live():
                    require_hour(cfg, self.window)
                    if self.window.access_hosts != hosts:
                        raise ToolError("revoke the current hour before changing scope")
                    return self.window
            self.thread = thread
            self.closed = closed = threading.Event()
            self.window = None
        try:
            project = os.path.basename(cfg.project)
            if hosts:
                decision = chat(
                    access_message(project, hosts), session=True, access=True
                )
            else:
                decision = chat(hour_message(project), session=True)
            if decision != "approved":
                raise ToolError(approval_stop("chat approval " + decision))
            check_request(cfg)
            window = task_window.Window(3600, cfg.chat_request.approved_at, closed)
            window.scope = scope
            window.access_hosts = hosts
            with self.lock:
                require_hour(cfg, window)
                # Retire this authorize request under the same lock used by cancel.
                # After this decision the caller must revoke to stop new dispatch.
                if cfg.finish_chat() != "approved":
                    raise ToolError("chat authorization cancelled")
                self.window = window
            return window
        except Exception:
            closed.set()
            raise

    def status(self, cfg):
        with self.lock:
            if not self.window or not self.window.live():
                return "enabled, inactive"
            if self.thread != getattr(cfg, "thread", None):
                return "unavailable for this conversation"
            try:
                require_hour(cfg, self.window)
            except (OSError, ToolError):
                return "scope unavailable or changed. Revoke and review"
            until = time.strftime("until %H:%M:%SZ", time.gmtime(self.window.expires))
            if self.window.access_hosts:
                return (
                    f"access changes {until} on {', '.join(self.window.access_hosts)}"
                )
            return until

    def current(self, cfg):
        with self.lock:
            if self.stopped:
                raise ToolError("chat disconnected")
            if self.thread is None:
                return None
            if self.thread != getattr(cfg, "thread", None) or not self.window:
                raise ToolError("no active authorization for this conversation")
            require_hour(cfg, self.window)
            return self.window


def chat_scope(cfg):
    project = os.path.realpath(getattr(cfg, "source_project", cfg.project))

    def digest(path):
        with open(path, "rb") as stream:
            return hashlib.sha256(stream.read()).digest()

    inventory = digest(os.path.join(project, "inventory", "hosts.yml"))
    if inventory != digest(cfg.inventory):
        raise ToolError("inventory changed during staging")
    pins = digest(cfg.known_hosts)
    if getattr(cfg, "route", None) and pins != digest(cfg.frozen_hosts):
        raise ToolError("host keys changed during staging")
    return project, inventory, pins


def require_hour(cfg, window):
    if window and (window.scope != chat_scope(cfg) or not window.live()):
        raise ToolError("chat session expired, revoked or inventory changed")


def chat_window(cfg, targets=()):
    hour = getattr(cfg, "chat_hour", None)
    window = hour.current(cfg) if hour else None
    if window and window.access_hosts:
        required = set(targets)
        if route := getattr(cfg, "route", None):
            required.update((route.source, route.target))
        if required.difference(window.access_hosts):
            raise ToolError("outside the authorized access devices")
    return window


def check_request(cfg):
    cancelled = getattr(cfg, "request_cancelled", None)
    if cancelled is not None and cancelled():
        raise ToolError("the tool call was cancelled before dispatch")


def fresh_requested(cfg, tags, hour, fresh=False):
    """Require a card for file routes, explicit requests and sensitive chat hour tags."""
    if not isinstance(fresh, bool):
        raise ToolError("fresh must be boolean")
    selected = tags[1].casefold().split(",") if tags[:1] == ["--tags"] else ()
    if fresh or (getattr(cfg, "chat_hour", None) and "never" in selected):
        return True
    if hour and hour.access_hosts:
        return False
    return bool(
        getattr(cfg, "route", None)
        or (getattr(cfg, "chat_hour", None) and "t2" in selected)
    )
