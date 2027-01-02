"""Chat authorization lifetime, scope and cancellation for one connection."""

import hashlib
import os
import threading
import time

from chat_approval import approval_stop, hour_message
import task_window


class ToolError(Exception):
    pass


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

    def authorize(self, cfg):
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
                    return self.window
            self.thread = thread
            self.closed = closed = threading.Event()
            self.window = None
        try:
            message = hour_message(os.path.basename(cfg.project))
            decision = chat(message, session=True)
            if decision != "approved":
                raise ToolError(approval_stop("chat approval " + decision))
            check_request(cfg)
            window = task_window.Window(3600, cfg.chat_request.approved_at, closed)
            window.scope = scope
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
            return time.strftime("until %H:%M:%SZ", time.gmtime(self.window.expires))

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
    return project, inventory, digest(cfg.known_hosts)


def require_hour(cfg, window):
    if window and (window.scope != chat_scope(cfg) or not window.live()):
        raise ToolError("chat session expired, revoked or inventory changed")


def chat_window(cfg):
    hour = getattr(cfg, "chat_hour", None)
    return hour.current(cfg) if hour else None


def check_request(cfg):
    cancelled = getattr(cfg, "request_cancelled", None)
    if cancelled is not None and cancelled():
        raise ToolError("the tool call was cancelled before dispatch")


def fresh_requested(cfg, tags, fresh=False):
    """Require a card for file routes, explicit requests and sensitive chat hour tags."""
    if not isinstance(fresh, bool):
        raise ToolError("fresh must be boolean")
    if fresh or getattr(cfg, "route", None):
        return True
    if getattr(cfg, "chat_hour", None) and tags[:1] == ["--tags"]:
        return bool({"t2", "never"}.intersection(tags[1].casefold().split(",")))
    return False
