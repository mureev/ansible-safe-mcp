# -*- coding: utf-8 -*-
# Copyright (c) 2026 Constantine Mureev
# MIT License (see LICENSE)
"""Action plugin for rollbacktimer.guard.confirm: fresh connection, checks, then keep the change."""

from __future__ import annotations

import json
import logging
import os
import re

from ansible.errors import AnsibleConnectionFailure, AnsibleError
from ansible.plugins.action import ActionBase

DEFAULT_DIR = "/var/lib/ansible-confirmed"


class ActionModule(ActionBase):
    TRANSFERS_FILES = False
    _VALID_ARGS = frozenset(
        (
            "id",
            "checks",
            "revert_on_failure",
            "fresh_connection",
            "state_dir",
            "require_observer",
        )
    )

    def _module(self, name, args, task_vars):
        return self._execute_module(
            module_name=name, module_args=args, task_vars=task_vars
        )

    def _check(self, check, task_vars):
        """Keep arguments and device diagnostics out of receipts and guard history."""
        if check in ("ssh", "ping"):
            return True
        if check.startswith("port:"):
            port = check.split(":", 1)[1]
            if not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
                return False
            r = self._module(
                "ansible.builtin.wait_for",
                {"port": int(port), "host": "127.0.0.1", "timeout": 5},
                task_vars,
            )
            return (
                _success(r)
                and r.get("state") == "started"
                and isinstance(r.get("port"), int)
                and not isinstance(r["port"], bool)
                and r["port"] == int(port)
            )
        if check.startswith("url:"):
            r = self._module(
                "ansible.builtin.uri",
                {"url": check[4:], "timeout": 10, "status_code": list(range(200, 300))},
                task_vars,
            )
            return _success(r) and r.get("status") in range(200, 300)
        if check.startswith("service:"):
            name = check.split(":", 1)[1]
            check = (
                "systemctl is-active --quiet %s 2>/dev/null || service %s status >/dev/null 2>&1"
                % (_q(name), _q(name))
            )
        r = self._module(
            "ansible.builtin.command",
            {"_raw_params": check, "_uses_shell": True},
            task_vars,
        )
        return _success(r) and r.get("rc") == 0

    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        del tmp
        args = dict(self._task.args)
        sd = args.get("state_dir") or DEFAULT_DIR
        checks = args.get("checks") or ["ssh"]
        if isinstance(checks, str):
            checks = [checks]
        want = args.get("id") or ""
        if self._task.check_mode:
            result.update(
                changed=False, skipped=True, msg="check mode: nothing confirmed"
            )
            return result

        st = self._module("rollbacktimer.guard.status", {"state_dir": sd}, task_vars)
        if not _success(st):
            return dict(
                result, failed=True, confirmed=False, msg="guard status unavailable"
            )
        if st.get("state") != "armed":
            if (
                want
                and st.get("state") in ("idle", "confirmed")
                and st.get("id", want) == want
                and _matches_history(st.get("last"), "confirmed", want)
            ):
                if args.get("require_observer"):
                    result.update(
                        failed=True,
                        confirmed=False,
                        state="confirmed",
                        id=want,
                        msg="host already confirmed without a fresh observer result",
                    )
                    return result
                return dict(
                    result,
                    changed=False,
                    confirmed=True,
                    state="confirmed",
                    id=want,
                    msg="already confirmed",
                )
            return dict(
                result,
                failed=True,
                confirmed=False,
                msg="nothing is armed on this host to confirm",
            )
        if not st.get("id"):
            return dict(
                result, failed=True, confirmed=False, msg="missing armed change ID"
            )
        if want and st.get("id") != want:
            result.update(
                failed=True, msg="the armed change is %s, not %s" % (st.get("id"), want)
            )
            return result
        want = st["id"]
        deadline = st.get("deadline_iso", "its deadline")

        if args.get("fresh_connection", True):
            try:
                self._connection.reset()
            except Exception as e:
                logging.getLogger(__name__).warning(
                    "confirm: reset failed: %s" % type(e).__name__
                )
                result.update(
                    failed=True,
                    confirmed=False,
                    deadline_iso=deadline,
                    msg="NOT CONFIRMED: the SSH connection could not be reset. "
                    "The host will undo change %s at %s." % (st.get("id"), deadline),
                )
                return result
        try:
            ping = self._module("ansible.builtin.ping", {}, task_vars)
        except (AnsibleConnectionFailure, AnsibleError) as e:
            logging.getLogger(__name__).warning(
                "confirm: fresh connection failed: %s" % type(e).__name__
            )
            result.update(
                failed=True,
                confirmed=False,
                deadline_iso=deadline,
                msg="NOT CONFIRMED: a fresh connection to the host failed (%s). "
                "The host will undo change %s at %s."
                % (type(e).__name__, st.get("id"), deadline),
            )
            return result
        if not _success(ping) or ping.get("ping") != "pong":
            return dict(
                result,
                failed=True,
                confirmed=False,
                deadline_iso=deadline,
                msg="NOT CONFIRMED: the host did not answer over a fresh connection.",
            )

        results, failed = [], []
        for index, c in enumerate(checks, 1):
            label = "probe %d" % index
            try:
                ok = self._check(str(c), task_vars)
                detail = "passed" if ok else "failed"
            except (AnsibleConnectionFailure, AnsibleError) as e:
                logging.getLogger(__name__).warning(
                    "confirm: check failed: %s" % type(e).__name__
                )
                # Only report a fixed category. Connection errors can carry commands.
                category = (
                    "timeout"
                    if re.search(r"\b(timeouts?|timed out)\b", str(e), re.I)
                    else "error"
                )
                ok, detail = False, "%s: %s" % (category, type(e).__name__)
            results.append({"check": label, "ok": ok, "detail": detail})
            if not ok:
                failed.append(label)
        result["checks"] = results

        if not failed and args.get("require_observer"):
            from ansible_collections.rollbacktimer.guard.plugins.module_utils import (
                observer,
            )

            try:
                endpoint, scope = json.loads(os.environ["ASM_OBSERVATION"])
                ok = (
                    bool(args.get("id"))
                    and scope["plan"]
                    and scope["job"] == want
                    and scope["host"] == task_vars["inventory_hostname"]
                    and observer.request(endpoint, scope, "verify")
                )
            except (KeyError, TypeError, ValueError) as exc:
                logging.getLogger(__name__).warning(
                    "confirm: observer configuration failed: %s" % type(exc).__name__
                )
                ok = False
            results.append(
                {
                    "check": "independent observer",
                    "ok": ok,
                    "detail": "passed" if ok else "refused",
                }
            )
            if ok:
                result["observer_plan"] = scope["plan"]
            else:
                failed.append("independent observer")

        if failed:
            if args.get("revert_on_failure", True):
                reason = "check failed: %s" % failed[0]
                try:
                    r = self._module(
                        "rollbacktimer.guard.revert",
                        {
                            "id": st.get("id"),
                            "why": reason,
                            "state_dir": sd,
                        },
                        task_vars,
                    )
                except AnsibleError as exc:
                    logging.getLogger(__name__).warning(
                        "Automatic revert failed (%s)", type(exc).__name__
                    )
                    r = {}
                reverted = (
                    r.get("state") == "reverted"
                    and r.get("id") == want
                    and _success(r)
                    and r.get("changed") is True
                    and (
                        "last" not in r
                        or _matches_history(r["last"], "reverted", want, reason)
                    )
                    and not r.get("confirmed")
                    and r.get("reverted", True) is True
                )
                state = "unknown"
                if reverted:
                    state = "reverted"
                    result["id"] = want
                    outcome = "reverted now"
                elif r.get("id") == want and r.get("state") == "revert-failed":
                    result["id"] = want
                    state = "revert-failed"
                    outcome = "needs a restore retry, snapshot retained"
                else:
                    outcome = "rollback outcome could not be verified"
                result.update(
                    failed=True,
                    confirmed=False,
                    reverted=reverted,
                    state=state,
                    msg="NOT CONFIRMED: check %s failed; change %s %s."
                    % (", ".join(failed), st.get("id"), outcome),
                )
            else:
                result.update(
                    failed=True,
                    confirmed=False,
                    deadline_iso=deadline,
                    msg="NOT CONFIRMED: check %s failed. The host will undo change %s at %s."
                    % (", ".join(failed), st.get("id"), deadline),
                )
            return result

        r = self._module(
            "rollbacktimer.guard.confirm",
            {"id": st.get("id"), "state_dir": sd},
            task_vars,
        )
        if (
            not _success(r)
            or r.get("state") != "confirmed"
            or r.get("changed") is not True
            or ("last" in r and not _matches_history(r["last"], "confirmed", want))
            or r.get("reverted")
            or r.get("confirmed", True) is not True
            or r.get("id") != want
        ):
            return dict(
                result,
                failed=True,
                confirmed=False,
                state="unknown",
                msg="NOT CONFIRMED: no matching confirmation receipt",
            )
        result.update(
            changed=True,
            confirmed=True,
            state="confirmed",
            id=st.get("id"),
            msg="confirmed %s: %s"
            % (st.get("id"), "; ".join(x["detail"] for x in results)),
        )
        return result


def _matches_history(last, state, job, reason=None):
    """Match the guard's one-line note, including the requested rollback reason."""
    if not isinstance(last, str):
        return False
    fields = last.rstrip(" ").split(" ", 2)
    suffix = job if reason is None else "%s (%s)" % (job, reason)
    return (
        len(fields) == 3
        and fields[0] == state
        and fields[2] == suffix
        and re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", fields[1]
        )
        is not None
    )


def _success(receipt):
    return not any(
        receipt.get(key) for key in ("failed", "unreachable", "skipped", "rc")
    )


def _q(s):
    import shlex

    return shlex.quote(s)
