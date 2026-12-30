# -*- coding: utf-8 -*-
# Copyright (c) 2026 Constantine Mureev
# MIT License (see LICENSE)
"""Action plugin for mureev.confirmed.confirm: fresh connection, checks, then keep the change."""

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
        """Run one check on the host. Returns (ok, detail)."""
        if check in ("ssh", "ping"):
            return True, "fresh connection works"
        if check.startswith("service:"):
            name = check.split(":", 1)[1]
            cmd = (
                "systemctl is-active --quiet %s 2>/dev/null || service %s status >/dev/null 2>&1"
                % (_q(name), _q(name))
            )
            r = self._module(
                "ansible.builtin.command",
                {"_raw_params": cmd, "_uses_shell": True},
                task_vars,
            )
            return r.get("rc") == 0, "service %s %s" % (
                name,
                "active" if r.get("rc") == 0 else "not active",
            )
        if check.startswith("port:"):
            port = check.split(":", 1)[1]
            r = self._module(
                "ansible.builtin.wait_for",
                {"port": int(port), "host": "127.0.0.1", "timeout": 5},
                task_vars,
            )
            return not r.get("failed"), "port %s %s" % (
                port,
                "open" if not r.get("failed") else "closed",
            )
        if check.startswith("url:"):
            url = check.split(":", 1)[1]
            r = self._module(
                "ansible.builtin.uri",
                {"url": url, "timeout": 10, "status_code": list(range(200, 300))},
                task_vars,
            )
            return not r.get("failed"), "url %s -> %s" % (
                url,
                r.get("status", r.get("msg", "?")),
            )
        r = self._module(
            "ansible.builtin.command",
            {"_raw_params": check, "_uses_shell": True},
            task_vars,
        )
        return r.get("rc") == 0, "command exited %s" % r.get("rc", r.get("msg", "?"))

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

        st = self._module("mureev.confirmed.status", {"state_dir": sd}, task_vars)
        if st.get("state") != "armed":
            last = st.get("last", "")
            if want and last.startswith("confirmed ") and (" %s " % want) in last + " ":
                if args.get("require_observer"):
                    result.update(
                        failed=True,
                        confirmed=False,
                        state="confirmed",
                        id=want,
                        msg="host already confirmed without a fresh observer result",
                    )
                    return result
                result.update(
                    changed=False,
                    state="confirmed",
                    id=want,
                    last=last,
                    msg="already confirmed",
                )
                return result
            result.update(
                failed=True,
                state=st.get("state"),
                last=last,
                msg="nothing is armed on this host to confirm"
                + (" (last: %s)" % last if last else ""),
            )
            return result
        if want and st.get("id") != want:
            result.update(
                failed=True, msg="the armed change is %s, not %s" % (st.get("id"), want)
            )
            return result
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
        if ping.get("failed") or ping.get("unreachable"):
            result.update(
                failed=True,
                confirmed=False,
                deadline_iso=deadline,
                msg="NOT CONFIRMED: the host did not answer over a fresh connection (%s). "
                "It will undo change %s at %s."
                % (ping.get("msg", ""), st.get("id"), deadline),
            )
            return result

        results, failed = [], []
        for c in checks:
            try:
                ok, detail = self._check(str(c), task_vars)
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
            results.append({"check": c, "ok": ok, "detail": detail})
            if not ok:
                failed.append(c)
        result["checks"] = results

        if not failed and args.get("require_observer"):
            from ansible_collections.mureev.confirmed.plugins.module_utils import (
                observer,
            )

            try:
                endpoint, scope = json.loads(os.environ["ASM_OBSERVATION"])
                ok = (
                    scope["plan"]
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
                r = self._module(
                    "mureev.confirmed.revert",
                    {
                        "id": st.get("id"),
                        "why": "check failed: %s" % failed[0],
                        "state_dir": sd,
                    },
                    task_vars,
                )
                reverted = r.get("state") == "reverted"
                if args.get("require_observer"):
                    reverted = bool(
                        reverted
                        and want
                        and r.get("id") == want
                        and not r.get("failed")
                        and not r.get("unreachable")
                        and not r.get("skipped")
                        and not r.get("confirmed")
                        and r.get("reverted", True) is True
                    )
                    if reverted:
                        result["id"] = want
                if reverted:
                    outcome = "reverted now"
                elif r.get("state") == "revert-failed":
                    outcome = "needs a restore retry, snapshot retained"
                else:
                    outcome = "rollback outcome could not be verified (%s)" % r.get(
                        "msg", ""
                    )
                result.update(
                    failed=True,
                    confirmed=False,
                    reverted=reverted,
                    state=r.get("state"),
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
            "mureev.confirmed.confirm", {"id": st.get("id"), "state_dir": sd}, task_vars
        )
        if (
            args.get("require_observer")
            and r.get("state") == "confirmed"
            and (
                r.get("failed")
                or r.get("unreachable")
                or r.get("skipped")
                or r.get("reverted")
                or r.get("confirmed", True) is not True
                or not want
                or r.get("id") != want
            )
        ):
            result.update(
                failed=True,
                confirmed=False,
                state="confirmed",
                msg="host reported confirmation without a matching receipt",
            )
            return result
        if r.get("failed") or r.get("state") != "confirmed":
            result.update(
                failed=True,
                confirmed=False,
                msg="NOT CONFIRMED: %s"
                % (r.get("msg") or "the host did not confirm the armed job"),
            )
            return result
        result.update(
            changed=True,
            confirmed=True,
            state="confirmed",
            id=st.get("id"),
            last=r.get("last"),
            msg="confirmed %s: %s"
            % (st.get("id"), "; ".join(x["detail"] for x in results)),
        )
        return result


def _q(s):
    import shlex

    return shlex.quote(s)
