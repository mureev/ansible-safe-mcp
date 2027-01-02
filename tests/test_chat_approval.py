"""Exercise MCP chat approvals over stdio with a scripted client and no SSH."""

import json
import os
from pathlib import Path
from queue import Queue
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

SERVER = Path(__file__).resolve().parents[1] / "server/ansible_safe_mcp.py"


class ChatApprovalTest(unittest.TestCase):
    def start(self, capability, version="2025-11-25", *, apply_fixture=False):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        folder = Path(temporary.name)
        self.state = folder / "state"
        entry = [__file__, "--apply-fixture"] if apply_fixture else [str(SERVER)]
        self.process = subprocess.Popen(
            [sys.executable, "-B", *entry],
            text=True,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env={
                **os.environ,
                "ASM_STATE": str(self.state),
                "ASM_PROJECT": str(folder / "project"),
            },
        )
        self.addCleanup(self.close)
        self.messages = Queue()
        self.reader = threading.Thread(target=self.read, daemon=True)
        self.reader.start()
        self.send(
            id=1,
            method="initialize",
            params={"protocolVersion": version, "capabilities": capability},
        )
        initialized = self.receive()["result"]
        self.assertEqual(initialized["protocolVersion"], version)
        self.instructions = initialized["instructions"]
        self.send(method="notifications/initialized")

    def read(self):
        for line in self.process.stdout:
            self.messages.put(json.loads(line))

    def close(self):
        if self.process.poll() is None:
            self.process.terminate()
        self.process.wait(timeout=5)
        self.reader.join(timeout=2)
        for stream in (self.process.stdin, self.process.stdout, self.process.stderr):
            stream.close()

    def send(self, **message):
        self.process.stdin.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
        self.process.stdin.flush()

    def receive(self):
        return self.messages.get(timeout=8)

    def probe(self, request_id):
        self.send(
            id=request_id,
            method="tools/call",
            params={"name": "approval_probe", "arguments": {"timeout_s": 5}},
        )
        return self.receive()

    def assert_outcome(self, result, tool_id, state):
        self.assertEqual(result["id"], tool_id)
        self.assertFalse(result["result"]["isError"])
        self.assertEqual(
            result["result"]["content"][0]["text"],
            f"Chat approval test: {state}. No hosts were contacted.",
        )

    def test_reuse_guidance_over_stdio(self):
        self.start({})
        self.send(id=2, method="tools/list")
        tools = {
            item["name"]: item["description"]
            for item in self.receive()["result"]["tools"]
        }
        self.assertIn("access hour covers both endpoints", tools["apply"])
        steps = [
            'playbook(action="list")',
            'playbook(action="read"',
            "Reuse",
            "playbook write",
            "Reserve hands",
        ]
        positions = [self.instructions.index(step) for step in steps]
        self.assertEqual(positions, sorted(positions))
        self.assertIn("Reuse matching playbooks with params", tools["playbook"])
        self.assertIn("without a matching playbook", tools["hands"])
        for text in (self.instructions, tools["apply"]):
            self.assertIn("scope and policy", text)
            self.assertIn("SSH alone", text)
        self.assertIn("planId as plan_id and jobId as plan_job_id", self.instructions)
        self.assertIn("before any retry", self.instructions)

    def test_fresh_only_change_skips_hour_prompt(self):
        with patch.dict(
            os.environ, ASM_CHAT_APPROVALS="1", ASM_CHAT_SESSION_SECONDS="3600"
        ):
            self.start({"elicitation": {"form": {}}}, apply_fixture=True)
        self.send(
            id=2,
            method="tools/call",
            params=dict(
                name="apply",
                arguments=dict(
                    playbook="playbooks/demo.yml", limit="fixture", fresh=True
                ),
                _meta={"threadId": "a"},
            ),
        )
        form = self.receive()
        self.assertIn("Run once", form["params"]["message"])
        decision = form["params"]["requestedSchema"]["properties"]["decision"]
        self.assertEqual(decision["title"], "Decision")
        self.assertEqual(decision["enum"], ["Decline", "Approve once"])
        self.send(id=form["id"], result={"action": "decline"})
        self.assertTrue(self.receive()["result"]["isError"])
        self.assertFalse(list((self.state / "jobs").iterdir()))

    def test_hour_and_single_use_replies_are_not_interchangeable(self):
        with patch.dict(
            os.environ, ASM_CHAT_APPROVALS="1", ASM_CHAT_SESSION_SECONDS="3600"
        ):
            self.start({"elicitation": {"form": {}}})
        for i, choice in enumerate(("Approve session", "Decline"), 2):
            self.send(
                id=i,
                method="tools/call",
                params=dict(
                    name="job",
                    arguments={"action": "authorize"},
                    _meta={"threadId": "a"},
                ),
            )
            form = self.receive()
            self.send(
                id=form["id"],
                result=dict(action="accept", content={"decision": choice}),
            )
            result = self.receive()["result"]
            self.assertTrue(result["isError"])
            self.assertNotIn("sessionExpires", result.get("structuredContent", {}))
        probe = self.probe(4)
        self.send(
            id=probe["id"],
            result=dict(action="accept", content={"decision": "Allow for 1 hour"}),
        )
        self.assert_outcome(self.receive(), 4, "invalid")

    def test_plan_guides_a_mixed_series_without_spare_cards(self):
        with patch.dict(
            os.environ,
            ASM_CHAT_APPROVALS="1",
            ASM_CHAT_SESSION_SECONDS="3600",
            ASM_TEST_DISPATCH="1",
        ):
            self.start({"elicitation": {"form": {}}}, apply_fixture=True)
        cards = []
        jobs = []
        request = 1

        def call(name, **args):
            nonlocal request
            request += 1
            self.send(
                id=request,
                method="tools/call",
                params=dict(name=name, arguments=args, _meta={"threadId": "a"}),
            )
            reply = self.receive()
            if reply.get("method") == "elicitation/create":
                choices = reply["params"]["requestedSchema"]["properties"]["decision"][
                    "enum"
                ]
                cards.append(choices[-1])
                self.send(
                    id=reply["id"],
                    result=dict(action="accept", content={"decision": choices[-1]}),
                )
                reply = self.receive()
            self.assertEqual(reply["id"], request)
            result = reply["result"]
            self.assertFalse(result["isError"], result)
            return result

        def run(play, expected, **options):
            args = dict(playbook=f"playbooks/{play}.yml", limit="fixture", **options)
            preview = call("plan", **args)
            self.assertIn(expected, preview["content"][0]["text"])
            plan = preview["structuredContent"]
            result = call(
                "apply", **args, plan_id=plan["planId"], plan_job_id=plan["jobId"]
            )
            jid = re.search(r"Job ([a-f0-9]+)", result["content"][0]["text"])[1]
            status = call("job", id=jid, wait_s=5)["structuredContent"]
            jobs.append(jid)
            self.assertEqual(status["planJobId"], plan["jobId"])
            self.assertEqual(status["outcomes"], {"fixture": "confirmed"})

        run("saved", "saved approval matches")
        self.assertEqual(cards, [])
        args = dict(playbook="playbooks/demo.yml", limit="fixture")
        self.assertIn("hour available", call("plan", **args)["content"][0]["text"])
        call("job", action="authorize")
        run("demo", "active chat hour")
        run("slow", "active chat hour")
        self.assertEqual(cards, ["Allow for 1 hour"])
        run("saved", "fresh chat approval required", tags=["t2"])
        self.assertEqual(cards, ["Allow for 1 hour", "Approve once"])
        call("job", action="revoke")
        args["playbook"] = "playbooks/saved.yml"
        self.assertIn(
            "stop and check status", call("plan", **args)["content"][0]["text"]
        )
        self.assertEqual(cards, ["Allow for 1 hour", "Approve once"])
        self.assertEqual((self.state / "dispatches").read_text().splitlines(), jobs)

    def test_access_hour(self):
        with patch.dict(
            os.environ,
            ASM_CHAT_APPROVALS="1",
            ASM_CHAT_SESSION_SECONDS="3600",
            ASM_TEST_DISPATCH="access",
        ):
            self.start({"elicitation": {"form": {}}}, apply_fixture=True)

        def call(name, thread="a", error=False, **args):
            self.send(
                id=2,
                method="tools/call",
                params=dict(name=name, arguments=args, _meta={"threadId": thread}),
            )
            reply = self.receive()
            if "result" not in reply:
                self.assertFalse(error, reply)
                return reply
            self.assertEqual(reply["result"]["isError"], bool(error), reply)
            if isinstance(error, str):
                self.assertIn(error, reply["result"]["content"][0]["text"])
            if name == "apply":
                return reply["result"]["content"][0]["text"]
            return reply["result"].get("structuredContent")

        hosts = ["fixture", "peer"]
        auth = dict(action="authorize_access", hosts=hosts)
        for names in ([], ["all"], ["unknown"], ["peer", "peer"]):
            call("job", action="authorize_access", hosts=names, error=True)

        def accept(names):
            form = call("job", action="authorize_access", hosts=names)
            self.assertIn(", ".join(names), form["params"]["message"])
            content = {"decision": "Allow access changes for 1 hour"}
            self.send(id=form["id"], result=dict(action="accept", content=content))
            grant = self.receive()["result"]["structuredContent"]
            self.assertEqual(
                (grant["sessionMode"], grant["sessionHosts"]), ("access", names)
            )
            return grant

        grant = accept(hosts)
        self.assertEqual(call("job", **auth), grant)
        call("job", action="authorize", error=True)
        call("job", thread="b", error=True, **auth)
        call("job", action="authorize_access", hosts=["peer"], error=True)
        outside = "outside the authorized access devices"
        call("look", hosts="fixture-mac", check="reviewed", error=outside)
        jobs = []
        for play, host in [
            ("demo", hosts[0]),
            ("demo", hosts[1]),
            ("files/send", hosts[1]),
            ("files/return", hosts[0]),
            ("slow", hosts[0]),
            ("saved", hosts[0]),
            ("slow", hosts[1]),
        ]:
            args = dict(
                limit=host,
                playbook=play + ".yml" if "/" in play else "playbooks/" + play + ".yml",
            )
            if "/" not in play:
                args["tags"] = ["t2"]
            plan = call("plan", **args)
            run = call(
                "apply", **args, plan_id=plan["planId"], plan_job_id=plan["jobId"]
            )
            jobs.append(re.search(r"Job ([a-f0-9]+)", run)[1])
            status = call("job", id=jobs[-1], wait_s=5)
            self.assertEqual(status.get("outcomes"), {host: "confirmed"}, status)
            self.assertEqual(status["sessionExpires"], grant["sessionExpires"])
            self.assertEqual(status["planJobId"], plan["jobId"])
        self.assertEqual(len(set(jobs)), 7)
        self.assertEqual((self.state / "dispatches").read_text().splitlines(), jobs)
        for extra in (dict(fresh=True), dict(tags=["never"])):
            card = call(
                "apply", playbook="playbooks/demo.yml", limit="fixture", **extra
            )
            self.assertIn("Run once", card["params"]["message"])
            self.send(id=card["id"], result={"action": "decline"})
            self.assertTrue(self.receive()["result"]["isError"])
        call("job", action="revoke")
        call("apply", error=True, **args)
        accept(["peer"])
        call("plan", playbook="files/send.yml", limit="peer", error=outside)
        call("plan", playbook="files/return.yml", limit="fixture", error=outside)
        call("apply", playbook="playbooks/demo.yml", limit="fixture", error=outside)
        call(
            "plan",
            playbook="playbooks/demo.yml",
            limit="peer",
            approval_limit="fixture:peer",
            error=outside,
        )

    def test_upfront_hour_is_explicit_local_and_revocable(self):
        with patch.dict(
            os.environ, ASM_CHAT_APPROVALS="1", ASM_CHAT_SESSION_SECONDS="3600"
        ):
            self.start({"elicitation": {"form": {}}}, apply_fixture=True)

        def call(n, name="job", thread="a", **args):
            self.send(
                id=n,
                method="tools/call",
                params=dict(name=name, arguments=args, _meta={"threadId": thread}),
            )
            return self.receive()

        self.assertIn("If unsure of coverage, plan first", self.instructions)
        self.assertIn("fresh-only", self.instructions)
        self.assertIn(
            "other sensitive operations or uncertain risk always use fresh=true",
            self.instructions,
        )
        self.assertIn("Stop on uncertain checks", self.instructions)
        authorize = dict(action="authorize")
        run = dict(playbook="playbooks/demo.yml", limit="fixture")
        self.assertTrue(call(2, thread=None, **authorize)["result"]["isError"])
        form = call(3, **authorize)
        self.assertEqual(
            form["params"]["message"].splitlines(),
            [
                "Ansible Safe · Project project · This chat only",
                "All registered hosts. Playbooks, one-off commands and checks can run as administrator.",
                "New host keys and required approvals still need your confirmation.",
                "Say “Revoke access” to block new runs. Active jobs continue.",
            ],
        )
        decision = form["params"]["requestedSchema"]["properties"]["decision"]
        self.assertEqual(decision["title"], "Allow access for one hour from approval?")
        self.assertEqual(decision["enum"], ["Decline", "Allow for 1 hour"])
        self.assertNotIn("default", decision)
        self.assertTrue(call(4, "apply", **run)["result"]["isError"])
        self.send(
            id=form["id"],
            result=dict(action="accept", content={"decision": "Approve once"}),
        )
        self.assertTrue(self.receive()["result"]["isError"])
        self.assertTrue(call(5, "apply", **run)["result"]["isError"])
        form = call(6, **authorize)
        self.send(
            id=form["id"],
            result=dict(action="accept", content={"decision": "Allow for 1 hour"}),
        )
        accepted = self.receive()["result"]["structuredContent"]
        self.assertEqual(call(7, **authorize)["result"]["structuredContent"], accepted)

        def status(n, thread="a"):
            return call(n, "status", thread=thread)["result"]["content"][0]["text"]

        self.assertIn("Chat hour: unavailable", status(101, "b"))
        pins = self.state / "fixture-pins"
        original = pins.read_bytes()
        pins.write_bytes(original + b"\n")
        self.assertIn("Chat hour: scope unavailable", status(102))
        self.assertTrue(call(103, "apply", **run)["result"]["isError"])
        pins.write_bytes(original)
        self.assertIn("Chat hour: until", status(104))
        self.assertEqual(
            call(105, **authorize)["result"]["structuredContent"], accepted
        )
        self.assertTrue(call(8, "apply", thread="b", **run)["result"]["isError"])
        self.assertTrue(call(9, thread="b", action="revoke")["result"]["isError"])
        self.assertFalse(list((self.state / "jobs").iterdir()))
        for i, extra in enumerate(
            (dict(tags=["t2"]), dict(tags=["never"]), dict(fresh=True)), 10
        ):
            form = call(i, "apply", **run, **extra)
            self.assertIn("Run once", form["params"]["message"])
            self.send(id=form["id"], result={"action": "decline"})
            self.assertTrue(self.receive()["result"]["isError"])
        for i in (15, 17):
            text = call(i, "apply", **run)["result"]["content"][0]["text"]
            jid = re.search(r"Job ([a-f0-9]+)", text)[1]
            summary = call(i + 1, id=jid, wait_s=5)["result"]["structuredContent"]
            self.assertIn("fixture stopped", summary["reason"])
            self.assertEqual(summary["sessionExpires"], accepted["sessionExpires"])
        self.assertTrue(
            call(19, action="revoke")["result"]["structuredContent"]["revoked"]
        )
        self.assertTrue(call(20, "apply", **run)["result"]["isError"])
        self.assertFalse((self.state / "approvals.json").exists())

    def test_explicit_decision_is_returned_to_the_originating_tool(self):
        self.start({"elicitation": {"form": {}}})
        first = self.probe(2)
        second = self.probe(3)
        self.assertEqual(first["method"], "elicitation/create")
        self.assertEqual(first["params"]["mode"], "form")
        self.assertEqual(first["params"]["requestedSchema"]["required"], ["decision"])
        self.assertNotEqual(first["id"], second["id"])
        self.send(
            id=second["id"],
            result={"action": "accept", "content": {"decision": "Approve once"}},
        )
        self.assert_outcome(self.receive(), 3, "approved")
        self.send(
            id=first["id"],
            result={"action": "accept", "content": {"decision": "Decline"}},
        )
        self.assert_outcome(self.receive(), 2, "declined")

    def test_bare_automatic_accept_is_invalid(self):
        self.start({"elicitation": {}})
        request = self.probe(2)
        self.send(id=request["id"], result={"action": "accept", "content": {}})
        self.assert_outcome(self.receive(), 2, "invalid")

    def test_missing_form_support_is_reported_without_request(self):
        self.start({"elicitation": {"url": {}}})
        self.assert_outcome(self.probe(2), 2, "unsupported")

    def test_client_decline_does_not_claim_the_user_declined(self):
        self.start({"elicitation": {"form": {}}})
        card = self.probe(2)
        self.send(id=card["id"], result={"action": "decline"})
        self.assert_outcome(self.receive(), 2, "not-approved")

    def test_legacy_form_omits_mode(self):
        self.start({"elicitation": {}}, "2025-06-18")
        request = self.probe(2)
        self.assertNotIn("mode", request["params"])
        self.send(id=request["id"], result={"action": "cancel"})
        self.assert_outcome(self.receive(), 2, "dismissed")

    def test_parent_cancellation_cancels_the_card(self):
        self.start({"elicitation": {}})
        request = self.probe(2)
        self.send(method="notifications/cancelled", params={"requestId": 2})
        cancellation = self.receive()
        self.assertEqual(cancellation["method"], "notifications/cancelled")
        self.assertEqual(cancellation["params"]["requestId"], request["id"])
        self.send(
            id=request["id"],
            result={"action": "accept", "content": {"decision": "Approve once"}},
        )
        self.send(id=3, method="ping")
        self.assertEqual(self.receive()["id"], 3)

    def test_timeout_removes_card_and_ignores_late_decision(self):
        self.start({"elicitation": {}})
        request = self.probe(2)
        cancellation = self.receive()
        self.assertEqual(cancellation["method"], "notifications/cancelled")
        self.assertEqual(cancellation["params"]["requestId"], request["id"])
        self.assert_outcome(self.receive(), 2, "expired")
        self.send(
            id=request["id"],
            result={"action": "accept", "content": {"decision": "Approve once"}},
        )
        self.send(id=3, method="ping")
        self.assertEqual(self.receive()["id"], 3)

    def test_apply_requires_fresh_card_and_rejects_replayed_or_cancelled_decisions(
        self,
    ):
        self.start({"elicitation": {"form": {}}}, apply_fixture=True)
        apply = {
            "name": "apply",
            "arguments": {
                "playbook": "playbooks/demo.yml",
                "limit": "fixture",
                "wait_s": 0,
            },
        }
        approved = {"action": "accept", "content": {"decision": "Approve once"}}

        self.send(id=2, method="tools/call", params=apply)
        first = self.receive()
        self.assertEqual(first["method"], "elicitation/create")
        self.assertEqual(
            first["params"]["message"], "Run once on fixture?\ndemo.yml\nRollback · 10m"
        )
        self.send(id=first["id"], result={"action": "decline"})
        response = self.receive()
        self.assertEqual(response["id"], 2)
        self.assertTrue(response["result"]["isError"])
        self.assertIn("nothing ran", response["result"]["content"][0]["text"])
        self.assertEqual(list((self.state / "jobs").iterdir()), [])

        self.send(id=3, method="tools/call", params=apply)
        second = self.receive()
        self.assertNotEqual(first["id"], second["id"])
        self.send(id=first["id"], result=approved)
        self.send(id=4, method="ping")
        self.assertEqual(self.receive()["id"], 4)
        self.assertEqual(list((self.state / "jobs").iterdir()), [])
        self.send(method="notifications/cancelled", params={"requestId": 3})
        cancellation = self.receive()
        self.assertEqual(cancellation["method"], "notifications/cancelled")
        self.assertEqual(cancellation["params"]["requestId"], second["id"])
        self.send(id=second["id"], result=approved)

        self.send(id=5, method="tools/call", params=apply)
        third = self.receive()
        self.assertNotEqual(second["id"], third["id"])
        self.assertEqual(list((self.state / "jobs").iterdir()), [])
        self.send(id=third["id"], result=approved)
        response = self.receive()
        self.assertEqual(response["id"], 5)
        self.assertFalse(response["result"]["isError"])
        job = re.search(r"Job ([a-f0-9]+)", response["result"]["content"][0]["text"])[1]
        self.send(
            id=6,
            method="tools/call",
            params={"name": "job", "arguments": {"id": job, "wait_s": 5}},
        )
        response = self.receive()
        self.assertIn(
            "fixture stopped before SSH", response["result"]["content"][0]["text"]
        )
        self.assertNotIn("planId", response["result"]["structuredContent"])

        self.send(id=7, method="tools/call", params=apply)
        retry = self.receive()
        self.assertEqual(retry["method"], "elicitation/create")
        self.assertNotEqual(retry["id"], third["id"])
        self.send(id=retry["id"], result={"action": "cancel"})
        response = self.receive()
        self.assertTrue(response["result"]["isError"])
        self.assertEqual([path.name for path in (self.state / "jobs").iterdir()], [job])

    def test_apply_card_stays_short_and_plan_shows_the_full_scope(self):
        self.start({"elicitation": {"form": {}}}, apply_fixture=True)
        args = {
            "playbook": "playbooks/demo.yml",
            "limit": "fixture",
            "window": "35m",
            "why": "Проверить копию приложения.\n\nВременное окружение.",
            "checks": ["ssh", "url:https://example.invalid/health"],
            "paths": ["/var/lib/example/restore.json"],
            "services": ["example.service"],
        }
        self.send(id=2, method="tools/call", params={"name": "plan", "arguments": args})
        plan = self.receive()["result"]
        self.assertFalse(plan["isError"])
        details = plan["content"][0]["text"]
        self.assertRegex(
            details, r"playbooks/demo\.yml on fixture\nversion [a-f0-9]{12}:"
        )
        self.assertIn("Why · Проверить копию приложения. Временное окружение.", details)
        self.assertIn("Rollback window · 35m", details)
        self.assertIn(
            "Verification\n• ssh\n• url:https://example.invalid/health", details
        )
        self.assertIn(
            "Additional rollback paths\n• /var/lib/example/restore.json", details
        )
        self.assertIn("Restart on rollback\n• example.service", details)

        plan_id = re.search(r"^Plan ID: ([a-f0-9]{64})$", details, re.MULTILINE).group(
            1
        )
        summary = plan["structuredContent"]
        self.assertEqual(summary["kind"], "plan")
        self.assertEqual(summary["status"], "done")
        self.assertEqual(summary["playbook"], "playbooks/demo.yml")
        self.assertEqual(summary["targets"], ["fixture"])
        self.assertRegex(summary["version"], r"^[a-f0-9]{64}$")
        self.assertEqual(summary["planId"], plan_id)
        self.assertEqual(summary["windowSeconds"], 2100)
        self.assertEqual(summary["outcomes"], {"fixture": "no-result"})
        self.send(
            id=8,
            method="tools/call",
            params={"name": "job", "arguments": {"id": summary["jobId"]}},
        )
        completed = self.receive()["result"]
        self.assertEqual(completed["structuredContent"], summary)
        self.assertEqual(completed["content"], plan["content"])
        self.send(
            id=9,
            method="tools/call",
            params={"name": "job", "arguments": {"action": "list"}},
        )
        self.assertEqual(
            self.receive()["result"]["structuredContent"], {"jobs": [summary]}
        )
        reviewed = {**args, "plan_id": plan_id}
        self.send(
            id=3,
            method="tools/call",
            params={"name": "apply", "arguments": {**reviewed, "window": "40m"}},
        )
        rejected = self.receive()
        self.assertEqual(rejected["id"], 3)
        self.assertTrue(rejected["result"]["isError"])
        self.assertIn(
            "does not match the reviewed Plan ID",
            rejected["result"]["content"][0]["text"],
        )

        self.send(
            id=4, method="tools/call", params={"name": "apply", "arguments": reviewed}
        )
        card = self.receive()
        self.assertEqual(card["method"], "elicitation/create")
        self.assertEqual(
            card["params"]["message"], "Run once on fixture?\ndemo.yml\nRollback · 35m"
        )
        self.send(id=card["id"], result={"action": "decline"})
        self.assertIn("nothing ran", self.receive()["result"]["content"][0]["text"])
        self.assertEqual(
            len(list((self.state / "jobs").iterdir())), 1
        )  # Only the read-only plan.

        self.send(
            id=10, method="tools/call", params={"name": "apply", "arguments": reviewed}
        )
        request = self.receive()
        self.send(
            id=request["id"],
            result={"action": "accept", "content": {"decision": "Approve once"}},
        )
        result = self.receive()["result"]
        job = re.search(r"Job ([a-f0-9]+)", result["content"][0]["text"])[1]
        self.send(
            id=11,
            method="tools/call",
            params={"name": "job", "arguments": {"id": job, "wait_s": 5}},
        )
        saved = self.receive()["result"]["structuredContent"]
        self.assertEqual(saved["kind"], "apply")
        self.assertEqual(saved["planId"], plan_id)
        self.assertEqual(saved["status"], "failed")
        self.send(
            id=12,
            method="tools/call",
            params={"name": "job", "arguments": {"action": "list"}},
        )
        jobs = self.receive()["result"]["structuredContent"]["jobs"]
        self.assertEqual([item for item in jobs if item["jobId"] == job], [saved])

    def test_plan_and_apply_reject_the_same_invalid_inputs_before_approval_or_remote_plan(
        self,
    ):
        self.start({"elicitation": {"form": {}}}, apply_fixture=True)
        args = {"playbook": "playbooks/demo.yml", "limit": "fixture"}
        for field, invalid in [
            ("checks", "ssh"),
            ("paths", "/"),
            ("services", "x"),
            ("window", "0s"),
        ]:
            for name in ("plan", "apply"):
                with self.subTest(field=field, tool=name):
                    self.send(
                        id=2,
                        method="tools/call",
                        params={"name": name, "arguments": {**args, field: invalid}},
                    )
                    message = self.receive()
                    self.assertEqual(message["id"], 2)
                    self.assertTrue(message["result"]["isError"])
                    self.assertIn(field + ":", message["result"]["content"][0]["text"])
        self.assertEqual(
            len(list((self.state / "jobs").iterdir())), 4
        )  # Only failed Plan records.

    def test_older_protocol_keeps_result_and_tool_definitions_text_only(self):
        self.start({}, "2025-03-26", apply_fixture=True)
        self.send(id=2, method="tools/list")
        self.assertFalse(
            any("outputSchema" in tool for tool in self.receive()["result"]["tools"])
        )
        self.send(
            id=3,
            method="tools/call",
            params={"name": "job", "arguments": {"action": "list"}},
        )
        result = self.receive()["result"]
        self.assertEqual(result["content"][0]["text"], "No jobs yet.")
        self.assertNotIn("structuredContent", result)

    def test_long_plan_keeps_its_job_id_and_completed_summary(self):
        with patch.dict(os.environ, {"ASM_TEST_PLAN_DELAY": "6"}):
            self.start({}, apply_fixture=True)
        self.send(
            id=2,
            method="tools/call",
            params={
                "name": "plan",
                "arguments": {
                    "playbook": "playbooks/slow.yml",
                    "limit": "fixture",
                    "wait_s": 5,
                },
            },
        )
        pending = self.receive()["result"]["structuredContent"]
        self.assertEqual(pending["status"], "running")
        self.assertEqual(pending["playbook"], "playbooks/slow.yml")
        self.assertNotIn("planId", pending)
        self.send(
            id=3,
            method="tools/call",
            params={"name": "job", "arguments": {"id": pending["jobId"], "wait_s": 5}},
        )
        completed = self.receive()["result"]["structuredContent"]
        self.assertEqual(completed["jobId"], pending["jobId"])
        self.assertEqual(completed["status"], "done")
        self.assertEqual(completed["targets"], ["fixture"])
        self.assertRegex(completed["planId"], r"^[a-f0-9]{64}$")

    def test_t2_hands_and_host_setup_all_use_the_chat_channel(self):
        self.start({"elicitation": {"form": {}}}, apply_fixture=True)
        calls = (
            (
                "apply",
                {"playbook": "playbooks/demo.yml", "limit": "fixture", "tags": ["t2"]},
                "Run once on fixture?",
            ),
            (
                "hands",
                {
                    "hosts": "fixture",
                    "why": "fixture operation",
                    "steps": ["true"],
                    "paths": ["/var/lib/example/demo"],
                },
                "Run once on fixture?",
            ),
            (
                "hosts",
                {"action": "setup", "name": "fixture"},
                "Let the look account read Docker",
            ),
        )
        for request_id, (name, args, title) in enumerate(calls, start=2):
            with self.subTest(tool=name):
                self.send(
                    id=request_id,
                    method="tools/call",
                    params={"name": name, "arguments": args},
                )
                card = self.receive()
                self.assertEqual(card["method"], "elicitation/create")
                self.assertTrue(card["params"]["message"].startswith(title))
                self.send(id=card["id"], result={"action": "decline"})
                response = self.receive()
                self.assertEqual(response["id"], request_id)
                text = response["result"]["content"][0]["text"]
                self.assertIn("the client returned decline", text)
                self.assertNotIn("the user declined", text)
                self.assertEqual(list((self.state / "jobs").iterdir()), [])

    def test_an_unsupported_chat_client_cannot_revert_to_a_local_prompt(self):
        self.start({"elicitation": {"url": {}}}, apply_fixture=True)
        self.send(
            id=2,
            method="tools/call",
            params={
                "name": "apply",
                "arguments": {
                    "playbook": "playbooks/demo.yml",
                    "limit": "fixture",
                    "tags": ["t2"],
                },
            },
        )
        response = self.receive()
        self.assertEqual(response["id"], 2)
        self.assertTrue(response["result"]["isError"])
        self.assertIn(
            "chat approval unsupported", response["result"]["content"][0]["text"]
        )
        self.assertEqual(list((self.state / "jobs").iterdir()), [])

    def test_grouped_checks_use_distinct_cards_and_cancel_before_dispatch(self):
        self.start({"elicitation": {"form": {}}}, apply_fixture=True)
        self.send(
            id=2,
            method="tools/call",
            params={"name": "look", "arguments": {"hosts": "all", "check": "reviewed"}},
        )
        first = self.receive()
        self.assertIn("Run check on fixture?", first["params"]["message"])
        approved = {"action": "accept", "content": {"decision": "Approve once"}}
        self.send(id=first["id"], result=approved)
        second = self.receive()
        self.assertIn("Run check on fixture-mac?", second["params"]["message"])
        self.assertNotEqual(first["id"], second["id"])
        self.send(id=first["id"], result=approved)
        self.send(method="notifications/cancelled", params={"requestId": 2})
        closed = self.receive()
        self.assertEqual(closed["method"], "notifications/cancelled")
        self.assertEqual(closed["params"]["requestId"], second["id"])
        self.assertEqual(list((self.state / "jobs").iterdir()), [])


def run_apply_fixture():
    sys.path.insert(0, str(SERVER.parent))
    import ansible_safe_mcp as asm

    access = os.environ.get("ASM_TEST_DISPATCH") == "access"
    popen = subprocess.Popen

    def dispatch(cmd, **kwargs):
        if Path(cmd[0]).name == "git":
            return popen(cmd, **kwargs)
        if Path(cmd[1]).name != "run.yml":
            raise AssertionError("unexpected dispatch")
        job = Path(cmd[1]).parent.name
        target = json.loads((Path(cmd[1]).parent / "job.json").read_text())["targets"][
            0
        ]
        with (Path(os.environ["ASM_STATE"]) / "dispatches").open("a") as log:
            log.write(job + "\n")

        def event(action, **fields):
            return dict(
                action=action,
                hosts={target: dict(status="changed", changed=True, **fields)},
            )

        tasks = [
            event(
                "rollbacktimer.guard.arm",
                armed=True,
                state="armed",
                timer_alive=True,
                id=job,
            ),
            event("copy"),
            event(
                "rollbacktimer.guard.confirm", id=job, state="confirmed", confirmed=True
            ),
        ]
        kwargs["stdout"].write("ASM_JSON:" + json.dumps(dict(tasks=tasks)))
        return Mock(returncode=0)

    def dry_run(*args, limit, **kwargs):
        task = dict(name="fixture", action="copy", hosts={limit: {"status": "ok"}})
        return {"tasks": [task]}, "", 0

    class FixtureController(asm.Server):
        def __init__(self):
            super().__init__()
            self.dispatch = access or os.environ.get("ASM_TEST_DISPATCH") == "1"
            if self.dispatch:
                self.approvals.approved = (
                    lambda version, rel, targets: rel == "playbooks/saved.yml"
                )
            for name in ("demo.yml", "slow.yml", "saved.yml"):
                (Path(self.cfg.project) / "playbooks" / name).write_text(
                    "- hosts: fixture:peer\n  gather_facts: false\n  tasks:\n  - ansible.builtin.debug: {msg: test}\n    tags: [t2]\n"
                    if access
                    else "- hosts: fixture\n  gather_facts: false\n  tasks: []\n"
                )
            host = {
                "ansible_host": "fixture.invalid",
                "asm_kind": "linux",
                "asm_look_user": "viewer",
                "asm_change_user": "operator",
            }
            self.cfg.known_hosts = str(Path(self.cfg.state) / "fixture-pins")
            Path(self.cfg.known_hosts).write_text(
                "fixture.invalid ssh-ed25519 fixture\n"
            )
            mac = {**host, "ansible_host": "fixture-mac.invalid", "asm_kind": "macos"}
            hosts = {"fixture": host, "fixture-mac": mac}
            if access:
                hosts["peer"] = dict(host, ansible_host="peer.invalid")
                with open(self.cfg.known_hosts, "a") as pins:
                    pins.write("peer.invalid ssh-ed25519 peer\n")
                spec = dict(
                    profile="public-file",
                    path="/srv/demo/in.bin",
                    destination="/srv/demo/out.bin",
                    pin="ab" * 32,
                )
                routes = {
                    "send": dict(spec, source="fixture", target="peer"),
                    "return": dict(spec, source="peer", target="fixture"),
                }
                (Path(self.cfg.project) / "ansible-safe.yml").write_text(
                    json.dumps(dict(files=routes))
                )
            asm.save_inventory(self.cfg, {"all": {"hosts": hosts}})
            for kind in ("linux", "macos"):
                checks = Path(self.cfg.project) / "checks" / kind
                checks.mkdir(parents=True, exist_ok=True)
                (checks / "reviewed.sh").write_text("printf fixture\n")
            self.cfg.chat_approvals = True
            self.cfg.chat_policy = str(Path(self.cfg.state) / "chat-policy.json")

        def _plan(self, *args, require_success=False, **kwargs):
            if self.dispatch:
                return super()._plan(*args, require_success=require_success, **kwargs)
            if require_success:
                raise asm.ToolError("fixture stopped before SSH")
            return {}

        def _approve(self, *args, **kwargs):
            raise AssertionError("local dialog called for a selected chat approval")

        def _install_look_allowlist(self, *args, **kwargs):
            raise AssertionError("host setup ran without explicit approval")

        def _run_checks(self, *args, **kwargs):
            raise AssertionError("fixture checks must stop before SSH")

    with (
        patch.object(asm, "Server", FixtureController),
        patch.object(asm.subprocess, "Popen", side_effect=dispatch),
        patch.object(asm.file_routes.file_source, "read", return_value=b"public"),
        patch.object(asm, "run_playbook", side_effect=dry_run),
        patch.object(
            asm,
            "list_targets",
            side_effect=lambda cfg, path, limit: limit.split(":")
            if access
            else ["fixture"],
        ),
    ):
        asm.main()


if __name__ == "__main__":
    if sys.argv[1:] == ["--apply-fixture"]:
        run_apply_fixture()
    else:
        unittest.main()
