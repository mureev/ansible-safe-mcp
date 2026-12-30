import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
import approval_scope


class ApprovalScopeTest(unittest.TestCase):
    def test_apply_review_id_matches_existing_policy_entries(self):
        self.assertEqual(
            approval_scope.apply_review_id("approved", {"mode": "test"}, 600),
            "73fc8ed5ee8a4d6fc421df2d25276601c3b8c4163266b9613a2d0e6196f92444",
        )

    def test_fresh_approval_policy_must_be_private_and_valid(self):
        with tempfile.TemporaryDirectory() as directory:
            policy = Path(directory) / "chat-policy.json"
            digest = "a" * 64
            policy.write_text(json.dumps({"digests": [digest]}))
            policy.chmod(0o600)
            self.assertEqual(approval_scope.chat_digests(policy), {digest})
            policy.chmod(0o644)
            with self.assertRaises(ValueError):
                approval_scope.chat_digests(policy)

    def test_plan_id_binds_version_target_parameters_and_window(self):
        baseline = ("version", ["web"], {"mode": "one"}, 600)
        plan_id = approval_scope.plan_id(*baseline)
        for index, value in enumerate(("new", ["other"], {"mode": "two"}, 1200)):
            with self.subTest(field=index):
                args = list(baseline)
                args[index] = value
                self.assertNotEqual(approval_scope.plan_id(*args), plan_id)


if __name__ == "__main__":
    unittest.main()
