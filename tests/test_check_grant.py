import json
from pathlib import Path
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'server'))
import check_grant


class CheckGrantTest(unittest.TestCase):
    def test_apply_review_id_matches_existing_policy_entries(self):
        self.assertEqual(check_grant.apply_review_id('approved', {'mode': 'test'}, 600),
                         '73fc8ed5ee8a4d6fc421df2d25276601c3b8c4163266b9613a2d0e6196f92444')

    def test_chat_selection_is_exact_and_is_not_an_owner_grant(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'chat-policy.json'
            selected = 'a' * 64
            path.write_text(json.dumps({'digests': [selected]}))
            path.chmod(0o600)
            self.assertEqual(check_grant.chat_digests(path), {selected})
            self.assertFalse(check_grant.permits(path, selected))
            path.write_text('{"digests": []}')
            self.assertFalse(check_grant.chat_digests(path))
            path.write_text('{"digests": ["incomplete"]}')
            with self.assertRaises(ValueError):
                check_grant.chat_digests(path)
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                check_grant.chat_digests(path)

    def test_only_exact_live_grant_in_private_file_is_allowed(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            grant = folder / 'check-grant.json'
            now = int(time.time())
            args = [str(folder), 'checks/linux/photo.sh', 'a' * 64, 'media', {'ansible_host': 'example.invalid'}]
            approved = check_grant.digest(*args)
            data = {'digest': approved, 'issued': now - 5, 'expires': now + 60}
            self.assertFalse(check_grant.permits(grant, approved))
            grant.write_text(json.dumps(data))
            grant.chmod(0o600)
            self.assertTrue(check_grant.permits(grant, approved))
            for i, changed in ((0, str(folder / 'other')), (1, 'checks/linux/other.sh'), (2, 'b' * 64),
                               (3, 'another'), (4, {'ansible_host': 'different.invalid'})):
                variant = args.copy()
                variant[i] = changed
                self.assertFalse(check_grant.permits(grant, check_grant.digest(*variant)))
            link = folder / 'link'
            link.symlink_to(grant)
            self.assertFalse(check_grant.permits(link, approved))
            grant.chmod(0o644)
            self.assertFalse(check_grant.permits(grant, approved))
            grant.chmod(0o600)
            grant.write_text(json.dumps({**data, 'expires': now - 1}))
            self.assertFalse(check_grant.permits(grant, approved))
            grant.write_text(json.dumps({**data, 'expires': now + 86400}))
            self.assertFalse(check_grant.permits(grant, approved))


if __name__ == '__main__':
    unittest.main()
