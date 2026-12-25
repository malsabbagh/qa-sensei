"""QA evidence text is projected locally without a model call."""

import unittest

from qasensei_v2.common import sanitize_bytes
from qasensei_v2.local_sanitizer import privacy_task


class LocalPrivacyTests(unittest.TestCase):
    def test_log_projection_preserves_clean_text_and_repeats_label(self):
        raw = b"Contact avery.person@example.invalid about check A.\nAgain avery.person@example.invalid.\n"
        with privacy_task():
            safe = sanitize_bytes(raw)
        self.assertNotIn(b"avery.person@example.invalid", safe)
        parts = safe.decode().split("[SENSEI_PRIVATE_")
        self.assertEqual(len(parts), 3)
        self.assertEqual(parts[1][:16], parts[2][:16])
        self.assertEqual(safe.count(b"\n"), raw.count(b"\n"))
        self.assertEqual(sanitize_bytes(b"Build 42 passed 318 tests.\n"), b"Build 42 passed 318 tests.\n")

    def test_unreadable_log_is_removed(self):
        self.assertEqual(sanitize_bytes(b"private\xff\n"), b"[SENSEI_FIELD_REMOVED]\n")


if __name__ == "__main__":
    unittest.main()
