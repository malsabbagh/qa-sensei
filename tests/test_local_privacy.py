"""QA evidence text is projected locally without a model call."""

import unittest

from qasensei_v2.common import sanitize_bytes
from qasensei_v2.local_sanitizer import LocalSanitizer, privacy_task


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

    def test_preserves_prior_redacted_sentinel_and_sanitizes_remainder(self):
        with privacy_task():
            json_line = sanitize_bytes(b'{"id":"note-1","text":"token=SUPER_SECRET_TOKEN_XYZ"}\n')
        self.assertNotIn(b"SUPER_SECRET_TOKEN_XYZ", json_line)
        self.assertIn(b"token=[REDACTED]", json_line)

        with privacy_task():
            mixed = sanitize_bytes(b"token=SUPER_SECRET_TOKEN_XYZ contact avery.person@example.invalid\n")
        self.assertNotIn(b"SUPER_SECRET_TOKEN_XYZ", mixed)
        self.assertNotIn(b"avery.person@example.invalid", mixed)
        self.assertIn(b"token=[REDACTED]", mixed)
        self.assertIn(b"[SENSEI_PRIVATE_", mixed)

    def test_rejects_sentinel_prefix_spoofing_and_is_idempotent(self):
        sanitizer = LocalSanitizer()
        spoofed = sanitizer.text("token=[REDACTED]extra")
        self.assertNotIn("[REDACTED]extra", spoofed.text)
        self.assertIn("[SENSEI_PRIVATE_", spoofed.text)

        first = sanitizer.text("token=my_secret_value")
        second = sanitizer.text(first.text)
        self.assertEqual(second.text, first.text)
        self.assertEqual(second.replacements, 0)
        self.assertEqual(second.removed_fields, 0)

    def test_sensitive_field_name_dict_list_and_ambiguous_cooccurrence(self):
        sanitizer = LocalSanitizer()

        # Sensitive field_name removes the entire field.
        removed = sanitizer.text("ordinary value", field_name="password")
        self.assertEqual(removed.text, "[SENSEI_FIELD_REMOVED]")
        self.assertEqual(removed.removed_fields, 1)

        # Dict/list projection preserves shape and non-text scalars.
        projected, replacements, removed_fields = sanitizer.project(
            {
                "password": "secret-value",
                "count": 42,
                "ok": True,
                "notes": ["contact avery.person@example.invalid", 7],
            }
        )
        self.assertEqual(projected["password"], "[SENSEI_FIELD_REMOVED]")
        self.assertEqual(projected["count"], 42)
        self.assertIs(projected["ok"], True)
        self.assertNotIn("avery.person@example.invalid", projected["notes"][0])
        self.assertIn("[SENSEI_PRIVATE_", projected["notes"][0])
        self.assertEqual(projected["notes"][1], 7)
        self.assertEqual(replacements, 1)
        self.assertEqual(removed_fields, 1)

        # Ambiguous key co-occurring with an unrelated recognized span must still be removed.
        co = sanitizer.text("ssn: 123-45-6789 contact avery.person@example.invalid")
        self.assertEqual(co.text, "[SENSEI_FIELD_REMOVED]")
        self.assertEqual(co.removed_fields, 1)


if __name__ == "__main__":
    unittest.main()
