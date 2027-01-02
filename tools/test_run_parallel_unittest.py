"""Unit tests for tools/run_parallel_unittest.py."""
from __future__ import annotations

import contextlib
import io
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_parallel_unittest as runner


class RunParallelUnittestTests(unittest.TestCase):
    def test_runs_all_files_and_propagates_failures(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "test_a.py").write_text(
                "import unittest\nclass A(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(1, 1)\n",
                encoding="utf-8",
            )
            (root / "test_b.py").write_text(
                "import unittest\nclass B(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n",
                encoding="utf-8",
            )
            with contextlib.redirect_stdout(io.StringIO()):
                ok = runner.run_parallel(root, workers=2)
            self.assertTrue(ok["ok"])
            self.assertEqual(ok["files"], 2)
            self.assertEqual(ok["failures"], [])
            (root / "test_bad.py").write_text(
                "import unittest\nclass Bad(unittest.TestCase):\n    def test_fail(self):\n        self.fail('boom')\n",
                encoding="utf-8",
            )
            with contextlib.redirect_stdout(io.StringIO()):
                failed = runner.run_parallel(root, workers=2)
            self.assertFalse(failed["ok"])
            self.assertEqual([f["file"] for f in failed["failures"]], ["test_bad.py"])

    def test_empty_directory_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, "No test files"):
                runner.run_parallel(Path(tmp), workers=2)


if __name__ == "__main__":
    unittest.main()
