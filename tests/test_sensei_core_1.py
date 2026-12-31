"""Offline synthetic inputs for the opt-in QA knowledge reader."""

from copy import deepcopy
import errno
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from qasensei_v2 import core_snapshot
from qasensei_v2.architecture.intake import admit_knowledge
from qasensei_v2.common import QAError, normalized_sha, sha256_bytes
from qasensei_v2.core_snapshot import verify_snapshot

ROOT = Path(__file__).resolve().parents[1]


def cli_command():
    executable = os.environ.get("QA_SENSEI_CLI")
    return [executable] if executable else [sys.executable, "-B", str(ROOT / "qasensei.py")]


def encode(obj):
    return json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")


def git(root, *args):
    return subprocess.check_output(["git", "-C", root, *args], stderr=subprocess.DEVNULL).decode().strip()


def checkout(root, files):
    root.mkdir()
    git(root, "init", "-q")
    for path, source in files.items():
        (root / path).write_bytes(source)
    git(root, "add", ".")
    git(root, "-c", "user.name=Synthetic QA", "-c", "user.email=qa@example.invalid",
        "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "commit", "-qm", "synthetic")
    return {"id": root.name, "commit": git(root, "rev-parse", "HEAD"),
            "tree": git(root, "rev-parse", "HEAD^{tree}")}


def seal(doc, grant=None):
    for fact in doc["facts"]:
        fact["id"] = sha256_bytes(encode({k: v for k, v in fact.items() if k != "id"}))
    doc["facts"].sort(key=lambda fact: fact["id"])
    doc["digest"] = sha256_bytes(encode({k: v for k, v in doc.items() if k != "digest"}))
    if grant is not None:
        grant["snapshot_digest"] = doc["digest"]
    return encode(doc)


def synthetic_snapshot(roots, *, policy="b" * 64):
    repositories = []
    facts = []
    paths = {}
    for repo in sorted(roots):
        root = Path(roots[repo])
        symbol = f"read_{repo}"
        path = f"{repo}.py"
        raw = f"def {symbol}():\n    return 'synthetic'\n".encode()
        repositories.append(checkout(root, {path: raw}))
        paths[repo] = [path]
        facts.append({"repo": repo, "path": path, "blob": git(root, "rev-parse", f"HEAD:{path}"),
                      "start": 1, "end": 2, "kind": "symbol", "subject": symbol, "target": "",
                      "origin": "observed", "confidence": "exact", "evidence_digest": sha256_bytes(raw)})
    grant = {"producer": "synthetic-fixture", "extractor": "python-ast.v1", "scope_digest": "a" * 64,
             "policy_digest": policy, "repositories": repositories, "paths": paths}
    doc = {key: deepcopy(grant[key]) for key in
           ("producer", "extractor", "scope_digest", "policy_digest", "repositories")}
    doc.update(schema="sensei.knowledge/1", coverage="complete", redaction="passed", omissions=0, facts=facts)
    seal(doc, grant)
    return doc, grant


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        work = self.enterContext(tempfile.TemporaryDirectory())
        self.work = Path(work)
        self.roots = {repo: str(self.work / repo) for repo in ("app", "peer")}
        self.doc, self.grant = synthetic_snapshot(self.roots)

    def cli(self, operation, *args):
        return subprocess.run(
            [*cli_command(), "architecture", operation, *map(str, args)],
            capture_output=True, check=False, timeout=30,
        )

    def knowledge_flags(self):
        flags = []
        for name, data in (("snapshot", self.doc), ("grant", self.grant), ("roots", self.roots)):
            path = self.work / (name + ".json")
            path.write_bytes(encode(data))
            flags.extend(["--knowledge-" + name, path])
        return flags

    def test_verify_and_preview_leave_source_and_metadata_untouched(self):
        def inventory():
            return {p: sha256_bytes(p.read_bytes()) for p in self.work.rglob("*") if p.is_file()}

        flags = self.knowledge_flags()
        before = inventory()
        result = verify_snapshot(encode(self.doc), grant=self.grant, roots=self.roots)
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["observed_fact_count"], 2)
        proc = self.cli("snapshot-preview", *flags)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout), result)
        self.assertEqual(inventory(), before)

    def test_wire_and_grant_refusals_precede_source_reads(self):
        def excluded(grant, _):
            grant["paths"]["peer"] = []

        cases = (
            ("invalid", lambda g, d: d.update(digest="f" * 64), False),
            ("stale", lambda g, d: d["repositories"][0].update(tree="f" * 40), True),
            ("denied", lambda g, d: d.update(producer="substitute"), True),
            ("incompatible", lambda g, d: d.update(schema="sensei.knowledge/2"), True),
            ("incompatible", lambda g, d: d.update(required_features=["new"]), True),
            ("denied", excluded, True),
            ("denied", lambda g, d: g.update(scope_digest="c" * 64), True),
            ("invalid", lambda g, d: d.update(omissions=0.0), True),
        )
        for status, mutate, reseal in cases:
            doc, grant = deepcopy(self.doc), deepcopy(self.grant)
            mutate(grant, doc)
            raw = seal(doc, grant) if reseal else encode(doc)
            with self.subTest(status=status, mutate=mutate), patch("qasensei_v2.core_snapshot._git") as read:
                result = verify_snapshot(raw, grant=grant, roots=self.roots)
                self.assertEqual(result["status"], status)
                self.assertNotIn("peer", encode(result).decode())
                read.assert_not_called()
        for raw in (b'{"schema":1,"schema":2}', b"\xef\xbb\xbf" + encode(self.doc), b"\xff"):
            self.assertEqual(verify_snapshot(raw, grant=self.grant, roots=self.roots)["status"], "invalid")

    def test_unavailable_snapshot_inputs_are_distinct_from_invalid_inputs(self):
        snapshot, grant, roots = [self.work / (name + ".json") for name in ("snapshot", "grant", "roots")]
        cases = (
            (PermissionError("private path"), "incomplete", "unreadable_snapshot_input"),
            (QAError("private path", code="io_error"), "incomplete", "unreadable_snapshot_input"),
            (QAError("private path", code="unsafe_path"), "invalid", "unreadable_snapshot_input"),
        )
        for error, status, reason in cases:
            with self.subTest(error=type(error).__name__, status=status), patch(
                "qasensei_v2.architecture.intake.read_regular", side_effect=error,
            ):
                self.assertEqual(admit_knowledge(snapshot, grant, roots).summary(), {"status": status, "reason": reason})
        grant.write_bytes(b"{")
        self.assertEqual(admit_knowledge(snapshot, grant, roots).status, "invalid")

    def test_snapshot_preview_identifies_the_missing_input_without_its_path(self):
        for name in ("snapshot", "grant", "roots"):
            with self.subTest(input=name):
                flags = self.knowledge_flags()
                (self.work / (name + ".json")).unlink()
                preview = self.cli("snapshot-preview", *flags)
                self.assertEqual(preview.returncode, 2)
                self.assertEqual(preview.stderr, b"")
                self.assertEqual(json.loads(preview.stdout), {
                    "status": "incomplete",
                    "reason": f"missing_{name}_input",
                })

    def test_platform_without_safe_descriptor_reads_holds_before_git(self):
        flags = ("O_NOFOLLOW", "O_DIRECTORY", "O_NONBLOCK", "supports_dir_fd")
        for missing in flags:
            platform = SimpleNamespace(**{key: value for key, value in vars(os).items() if key != missing})
            with self.subTest(missing=missing), patch.object(core_snapshot, "os", platform), patch.object(
                core_snapshot, "_git",
            ) as read:
                result = verify_snapshot(encode(self.doc), grant=self.grant, roots=self.roots)
                self.assertEqual(result, {"status": "incompatible", "reason": "source_platform_unsupported"})
                read.assert_not_called()

    def test_nested_source_closes_descriptors_on_read_and_refusal(self):
        nested = self.work / "one" / "two"
        nested.mkdir(parents=True)
        (nested / "directory").mkdir()
        data = b"synthetic source\n"
        (nested / "source.py").write_bytes(data)
        cases = (
            ("read", "source.py", Mock(wraps=os.fdopen)),
            ("directory", "directory", Mock(wraps=os.fdopen)),
            ("fdopen failure", "source.py", Mock(side_effect=OSError("fixture cannot wrap descriptor"))),
        )
        for case, filename, fdopen in cases:
            with self.subTest(case=case):
                opened = []

                def track_open(path, flags, **kwargs):
                    fd = os.open(path, flags, **kwargs)
                    opened.append((fd, flags))
                    return fd

                platform = SimpleNamespace(**(vars(os) | {"open": track_open, "fdopen": fdopen}))
                try:
                    with patch.object(core_snapshot, "os", platform):
                        path = f"one/two/{filename}"
                        if case == "read":
                            self.assertEqual(core_snapshot._read_source(self.work, path, len(data)), (data, b"100644"))
                        elif case == "directory":
                            with self.assertRaises(core_snapshot._Refusal) as refused:
                                core_snapshot._read_source(self.work, path, len(data))
                            self.assertEqual(refused.exception.reason, "source_type")
                            fdopen.assert_not_called()
                        else:
                            with self.assertRaisesRegex(OSError, "cannot wrap descriptor"):
                                core_snapshot._read_source(self.work, path, len(data))
                finally:
                    leaked = []
                    for fd, _ in opened:
                        try:
                            os.fstat(fd)
                        except OSError as exc:
                            self.assertEqual(exc.errno, errno.EBADF)
                        else:
                            leaked.append(fd)
                            os.close(fd)
                    self.assertEqual(leaked, [])
                self.assertEqual(len(opened), 4)
                self.assertTrue(opened[-1][1] & os.O_NONBLOCK)

    def test_pinned_evidence_and_worktree_are_independently_checked(self):
        doc, grant = deepcopy(self.doc), deepcopy(self.grant)
        doc["facts"][0]["evidence_digest"] = "f" * 64
        self.assertEqual(verify_snapshot(seal(doc, grant), grant=grant, roots=self.roots)["status"], "stale")
        source = Path(self.roots["app"]) / "app.py"
        source.write_text("changed\n")
        self.assertEqual(verify_snapshot(encode(self.doc), grant=self.grant, roots=self.roots)["status"], "stale")
        self.assertEqual(verify_snapshot(encode(self.doc), grant=self.grant,
                                         roots={"app": self.roots["app"]})["status"], "incomplete")
        source.unlink()
        source.mkdir()
        self.assertEqual(verify_snapshot(encode(self.doc), grant=self.grant, roots=self.roots),
                         {"status": "invalid", "reason": "source_type"})

    def test_fact_coverage_cannot_change_native_baseline_or_fill_required_admission(self):
        fixture = ROOT / "fixtures/architecture/standalone"
        baseline = fixture / "baseline.json"
        mapping = fixture / "mapping.json"
        baseline_pin = normalized_sha(json.loads(baseline.read_bytes()))
        args = ("--baseline", baseline, "--approved-baseline", baseline_pin, "--mapping", mapping)
        native = self.cli("preview", *args)
        self.assertEqual(native.returncode, 0, native.stderr)

        self.doc["policy_digest"] = self.grant["policy_digest"] = baseline_pin
        self.doc["facts"][0].update(kind="rule", origin="declared", subject="PermitAnything")
        seal(self.doc, self.grant)
        optional = self.cli("preview", *args, *self.knowledge_flags())
        self.assertEqual(optional.returncode, 0, optional.stdout)
        summary = json.loads(optional.stdout)
        self.assertEqual(summary.pop("knowledge")["observed_fact_count"], 1)
        self.assertEqual(summary, json.loads(native.stdout))
        self.assertNotIn(b"PermitAnything", optional.stdout)

        self.doc.update(coverage="incomplete", omissions=1)
        seal(self.doc, self.grant)
        refused = self.cli("preview", *args, *self.knowledge_flags())
        self.assertEqual(refused.returncode, 2)
        self.assertEqual(json.loads(refused.stdout)["status"], "incomplete")
