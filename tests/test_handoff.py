"""Verify byte preservation and refusal modes through the installed consumer command."""
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

from qualify_invoice import FIXTURE, ROOT, TASK_SUITE, collect_pair, command, completed, digest, freeze, git


GOLDEN = ROOT / "fixtures" / "manager-m1" / "v1"
PINS = {
    "candidate": ("c035d22aab10b221b23153328a3067514f89b4ab46dc542981450457d85f459e",
                  "a5f572467ed185a4102ca7caa0dca651895097df5575819a12fddfe33e3fc603"),
    "baseline": ("5349c0a51a645f5dc494cec981c46dff3bc0700083d8ba8b78e956130e866541",
                 "bd714e088be5269cd43833e945d8c5e25d7b30f75f6bdc607d50dc3ac6618c59"),
}


def verify(out, plan_sha, export_sha, candidate=None, suite=TASK_SUITE):
    return command("verify-export", "--bundle", out / "bundle", "--candidate", candidate or out / "candidate.json",
                   "--export", out / "export.json", "--export-sha256", export_sha, "--plan-sha256", plan_sha, *suite)


class NativeHandoff(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()

    def assert_refused(self, result, reason=None):
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        record = json.loads(result.stdout)
        self.assertEqual(record["status"], "blocked")
        if reason:
            self.assertIn(reason, record["error"])

    def test_m1_vectors_match_native_verification_and_independent_reader(self):
        vectors = json.loads((GOLDEN / "vectors.json").read_bytes())
        self.assertEqual(vectors["version"], 1)
        self.assertEqual(set(vectors["cases"]), set(PINS))
        self.assertIn(vectors["producer_commit"], (GOLDEN / "README.md").read_text(encoding="utf-8"))
        self.assertEqual((vectors["candidate_schema"], vectors["export_schema"]),
                         ("sensei.candidate/1.0", "sensei.qa/1.0"))

        # The independent reader uses only the documented v1 JSON profile and files.
        def normalized(value):
            raw = json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False, separators=(",", ":"))
            return hashlib.sha256(raw.encode("utf-8")).hexdigest()

        for name, case in vectors["cases"].items():
            with self.subTest(name=name):
                out = GOLDEN / name
                plan_sha, export_sha = PINS[name]
                paths = ("candidate.json", "export.json", "bundle/plan.json", "bundle/receipt.json",
                         "bundle/manifest.json", "bundle/COMPLETE")
                self.assertEqual(case["sha256"], {p: digest(out / p) for p in paths})
                self.assertEqual((case["sha256"]["bundle/plan.json"], case["sha256"]["export.json"]),
                                 (plan_sha, export_sha))
                plan = json.loads((out / "bundle/plan.json").read_bytes())
                candidate = json.loads((out / "candidate.json").read_bytes())
                fixtures = {f["path"]: f["sha256"] for c in plan["checks"] for f in c["fixtures"]}
                self.assertEqual(candidate["schema"], vectors["candidate_schema"])
                self.assertEqual(candidate["fixture_sha256"], normalized(fixtures))
                self.assertEqual(candidate["environment_sha256"], normalized(plan["environment"]))
                self.assertEqual(candidate["untracked_sha256"], normalized([]))
                self.assertEqual(normalized(candidate), case["candidate_normalized_sha256"])
                self.assertNotEqual(case["candidate_normalized_sha256"], case["sha256"]["candidate.json"])

                replay = verify(out, plan_sha, export_sha)
                self.assertEqual(replay.returncode, case["verify_exit"])
                self.assertEqual(replay.stdout, (out / "export.json").read_bytes())
                export = json.loads(replay.stdout)
                self.assertEqual(export["schema"], vectors["export_schema"])
                self.assertEqual(export["candidate"], candidate)
                for field in ("workflow_id", "task_id", "suite"):
                    self.assertEqual(export[field], vectors[field])
                check, = export["checks"]
                native, = json.loads((out / "bundle/receipt.json").read_bytes())["checks"]
                self.assertEqual(native["exit_code"], case["check_exit"])
                self.assertEqual((check["id"], check["outcome"]), (case["check_id"], case["outcome"]))
                self.assertEqual(check["observed"]["printed_total_cents"], case["observed_cents"])
                self.assertEqual(export["verdict"], case["verdict"])
                self.assertEqual(vectors["proposed_result"]["by_verdict"][export["verdict"]],
                                 {"assessment": case["verdict"], "gate_exit": case["gate_exit"]})
                gate = completed("gate", "--bundle", out / "bundle", code=case["gate_exit"])
                self.assertEqual(json.loads(gate)["verdict"], case["verdict"])

    def test_mixed_invoice_outcomes_survive_offline_replay(self):
        # One frozen baseline. Both checkers report success, but only the cart
        # calculation agrees with the expected total after applying quantities.
        repo = self.root / "product"
        shutil.copytree(FIXTURE / "product", repo)
        # Keep the extra checker out of the product tree shared by the archived commits.
        self.assertFalse((repo / "check_cart.py").exists())
        shutil.copyfile(FIXTURE / "check_cart.py", repo / "check_cart.py")
        git(repo, "init", "--object-format=sha1", "-q")
        git(repo, "add", ".")
        git(repo, "commit", "-qm", "Baseline invoice and independent cart check")
        cart = {"id": "cart-total", "required": True, "argv": [sys.executable, "check_cart.py"],
                "expected": {"cart_cents": 725}, "fixtures": ["check_cart.py", "cart.json"], "timeout_seconds": 10}
        out = self.root / "producer"
        run = freeze(repo, out, extra_checks=[cart])
        plan_sha = digest(out / "plan.json")
        candidate = self.root / "expected-candidate.json"
        completed("candidate", "--plan", out / "plan.json", "--base-commit", git(repo, "rev-parse", "HEAD"),
                  "--out", candidate)
        expected_candidate = json.loads(candidate.read_bytes())
        completed(*run)
        raw = completed("export", "--bundle", out / "bundle", "--candidate", candidate, *TASK_SUITE)
        (out / "export.json").write_bytes(raw)
        export_sha = hashlib.sha256(raw).hexdigest()
        receipt_sha = digest(out / "bundle/receipt.json")

        repo.rename(self.root / "offline")
        retained = out.rename(self.root / "retained")
        replay = verify(retained, plan_sha, export_sha, candidate=candidate)
        self.assertEqual(replay.returncode, 0, replay.stdout + replay.stderr)
        self.assertEqual(replay.stdout, raw)
        result = json.loads(replay.stdout)
        self.assertEqual(result["candidate"], expected_candidate)
        receipt_bytes = (retained / "bundle/receipt.json").read_bytes()
        self.assertEqual(hashlib.sha256(receipt_bytes).hexdigest(), receipt_sha)
        receipt = json.loads(receipt_bytes)
        self.assertCountEqual([(c["id"], c["exit_code"], c["reported_status"], c["status"], c["reason"])
                               for c in receipt["checks"]],
                              [("invoice-total", 0, "passed", "failed", "expected_mismatch"),
                               ("cart-total", 0, "passed", "passed", None)])
        self.assertEqual(result["native_receipt"]["sha256"], receipt_sha)
        self.assertEqual(result["coverage"], {"required": 2, "executed": 2, "not_run": 0})

        mapping = json.loads((GOLDEN / "vectors.json").read_bytes())["proposed_result"]
        fields = mapping["fields"]
        for field, key in (("execution", "execution_status"), ("assessment", "verdict")):
            self.assertEqual(fields[field], key)
            self.assertIn(key, result)
        self.assertEqual((result[fields["execution"]], result[fields["assessment"]]), ("completed", "failed"))
        self.assertEqual(mapping["by_verdict"][result["verdict"]], {"assessment": "failed", "gate_exit": 1})

        for key in ("id", "outcome"):
            self.assertEqual(fields[f"criteria[].{key}"], f"checks[].{key}")
        check_id = fields["criteria[].id"].removeprefix("checks[].")
        outcome = fields["criteria[].outcome"].removeprefix("checks[].")
        criteria = []
        for check in result["checks"]:
            self.assertIn(check_id, check)
            self.assertIn(outcome, check)
            self.assertEqual((check["execution"], check["evidence_refs"]), ("completed", [receipt_sha]))
            criteria.append((check[check_id], check[outcome]))
        self.assertCountEqual(criteria, [("invoice-total", "failed"), ("cart-total", "passed")])

        checks = {c["id"]: c for c in result["checks"]}
        invoice = checks["invoice-total"]
        for key in ("printed_total_cents", "stored_total_cents"):
            self.assertEqual((invoice["expected"][key], invoice["observed"][key]), (725, 325))
        self.assertEqual(checks["cart-total"]["observed"], {"cart_cents": 725})

        gate = json.loads(completed("gate", "--bundle", retained / "bundle", code=1))
        self.assertEqual(gate["verdict"], "failed")
        self.assertCountEqual([(c["id"], c["status"]) for c in gate["checks"]], criteria)

    @staticmethod
    def incomplete_invoice(root):
        repo = root / "product"
        shutil.copytree(FIXTURE / "product", repo)
        (repo / "invoice.py").write_text("raise SystemExit(5)\n", encoding="utf-8")
        git(repo, "init", "--object-format=sha1", "-q")
        git(repo, "add", ".")
        git(repo, "commit", "-qm", "No usable invoice observation")
        out = root / "result"
        completed(*freeze(repo, out))
        candidate = out / "candidate.json"
        completed("candidate", "--plan", out / "plan.json", "--base-commit", git(repo, "rev-parse", "HEAD"),
                  "--out", candidate)
        raw = completed("export", "--bundle", out / "bundle", "--candidate", candidate, *TASK_SUITE)
        (out / "export.json").write_bytes(raw)
        return out, raw

    def test_verified_incomplete_export_is_not_a_behavioral_pass(self):
        mapping = json.loads((GOLDEN / "vectors.json").read_bytes())["proposed_result"]
        self.assertEqual((mapping["schema"], mapping["task_role"]), ("sensei.result/1.0", "qa"))
        self.assertEqual(mapping["by_verdict"]["incomplete"], {"assessment": "incomplete", "gate_exit": 2})
        self.assertEqual(mapping["verified_export_exit"], 0)
        out, raw = self.incomplete_invoice(self.root)
        replay = verify(out, digest(out / "plan.json"), digest(out / "export.json"))
        self.assertEqual((replay.returncode, replay.stdout), (mapping["verified_export_exit"], raw))
        result = json.loads(raw)
        check, = result["checks"]
        self.assertEqual((result["workflow_id"], result["task_id"], result["suite"], check["id"]),
                         ("cart-pilot", "qa", "invoice-total", "invoice-total"))
        self.assertEqual(result["candidate_commit"], git(self.root / "product", "rev-list", "--max-parents=0", "HEAD"))
        self.assertEqual((result["execution_status"], result["verdict"], check["outcome"]),
                         ("completed", "incomplete", "blocked"))
        gate = completed("gate", "--bundle", out / "bundle", code=mapping["by_verdict"]["incomplete"]["gate_exit"])
        self.assertEqual(json.loads(gate)["verdict"], "incomplete")

    def test_standalone_transfer_distinguishes_unfinished_from_incomplete(self):
        received = self.root / "received"
        received.mkdir()
        bundle = received / "bundle"
        candidate = self.root / "expected-candidate.json"
        with tempfile.TemporaryDirectory() as producer:
            out, raw = self.incomplete_invoice(Path(producer).resolve())
            plan_sha, export_sha = digest(out / "plan.json"), digest(out / "export.json")
            shutil.copyfile(out / "candidate.json", candidate)
            shutil.copyfile(out / "export.json", received / "export.json")
            shutil.copytree(out / "bundle", bundle, ignore=shutil.ignore_patterns("COMPLETE"))
            marker = (out / "bundle" / "COMPLETE").read_bytes()

        # The producer and checkout are gone. Only the last file is still in transit.
        def snapshot():
            entries = list(received.rglob("*"))
            files = {p.relative_to(received): digest(p) for p in entries if p.is_file()}
            directories = {p.relative_to(received) for p in entries if p.is_dir()}
            return digest(candidate), files, directories

        partial = snapshot()

        def assert_unfinished(reply):
            self.assert_refused(reply, "unfinished bundle")
            self.assertEqual(json.loads(reply.stdout)["verdict"], "blocked")
            self.assertEqual(snapshot(), partial)

        for operation in ("report", "gate"):
            assert_unfinished(command(operation, "--bundle", bundle))
        assert_unfinished(verify(received, plan_sha, export_sha, candidate=candidate))

        # Both gates exit 2. Only this one can report a verified behavioral verdict.
        (bundle / "COMPLETE").write_bytes(marker)
        retained = snapshot()
        replay = verify(received, plan_sha, export_sha, candidate=candidate)
        self.assertEqual((replay.returncode, replay.stdout), (0, raw))
        self.assertEqual(snapshot(), retained)
        report = completed("report", "--bundle", bundle)
        self.assertEqual(snapshot(), retained)
        self.assertEqual(completed("gate", "--bundle", bundle, code=2), report)
        self.assertEqual(snapshot(), retained)
        value = json.loads(report)
        self.assertEqual((value["execution_status"], value["verdict"]), ("completed", "incomplete"))
        self.assertEqual(value["checks"], [{"id": "invoice-total", "status": "blocked", "required": True}])
        export = json.loads(raw)
        self.assertEqual(value["candidate_commit"], export["candidate"]["commit"])
        self.assertEqual(value["receipt"]["sha256"], export["native_receipt"]["sha256"])
        self.assertEqual(value["plan_sha256"], plan_sha)
        self.assertEqual(value["bundle"], str(bundle))

    def test_live_source_profile_refuses_dirty_untracked_links_and_sha256(self):
        for kind, reason in (("dirty", "bytes differ from HEAD"), ("untracked", "untracked files"),
                             ("symlink", "symlink or gitlink"), ("gitlink", "symlink or gitlink"),
                             ("sha256", "candidate_commit")):
            with self.subTest(kind=kind):
                repo = self.root / kind
                repo.mkdir()
                git(repo, "init", "--object-format=" + ("sha256" if kind == "sha256" else "sha1"), "-q")
                checker = repo / "check.py"
                checker.write_text("raise AssertionError('planning never executes a check')\n", encoding="utf-8")
                git(repo, "add", "check.py")
                git(repo, "commit", "-qm", "Clean source")
                if kind == "dirty":
                    checker.write_text("raise AssertionError('changed')\n", encoding="utf-8")
                elif kind == "untracked":
                    (repo / "extra").touch()
                elif kind == "symlink":
                    (repo / "linked").symlink_to("check.py")
                    git(repo, "add", "linked")
                    git(repo, "commit", "-qm", "Tracked symlink")
                elif kind == "gitlink":
                    git(repo, "update-index", "--add", "--cacheinfo", "160000", git(repo, "rev-parse", "HEAD"), "sub")
                    git(repo, "commit", "-qm", "Tracked gitlink")
                spec = {"version": 1, "workflow_id": "source-profile", "repository": str(repo),
                        "candidate_commit": git(repo, "rev-parse", "HEAD"),
                        "checks": [{"id": "check", "required": True, "argv": [sys.executable, "check.py"],
                                    "expected": {}, "fixtures": ["check.py"], "timeout_seconds": 10}]}
                source = self.root / (kind + ".json")
                source.write_text(json.dumps(spec), encoding="utf-8")
                plan = self.root / (kind + "-plan.json")
                self.assert_refused(command("plan", "--spec", source, "--out", plan), reason)
                self.assertFalse(plan.exists())

    def test_versioned_goldens_preserve_exact_bytes(self):
        readme = (GOLDEN / "README.md").read_text(encoding="utf-8")
        for name, (plan_sha, export_sha) in PINS.items():
            with self.subTest(name=name):
                out = self.root / name
                shutil.copytree(GOLDEN / name, out)
                raw = (out / "export.json").read_bytes()
                self.assertEqual(hashlib.sha256(raw).hexdigest(), export_sha)
                self.assertEqual(digest(out / "bundle" / "plan.json"), plan_sha)
                for pin in (export_sha, plan_sha):
                    self.assertIn(f"`{pin}`", readme)
                for _ in range(2):
                    result = verify(out, plan_sha, export_sha)
                    self.assertEqual(result.returncode, 0, result.stdout)
                    self.assertEqual(result.stdout, raw)
                record = json.loads(raw)
                for key, file in (("manifest", "manifest.json"), ("native_receipt", "receipt.json")):
                    path = out / "bundle" / file
                    self.assertEqual(digest(path), record[key]["sha256"])
                    self.assertEqual(path.stat().st_size, record[key]["bytes"])
                    if name == "candidate":
                        self.assertIn(f"`{digest(path)}`", readme)
                # Preserve even a differently formatted pinned copy, including its final CRLF.
                alternate = (json.dumps(record, indent=2) + "\r\n").encode("utf-8")
                (out / "export.json").write_bytes(alternate)
                replay = verify(out, plan_sha, hashlib.sha256(alternate).hexdigest())
                self.assertEqual(replay.returncode, 0, replay.stdout)
                self.assertEqual(replay.stdout, alternate)

    def test_full_relocation_after_producer_disappears(self):
        producer = self.root / "producer"
        producer.mkdir()
        repo = collect_pair(producer)
        source = producer / "candidate"
        raw = (source / "export.json").read_bytes()
        plan_sha = digest(source / "bundle" / "plan.json")
        export_sha = digest(source / "export.json")
        out = self.root / "consumer"
        shutil.copytree(source, out)
        producer.rename(self.root / "archived")
        self.assertFalse(repo.exists())
        self.assertFalse(Path(json.loads(raw)["native_receipt"]["path"]).exists())
        result = verify(out, plan_sha, export_sha)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(result.stdout, raw)
        self.assertEqual(json.loads(completed("gate", "--bundle", out / "bundle"))["verdict"], "passed")

    def test_live_candidate_and_export_require_an_exact_base_commit_object(self):
        repo = collect_pair(self.root)
        out = self.root / "candidate"
        expected = (out / "candidate.json").read_bytes()
        base = json.loads(expected)["base_commit"]
        confirmed = self.root / "confirmed-candidate.json"
        completed("candidate", "--plan", out / "bundle" / "plan.json",
                  "--base-commit", base, "--out", confirmed)
        self.assertEqual(confirmed.read_bytes(), expected)
        git(repo, "tag", "-a", "fixture-base", "-m", "Disposable test tag", base)

        for kind, object_id in (
                ("tree", git(repo, "rev-parse", f"{base}^{{tree}}")),
                ("blob", git(repo, "rev-parse", f"{base}:cart.json")),
                ("tag", git(repo, "rev-parse", "refs/tags/fixture-base")),
                ("missing", "0" * 40),
                ("malformed", "not-an-object")):
            with self.subTest(kind=kind):
                if kind in ("tree", "blob", "tag"):
                    self.assertEqual(git(repo, "cat-file", "-t", object_id), kind)
                dest = self.root / f"{kind}-candidate.json"
                self.assert_refused(command("candidate", "--plan", out / "bundle" / "plan.json",
                                            "--base-commit", object_id, "--out", dest), "base commit")
                self.assertFalse(dest.exists())
                if kind != "malformed":
                    dest.write_text(json.dumps(json.loads(expected) | {"base_commit": object_id}), encoding="utf-8")
                    self.assert_refused(command("export", "--bundle", out / "bundle", "--candidate", dest,
                                                *TASK_SUITE), "base commit")

    def test_stale_plan_and_wrong_candidate_or_task(self):
        out = GOLDEN / "candidate"
        plan_sha, export_sha = PINS["candidate"]
        self.assert_refused(verify(out, PINS["baseline"][0], export_sha), "plan")
        for field in ("repository", "base_commit", "commit", "tree", "diff_sha256",
                      "environment_sha256", "fixture_sha256", "untracked_sha256", "dirty"):
            with self.subTest(field=field):
                shared = json.loads((out / "candidate.json").read_bytes())
                if field == "repository":
                    shared[field] += "-other"
                elif field == "dirty":
                    shared[field] = True
                else:
                    shared[field] = "0" * len(shared[field])
                candidate = self.root / "wrong.json"
                candidate.write_text(json.dumps(shared), encoding="utf-8")
                self.assert_refused(verify(out, plan_sha, export_sha, candidate=candidate))
        self.assert_refused(verify(out, plan_sha, export_sha, suite=("--task-id", "other", "--suite", "invoice-total")))
        self.assert_refused(verify(out, plan_sha, export_sha, suite=("--task-id", "qa", "--suite", "other")))

    def test_independent_pins_distinguish_two_complete_handoffs(self):
        baseline, candidate = GOLDEN / "baseline", GOLDEN / "candidate"
        plan_sha, export_sha = PINS["candidate"]
        # Both sets are valid, but each belongs to a different revision.
        self.assert_refused(verify(baseline, plan_sha, export_sha), "export digest")
        self.assert_refused(verify(baseline, plan_sha, PINS["baseline"][1]), "reviewed plan")
        self.assert_refused(verify(candidate, plan_sha, export_sha, candidate=baseline / "candidate.json"),
                            "shared candidate")

    def test_ordinary_transfer_requires_directories_and_regular_files(self):
        plan_sha, export_sha = PINS["candidate"]
        for kind in ("bundle", "evidence", "metadata", "log", "unexpected-directory"):
            with self.subTest(kind=kind):
                out = self.root / kind
                shutil.copytree(GOLDEN / "candidate", out)
                bundle = out / "bundle"
                if kind == "unexpected-directory":
                    (bundle / "evidence" / "notes").mkdir()
                else:
                    paths = {"bundle": bundle, "evidence": bundle / "evidence",
                             "metadata": bundle / "COMPLETE", "log": next((bundle / "evidence").glob("*.stdout.log"))}
                    path = paths[kind]
                    copy = out / "fixture-copy"
                    path.rename(copy)
                    path.symlink_to(copy, target_is_directory=copy.is_dir())
                self.assert_refused(verify(out, plan_sha, export_sha))

    def test_missing_required_and_changed_artifacts(self):
        plan_sha, export_sha = PINS["candidate"]
        for mode in ("missing-log", "changed-log", "missing-receipt", "marker", "export-bytes",
                     "extra-file", "extra-log", "stale-marker", "receipt-plan",
                     "missing-check", "different-ref", "coverage", "outcome"):
            with self.subTest(mode=mode):
                out = self.root / mode
                shutil.copytree(GOLDEN / "candidate", out)
                path = out / "export.json"
                value = json.loads(path.read_bytes())
                pin = export_sha
                if mode in ("missing-log", "changed-log"):
                    log, = (out / "bundle" / "evidence").glob("*.stdout.log")
                    if mode == "missing-log":
                        log.unlink()
                    else:
                        log.write_bytes(b"changed\n")
                elif mode == "missing-receipt":
                    (out / "bundle" / "receipt.json").unlink()
                elif mode == "marker":
                    (out / "bundle" / "COMPLETE").write_text("{}", encoding="utf-8")
                elif mode in ("extra-file", "extra-log"):
                    directory = out / "bundle" if mode == "extra-file" else out / "bundle" / "evidence"
                    (directory / "notes.txt").write_text("unlisted fixture note", encoding="utf-8")
                elif mode == "stale-marker":
                    marker = {"version": 1, "kind": "qa_run_marker", "state": "running",
                              "started_at": "earlier-run", "plan_sha256": plan_sha}
                    (out / "bundle" / "IN_PROGRESS").write_text(json.dumps(marker), encoding="utf-8")
                elif mode == "receipt-plan":
                    receipt_file = out / "bundle" / "receipt.json"
                    receipt = json.loads(receipt_file.read_bytes())
                    receipt["plan_sha256"] = PINS["baseline"][0]
                    receipt_file.write_text(json.dumps(receipt), encoding="utf-8")
                elif mode == "export-bytes":
                    path.write_bytes(path.read_bytes() + b"\n")
                else:
                    if mode == "missing-check":
                        value["checks"] = []
                    elif mode == "different-ref":
                        value["manifest"]["path"] = "/unrelated/manifest.json"
                    elif mode == "coverage":
                        value["coverage"]["required"] = 0
                    else:
                        value["checks"][0]["outcome"] = "skipped"
                    path.write_text(json.dumps(value), encoding="utf-8")
                    # Exercise semantic validation even when this file's own digest is valid.
                    pin = digest(path)
                self.assert_refused(verify(out, plan_sha, pin))
