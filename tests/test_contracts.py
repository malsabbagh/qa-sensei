"""Independent Draft 2020-12 conformance for every shipped contract."""
import copy
from importlib.metadata import distribution
from importlib.resources import files
import json
from pathlib import Path
import shutil
import sysconfig
import tempfile
import unittest

from jsonschema import Draft202012Validator

import qasensei
import qasensei_contracts
from qasensei_contracts import Invalid, PUBLIC, standalone, validate
from test_handoff import GOLDEN
from qualify_invoice import CLI, FIXTURE, completed, digest, freeze, git


def read(path):
    return json.loads(path.read_bytes())


class ContractConformance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        repo = root / "product"
        shutil.copytree(FIXTURE / "product", repo)
        git(repo, "init", "-q", "--object-format=sha1")
        git(repo, "add", ".")
        git(repo, "commit", "-qm", "Conformance")
        out = root / "run"
        args = freeze(repo, out)
        plan = read(out / "plan.json")
        run = json.loads(completed(*args))
        plan_result = completed("plan", "--spec", out / "spec.json", "--out", out / "second-plan.json")
        candidate_result = completed("candidate", "--plan", out / "plan.json",
                                     "--base-commit", plan["candidate"]["commit"], "--out", out / "candidate.json")
        b = out / "bundle"
        receipt = read(b / "receipt.json")
        cls.samples = {
            "spec": plan["spec"], "observation": read(b / receipt["checks"][0]["stdout"]["path"]),
            "plan": plan, "receipt": receipt, "manifest": read(b / "manifest.json"),
            "running-marker": {"version": 1, "kind": "qa_run_marker", "state": "running",
                               "started_at": receipt["started_at"], "plan_sha256": digest(b / "plan.json")},
            "complete-marker": read(b / "COMPLETE"), "candidate": read(out / "candidate.json"),
            "artifact-ref": read(GOLDEN / "candidate" / "export.json")["native_receipt"],
            "export": read(GOLDEN / "candidate" / "export.json"), "plan-result": json.loads(plan_result),
            "candidate-result": json.loads(candidate_result), "run-result": run,
            "report": json.loads(completed("report", "--bundle", b)),
            "blocked": json.loads(completed("report", "--bundle", root / "missing", code=2)),
            "capabilities": json.loads(completed("capabilities", "--json")),
        }

    def test_console_and_imports_use_the_installed_wheel(self):
        dist = distribution("qa-sensei")
        installed = Path(sysconfig.get_path("purelib")).resolve()
        for module, member in ((qasensei, "qasensei.py"), (qasensei_contracts, "qasensei_contracts/__init__.py")):
            path = Path(module.__file__).resolve()
            self.assertTrue(path.is_relative_to(installed), path)
            self.assertEqual(path, dist.locate_file(member).resolve())
        entry, = dist.entry_points.select(group="console_scripts", name="qa-sensei")
        self.assertIs(entry.load(), qasensei.main)
        self.assertIn(CLI.resolve(), {Path(dist.locate_file(member)).resolve()
                                     for member in dist.files if member.name == "qa-sensei"})
        self.assertEqual(self.samples["receipt"]["runner_sha256"], digest(Path(qasensei.__file__)))

    def test_offline_public_schemas_match_runtime_and_reject_closed_shape_violations(self):
        self.assertEqual(set(self.samples), set(PUBLIC))
        for name, sample in self.samples.items():
            with self.subTest(name=name):
                doc = files("qasensei_contracts").joinpath("v1").joinpath(f"{name}.schema.json")
                published = json.loads(doc.read_bytes())
                self.assertEqual(published, standalone(name))
                self.assertEqual(published, json.loads(completed("schema", name)))
                Draft202012Validator.check_schema(published)
                standard = Draft202012Validator(published)
                standard.validate(sample)
                validate(name, sample)
                for invalid in ({**sample, "unexpected": True},
                                {k: v for k, v in sample.items() if k != next(iter(sample))}, []):
                    self.assertFalse(standard.is_valid(invalid))
                    with self.assertRaises(Invalid):
                        validate(name, invalid)

    def test_nested_types_versions_safe_paths_and_bounds(self):
        cases = [
            ("spec", ("version",), True), ("spec", ("candidate_commit",), "a" * 40 + "\n"),
            ("spec", ("checks", 0, "required"), 1), ("spec", ("checks", 0, "timeout_seconds"), 61),
            ("spec", ("checks", 0, "fixtures"), ["one/../two"]), ("spec", ("checks", 0, "fixtures"), ["/cart.json"]),
            ("spec", ("checks", 0, "fixtures"), ["one//two"]),
            ("spec", ("checks", 0, "argv"), ["python", "check_invoice.py"]),
            ("plan", ("environment", "dependencies"), [["no-version"]]),
            ("plan", ("checks", 0, "executable", "size"), -1),
            ("receipt", ("checks", 0, "exit_code"), False), ("receipt", ("counts", "passed"), True),
            ("manifest", ("artifacts", 0, "path"), "../plan.json"),
            ("observation", ("status",), "pass"), ("candidate", ("dirty",), 0),
            ("candidate", ("schema",), "sensei.candidate/2.0"), ("export", ("schema",), "sensei.qa/2.0"),
            ("export", ("native_receipt", "bytes"), -1), ("export", ("coverage", "executed"), False),
        ]
        for name, path, value in cases:
            with self.subTest(name=name, path=path):
                obj = copy.deepcopy(self.samples[name])
                parent = obj
                for key in path[:-1]:
                    parent = parent[key]
                parent[path[-1]] = value
                self.assertFalse(Draft202012Validator(standalone(name)).is_valid(obj))
                with self.assertRaises(Invalid):
                    validate(name, obj)
