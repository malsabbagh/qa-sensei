"""Isolation tests for the QA-Sensei agent skills.

Each test copies one skill folder into an empty Git project with an empty HOME and a minimal
environment, then runs the shell blocks written in that folder against the installed wheel.
They test the documented commands, not whether an agent selects the right skill.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest

from qasensei_v2.contracts import validate_v2
from qualify_invoice import CLI

ROOT = Path(__file__).resolve().parent.parent
SKILLS = ROOT / ".agents" / "skills"
NAMES = ("qa-sensei-plan", "qa-sensei-run", "qa-sensei-verify")
VERIFY_ASSETS = SKILLS / "qa-sensei-verify" / "assets"
GIT_ENV = {
    "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_AUTHOR_NAME": "Skill Test", "GIT_AUTHOR_EMAIL": "skill@example.invalid",
    "GIT_COMMITTER_NAME": "Skill Test", "GIT_COMMITTER_EMAIL": "skill@example.invalid",
}


def blocks(path, language="sh"):
    """Fenced blocks of one language, including blocks indented inside list items."""
    found = re.findall(rf"^([ \t]*)```{language}\n(.*?)^\1```$", path.read_text(encoding="utf-8"), re.M | re.S)
    return [textwrap.dedent(body) for _, body in found]


def snapshot(root):
    return {
        str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None
        for path in sorted(root.rglob("*"))
    }


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(path):
    return json.loads(path.read_bytes())


def json_lines(text):
    return [json.loads(line) for line in text.splitlines() if line.startswith("{")]


def refusals(text):
    """The code (v2) or error (v1) of every blocked result, in order."""
    return [r.get("code", r.get("error")) for r in json_lines(text) if r.get("status") == "blocked"]


def exits(text):
    return [int(line.split()[1]) for line in text.splitlines() if re.fullmatch(r"exit \d+", line)]


class Isolated(unittest.TestCase):
    NAME = None

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.project = self.root / "project"
        self.skill = self.project / ".agents" / "skills" / self.NAME
        shutil.copytree(SKILLS / self.NAME, self.skill)
        for name in ("home", "work", "tmp"):
            (self.root / name).mkdir()
        self.home, self.work = self.root / "home", self.root / "work"
        self.env = {
            "HOME": str(self.home), "TMPDIR": str(self.root / "tmp"), "LC_ALL": "C",
            "PATH": os.pathsep.join([str(CLI.parent), str(Path(sys.executable).parent), "/usr/bin", "/bin"]),
            "QA_PY": sys.executable, "WORK": str(self.work), **GIT_ENV,
        }
        self.git("init", "-q")
        self.git("add", "-f", ".")
        self.git("commit", "-qm", "Only the skill folder")

    def git(self, *args, cwd=None):
        result = subprocess.run(["git", *args], cwd=cwd or self.project, env={**self.env}, capture_output=True,
                                text=True, check=True, timeout=60)
        return result.stdout.strip()

    def sh(self, script, **env):
        return subprocess.run(["/bin/sh", "-c", "set -eu\n" + script], cwd=self.project,
                              env={**self.env, **env}, capture_output=True, text=True, timeout=600)

    def project_state(self):
        return (self.git("status", "--porcelain", "--untracked-files=all"), self.git("rev-parse", "HEAD"),
                self.git("for-each-ref"), snapshot(self.project / ".agents"))

    def run_examples(self):
        before = self.project_state()
        result = self.sh("".join(blocks(self.skill / "references" / "examples.md")))
        self.assertEqual(result.returncode, 0, result.stdout[-6000:] + result.stderr[-6000:])
        self.assertEqual(self.project_state(), before, "examples must not modify the project or skill")
        self.assertEqual(os.listdir(self.home), [])
        return result.stdout

    def check_prerequisites_block(self):
        text = (self.skill / "SKILL.md").read_text(encoding="utf-8")
        section = text.split("## Before you start\n", 1)[1].split("\n## ", 1)[0]
        (block,) = re.findall(r"^```sh\n(.*?)^```$", section, re.M | re.S)
        # Without the tool the check stops at its first line and writes nothing.
        before = self.project_state()
        missing = self.sh(block, PATH="/usr/bin:/bin")
        self.assertNotEqual(missing.returncode, 0, missing.stdout)
        self.assertEqual(missing.stdout, "")
        self.assertEqual(self.project_state(), before)
        self.assertEqual((os.listdir(self.home), os.listdir(self.work)), ([], []))
        result = self.sh(block)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


class PlanSkillTests(Isolated):
    NAME = "qa-sensei-plan"

    def test_examples_plan_without_dispatching_checks_and_refuse_unsafe_requests(self):
        self.check_prerequisites_block()
        output = self.run_examples()
        self.assertEqual(refusals(output), [
            "candidate has untracked files", "approval_digest_mismatch", "non_waivable_deferral",
            "fixture_hash_mismatch", "unknown_profile", "stage_mismatch",
        ])
        self.assertEqual(exits(output), [2] * 6)

        # Zero check dispatches, no execution evidence, and no output from any refused command.
        for pattern in ("**/dispatch.log", "**/COMPLETE", "**/IN_PROGRESS", "**/.qasensei-journal-*"):
            self.assertEqual(list(self.work.glob(pattern)), [], pattern)
        notes = self.work / "notes"
        for refused in ("dirty/plan.json", "notes/oracle-changed.json", "notes/oracle-deferred.json",
                        "notes/oracle-fixture.json", "notes/plan-double.json", "notes/plan-stage.json"):
            self.assertFalse((self.work / refused).exists(), refused)

        # No product edits: the candidate is clean at the planned commit; the dirty file is untouched.
        spec = load(self.work / "cart" / "spec.json")
        product = Path(spec["repository"])
        self.assertEqual(self.git("rev-parse", "HEAD", cwd=product), spec["candidate_commit"])
        self.assertEqual(self.git("status", "--porcelain", "--untracked-files=all", cwd=product), "")
        dirty = self.work / "dirty" / "product"
        self.assertEqual(self.git("status", "--porcelain", "--untracked-files=all", cwd=dirty), "?? notes.txt")
        self.assertEqual((dirty / "notes.txt").read_text(), "scratch\n")

        # The v1 plan freezes the one check; the candidate handoff names the same commit.
        plan = load(self.work / "cart" / "plan.json")
        self.assertEqual([(c["id"], c["expected"]) for c in plan["spec"]["checks"]],
                         [("REQ-CART-1", {"total_cents": 725})])
        self.assertEqual(load(self.work / "cart" / "candidate.json")["commit"], spec["candidate_commit"])

        # The preview explains the open decision, then which check proves which requirement.
        unresolved, reviewed = load(notes / "preview-open.json"), load(notes / "preview.json")
        self.assertFalse(unresolved["valid_for_freeze"])
        self.assertEqual(len(unresolved["questions"]), 1)
        self.assertEqual({r["criterion_id"]: r["criterion_plan_status"] for r in unresolved["coverage"]}["C-sync"],
                         "unmapped")
        self.assertTrue(reviewed["valid_for_freeze"])
        self.assertEqual({r["criterion_id"]: r["check_ids"] for r in reviewed["coverage"]},
                         {"C-boot": ["CHK-boot"], "C-save": ["CHK-save"], "C-restart": ["CHK-restart"], "C-sync": []})
        # Freezing these inputs reproduces the frozen oracle bundled with the run skill byte for byte.
        frozen = SKILLS / "qa-sensei-run" / "assets" / "notes" / "oracle.json"
        self.assertEqual((notes / "oracle.json").read_bytes(), frozen.read_bytes())
        premerge, landed = load(notes / "plan-premerge.json"), load(notes / "plan-landed.json")
        self.assertEqual((premerge["obligation_id"], premerge["stage"]), ("OBL-persist", "pre_merge"))
        self.assertEqual((landed["obligation_id"], landed["stage"]), ("OBL-persist-landed", "landed"))
        self.assertEqual({c["check_id"]: c["criterion_ids"] for c in premerge["checks"]},
                         {"CHK-boot": ["C-boot"], "CHK-save": ["C-save"], "CHK-restart": ["C-restart"]})

        # Repeating a planning command keeps the earlier plan.
        digest = sha(self.work / "cart" / "plan.json")
        again = self.sh(f"qa-sensei plan --spec {shlex.quote(str(self.work / 'cart' / 'spec.json'))} "
                        f"--out {shlex.quote(str(self.work / 'cart' / 'plan.json'))}")
        self.assertEqual((again.returncode, refusals(again.stdout)), (2, ["output already exists"]))
        self.assertEqual(sha(self.work / "cart" / "plan.json"), digest)


class RunSkillTests(Isolated):
    NAME = "qa-sensei-run"

    def receipt(self, name, bundle="bundle"):
        return load(self.work / name / bundle / "receipt.json")

    def journals(self, name):
        return sorted((self.work / name).glob(".qasensei-journal-*.json"))

    def test_examples_execute_once_report_holds_and_recover_owned_resources(self):
        self.check_prerequisites_block()
        output = self.run_examples()
        self.assertEqual(exits(output), [2, 2, 2, 137, 2, 2, 2, 2, 2, 3, 1, 2, 2, 2, 3])
        self.assertEqual(refusals(output), [
            "unfinished_bundle", "output_exists", "plan_sha256_mismatch", "output_exists", "bundle already exists",
        ])

        outcome = {name: self.receipt(name) for name in ("durable", "volatile", "hang", "lingering", "stale")}
        self.assertEqual({k: (v["verdict"], v["cleanup_status"]) for k, v in outcome.items()}, {
            "durable": ("passed", "clean"), "volatile": ("failed", "clean"), "hang": ("incomplete", "clean"),
            "lingering": ("failed", "unresolved"), "stale": ("incomplete", "clean"),
        })
        checks = {k: {c["id"]: c for c in v["checks"]} for k, v in outcome.items()}
        self.assertEqual(checks["volatile"]["CHK-save"]["status"], "passed")
        self.assertEqual(checks["volatile"]["CHK-restart"]["observed"], {"found": False, "id": None, "text": None})
        self.assertEqual(checks["volatile"]["CHK-restart"]["exit_code"], 0)
        self.assertEqual({c["reason"] for c in outcome["hang"]["checks"] if c["status"] == "blocked"}, {"timeout"})
        self.assertEqual({c["status"] for c in outcome["stale"]["checks"]}, {"not_run"})
        self.assertEqual(outcome["stale"]["execution_phase"], "pre_dispatch_refused")

        # One execution per plan: repeats and refusals dispatch nothing further.
        self.assertEqual({k: len(self.journals(k)) for k in ("durable", "volatile", "hang", "lingering", "killed")},
                         {"durable": 1, "volatile": 1, "hang": 1, "lingering": 1, "killed": 1})
        self.assertEqual(self.journals("stale"), [])
        self.assertFalse((self.work / "durable" / "bundle-wrong-digest").exists())

        # Reconciliation removed only owned resources and left the recorded outcome in place.
        for name in ("lingering", "killed"):
            journal = load(self.journals(name)[0])
            self.assertEqual(journal["status"], "reconciled", name)
            self.assertFalse(os.path.lexists(journal["private_root"]), name)
            for owned in journal["owned_processes"]:
                with self.assertRaises(ProcessLookupError, msg=f"{name}: {owned['role']}"):
                    os.kill(owned["pid"], 0)
        self.assertTrue(outcome["lingering"]["unresolved_obligations"])
        self.assertFalse((self.work / "killed" / "bundle" / "COMPLETE").exists())
        self.assertTrue((self.work / "killed" / "bundle" / "IN_PROGRESS").exists())

        # v1 cart checks: one dispatch per executed case, none for the repeat or the stale candidate.
        verdicts = {c: load(self.work / f"cart-{c}" / "bundle" / "receipt.json")["verdict"]
                    for c in ("fix", "bug", "silent", "slow", "stale")}
        self.assertEqual(verdicts, {"fix": "passed", "bug": "failed", "silent": "incomplete",
                                    "slow": "incomplete", "stale": "incomplete"})
        dispatches = {p.parent.name: p.read_text().count("\n") for p in self.work.glob("cart-*/dispatch.log")}
        self.assertEqual(dispatches, {"cart-fix": 1, "cart-bug": 1, "cart-silent": 1, "cart-slow": 1})

        self.assertEqual([p for p in (self.root / "tmp").iterdir() if p.name.startswith("qasensei-pkg-")], [])

        # The inspection snippet in SKILL.md reads the same evidence without changing it.
        (snippet,) = [b for b in blocks(self.skill / "SKILL.md") if b.rstrip().endswith("' BUNDLE")]
        bundle = self.work / "durable" / "bundle"
        before = snapshot(bundle)
        result = self.sh(snippet.rstrip().removesuffix("BUNDLE") + shlex.quote(str(bundle)))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("verdict passed", result.stdout)
        self.assertEqual(snapshot(bundle), before)

    def test_interrupted_v1_run_stays_unfinished_and_is_not_repeated(self):
        work = self.work / "cart"
        made = self.sh(f'"$QA_PY" .agents/skills/qa-sensei-run/scripts/cart_candidate.py --case slow --out "{work}"\n'
                       f'qa-sensei plan --spec "{work}/spec.json" --out "{work}/plan.json"')
        self.assertEqual(made.returncode, 0, made.stdout + made.stderr)
        args = ["run", "--plan", str(work / "plan.json"), "--plan-sha256", sha(work / "plan.json"),
                "--out", str(work / "bundle")]
        # Restore SIGINT in case the test runner itself ignores it (for example a background job).
        runner = subprocess.Popen([str(CLI), *args], env=self.env, cwd=self.project,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                  preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
        deadline = time.monotonic() + 30
        while not (work / "dispatch.log").exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        runner.send_signal(signal.SIGINT)
        output, _ = runner.communicate(timeout=60)
        self.assertEqual((runner.returncode, refusals(output)), (2, ["execution interrupted; bundle unfinished"]))
        before = snapshot(work / "bundle")
        for command in (["report", "--bundle", str(work / "bundle")], ["gate", "--bundle", str(work / "bundle")], args):
            result = subprocess.run([str(CLI), *command], env=self.env, cwd=self.project, capture_output=True,
                                    text=True, timeout=60)
            self.assertEqual(result.returncode, 2, result.stdout)
        self.assertEqual(snapshot(work / "bundle"), before)
        self.assertEqual((work / "dispatch.log").read_text(), "check_total\n")


class VerifySkillTests(Isolated):
    NAME = "qa-sensei-verify"

    def test_examples_verify_relocated_evidence_and_refuse_damaged_input_without_executing(self):
        self.check_prerequisites_block()
        output = self.run_examples()
        self.assertEqual(exits(output), [1, 1, 2, 2, 2, 2, 2, 2, 2, 2])
        self.assertEqual([r if "No such file" not in r else "missing file" for r in refusals(output)], [
            "missing file", "artifact_mismatch", "unexpected file in transferred bundle", "export_sha256_mismatch",
            "pin_mismatch", "shared candidate does not match the retained plan",
        ])
        gates = [r for r in json_lines(output) if r.get("schema") == "sensei.qa.gate/2.0"]
        self.assertEqual([(g["exit_code"], g["verdict"], g["reasons"]) for g in gates], [
            (0, "passed", []), (1, "failed", ["required_check_failed"]),
            (2, "failed", ["unresolved_cleanup", "required_check_failed"]), (2, "passed", ["lineage_mismatch"]),
        ])

        # Both readbacks returned the original bytes and left the inputs unchanged.
        moved = self.work / "moved"
        self.assertEqual(snapshot(moved / "transfers"), snapshot(VERIFY_ASSETS / "transfers"))
        self.assertEqual(snapshot(moved / "retained"), snapshot(VERIFY_ASSETS / "retained"))
        for name, verdict in (("v1-pass", "passed"), ("v1-fail", "failed"), ("v2-pass", "passed"),
                              ("v2-fail", "failed"), ("v2-hold", "failed")):
            export = (moved / "transfers" / name / "export.json").read_bytes()
            self.assertEqual((self.work / f"{name}.first").read_bytes(), export, name)
            self.assertEqual((self.work / f"{name}.second").read_bytes(), export, name)
            self.assertEqual(json.loads(export)["verdict"], verdict, name)

        # Nothing was executed: no new bundle, journal or dispatch record appeared.
        self.assertEqual(len(list(self.work.glob("moved/*/*/bundle/COMPLETE"))), 10)
        self.assertEqual(len(list(self.work.glob("**/COMPLETE"))), 10)
        for pattern in ("**/dispatch.log", "**/.qasensei-journal-*", "**/IN_PROGRESS"):
            self.assertEqual(list(self.work.glob(pattern)), [], pattern)

    def test_bundled_records_match_their_schemas(self):
        for name in ("v2-pass", "v2-fail", "v2-hold"):
            validate_v2("handoff-v2", load(VERIFY_ASSETS / "retained" / name / "handoff.json"))
            validate_v2("build-receipt", load(VERIFY_ASSETS / "transfers" / name / "build-receipt.json"))

    def test_maintainer_generator_reproduces_the_bundled_outcomes(self):
        out = self.root / "generated"
        result = subprocess.run(
            [sys.executable, str(ROOT / "tests" / "make_skill_evidence.py"), "--work", str(self.root / "producer"),
             "--out", str(out)], env=self.env, capture_output=True, text=True, timeout=300)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        fields = ("verdict", "cleanup_status", "lineage_status", "optional_captures_status", "counts")
        for transfer in sorted((VERIFY_ASSETS / "transfers").iterdir()):
            expected, produced = (load(base / "export.json") for base in (transfer, out / "transfers" / transfer.name))
            self.assertEqual({f: produced.get(f) for f in fields}, {f: expected.get(f) for f in fields}, transfer.name)


class InstallTests(Isolated):
    NAME = "qa-sensei-plan"

    def test_documented_install_update_and_removal_preserve_custom_copies(self):
        documents = [(SKILLS / name / "references" / "install.md", name) for name in NAMES]
        documents.append((ROOT / "docs" / "skills.md", "qa-sensei-verify"))
        for index, (document, name) in enumerate(documents):
            with self.subTest(document=str(document.relative_to(ROOT))):
                self.exercise_install(self.root / f"install-{index}", document, name)

    def exercise_install(self, base, document, name):
        source, project = base / "qa-sensei", base / "project"
        shutil.copytree(SKILLS / name, source / ".agents" / "skills" / name)
        project.mkdir(parents=True)
        self.git("init", "-q", cwd=source)
        self.git("add", "-f", ".", cwd=source)
        self.git("commit", "-qm", "reviewed", cwd=source)
        first = self.git("rev-parse", "HEAD", cwd=source)
        install, update, remove = blocks(document)
        installed = project / ".agents" / "skills" / name
        env = {"QA_SRC": str(source), "PROJECT": str(project), "SKILL": name}

        def step(block, **extra):
            result = self.sh(block, **env, **extra)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            return result.stdout + result.stderr

        self.assertIn(f"installed {name} at {first}", step(install, REV=first))
        self.assertEqual(snapshot(installed), snapshot(SKILLS / name))
        (installed / "SKILL.md").write_text("custom\n")
        custom = snapshot(installed)
        self.assertIn("exists", step(install, REV=first))
        with (source / ".agents" / "skills" / name / "SKILL.md").open("a") as stream:
            stream.write("Reviewed update.\n")
        self.git("commit", "-qam", "update", cwd=source)
        second = self.git("rev-parse", "HEAD", cwd=source)
        self.assertIn("custom copy: not updated", step(update, PREV=first, REV=second))
        self.assertIn("custom copy: kept", step(remove, PREV=first))
        self.assertEqual(snapshot(installed), custom)

        shutil.copyfile(SKILLS / name / "SKILL.md", installed / "SKILL.md")
        self.assertIn(f"updated to {second}", step(update, PREV=first, REV=second))
        self.assertEqual(snapshot(installed), snapshot(source / ".agents" / "skills" / name))
        self.assertIn("removed", step(remove, PREV=second))
        self.assertFalse(installed.exists())


class SkillFolderTests(unittest.TestCase):
    def markdown(self, name):
        return sorted((SKILLS / name).rglob("*.md"))

    def test_frontmatter_links_size_and_self_containment(self):
        self.assertEqual(sorted(p.name for p in SKILLS.iterdir()), sorted(NAMES))
        for name in NAMES:
            folder = SKILLS / name
            text = (folder / "SKILL.md").read_text(encoding="utf-8")
            header = re.match(r"---\nname: (.+)\ndescription: (.+)\n---\n", text)
            self.assertIsNotNone(header, name)
            self.assertEqual(header[1], name)
            self.assertLess(len(header[2]), 1024)
            self.assertNotIn("disable-model-invocation", text)
            self.assertLess(len(text.splitlines()), 200, name)
            for path in folder.rglob("*"):
                self.assertFalse(path.is_symlink(), path)
                if path.is_file():
                    content = path.read_bytes()
                    for private in (b"/Users/", b"/home/", b"C:\\Users"):
                        self.assertNotIn(private, content, path)
            for document in self.markdown(name):
                for target in re.findall(r"\]\(([^)\s]+)\)", document.read_text(encoding="utf-8")):
                    if target.startswith(("https://", "#")):
                        continue
                    resolved = (document.parent / target.split("#")[0]).resolve()
                    self.assertTrue(resolved.exists(), f"{document}: {target}")
                    self.assertTrue(resolved.is_relative_to(folder.resolve()), f"{document}: {target}")

    def test_shared_helpers_are_identical(self):
        for script in ("cart_candidate.py", "notes_artifact.py"):
            self.assertEqual((SKILLS / "qa-sensei-plan" / "scripts" / script).read_bytes(),
                             (SKILLS / "qa-sensei-run" / "scripts" / script).read_bytes(), script)

    def test_every_documented_option_exists_in_installed_help(self):
        documents = [ROOT / "docs" / "skills.md", *(d for name in NAMES for d in self.markdown(name))]
        commands = []
        for document in documents:
            text = document.read_text(encoding="utf-8")
            fenced = "".join(blocks(document) + blocks(document, "text")).replace("\\\n", " ")
            prose = re.sub(r"^[ \t]*```.*?^[ \t]*```$", "", text, flags=re.M | re.S)
            inline = re.findall(r"`(qa-sensei [^`]+)`", prose)
            for line in [*fenced.splitlines(), *inline]:
                if not line.strip().startswith("qa-sensei "):
                    continue
                lexer = shlex.shlex(line.strip(), posix=True, punctuation_chars=True)
                lexer.whitespace_split = True
                tokens = []
                for token in lexer:
                    if token and set(token) <= set("();<>|&"):
                        break
                    tokens.append(token)
                commands.append(tokens)
        self.assertGreater(len(commands), 30)
        helps = {}

        def options(subcommand, v2):
            if (subcommand, v2) not in helps:
                extra = ["--profiles"] if subcommand == "capabilities" and v2 else ["--format", "2"] if v2 else []
                result = subprocess.run([str(CLI), subcommand, *extra, "--help"], capture_output=True, text=True,
                                        timeout=60)
                self.assertEqual(result.returncode, 0, f"{subcommand}: {result.stdout}")
                helps[(subcommand, v2)] = set(re.findall(r"--[a-z0-9-]+", result.stdout))
            return helps[(subcommand, v2)]

        for tokens in commands:
            flags = [t.split("=")[0] for t in tokens[2:] if t.startswith("--")]
            v2 = tokens[1] in ("oracle-preview", "oracle-freeze", "bind") or bool({"--format", "--profiles"} & set(flags))
            self.assertLessEqual(set(flags), options(tokens[1], v2), " ".join(tokens))

        # Options named in prose exist on some command, apart from those of other tools.
        every = set().union(*(options(name, v2) for name, v2 in [
            *((n, False) for n in ("plan", "run", "report", "gate", "candidate", "export", "verify-export",
                                   "capabilities", "schema")),
            *((n, True) for n in ("oracle-preview", "oracle-freeze", "bind", "run", "report", "export",
                                  "verify-export", "gate", "reconcile", "schema", "capabilities")),
        ]))
        other_tools = {"--hash", "--pull", "--version"}  # pip lock pins, docker, and the absent qa-sensei flag
        for script in ("cart_candidate.py", "notes_artifact.py"):
            result = subprocess.run([sys.executable, str(SKILLS / "qa-sensei-run" / "scripts" / script), "--help"],
                                    capture_output=True, text=True, timeout=60, check=True)
            other_tools |= set(re.findall(r"--[a-z0-9-]+", result.stdout))
        for document in documents:
            prose = re.sub(r"^[ \t]*```.*?^[ \t]*```$", "", document.read_text(encoding="utf-8"), flags=re.M | re.S)
            for flag in re.findall(r"`(--[a-z0-9-]+)[^`]*`", prose):
                self.assertIn(flag, every | other_tools, str(document))


if __name__ == "__main__":
    unittest.main()
