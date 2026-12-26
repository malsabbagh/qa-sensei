"""Opt-in #89 pilot. Run from a full QA checkout using a Python with build and setuptools."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import venv

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "fixtures/architecture/standalone"
BASE = "60b5f0c2ea7472ed5a7d6ff82d26ba133d1c3696"
APPROVED = "e31b522fcb8c9018313f5d46155b0f88749de98055d3a83cc01c2ed532bcd91e"
APPROVAL = "7ccb46562364dec1356d1bcbbc7e7bc32b708ec75cd8aaf23c6231b82055e543"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(obj):
    return sha(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode())


def save(path, obj):
    path.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n")
    return path


def git(repo, *args):
    env = {"PATH": os.environ["PATH"], "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
    for who in ("AUTHOR", "COMMITTER"):
        env.update({f"GIT_{who}_NAME": "QA fixture", f"GIT_{who}_EMAIL": "qa@example.invalid",
                    f"GIT_{who}_DATE": "2026-12-25T00:00:00Z"})
    return subprocess.check_output(["git", "-C", repo, "-c", "core.hooksPath=/dev/null", *args], env=env)


def build(repo, root):
    root.mkdir()
    src = root / "src"
    src.mkdir()
    tar = root / "src.tar"
    tar.write_bytes(git(repo, "archive", "HEAD"))
    with tarfile.open(tar) as archive:
        archive.extractall(src, filter="data")
    with (root / "build.log").open("wb") as log:
        subprocess.run([sys.executable, "-I", "-m", "build", "--wheel", "--no-isolation",
                        "--outdir", root], check=True, cwd=src, stdout=log, stderr=log)
    wheel, = root.glob("*.whl")
    wheel_sha = sha(wheel.read_bytes())
    lock = root / "requirements.txt"
    lock.write_text(f"qa-sensei==0.1.0a2 --hash=sha256:{wheel_sha}\n")
    pin = {"repo_id": "qa", "commit": git(repo, "rev-parse", "HEAD").decode().strip(),
           "tree": git(repo, "rev-parse", "HEAD^{tree}").decode().strip()}
    rc = {
        "schema": "sensei.code.build-receipt/1.0", "repository": "qa", "base_commit": BASE,
        "commit": pin["commit"], "tree": pin["tree"], "materials_sha256": digest(pin),
        "diff_sha256": sha(git(repo, "diff", "--no-ext-diff", "--no-textconv", "--binary", BASE, "HEAD", "--")),
        "output_sha256": wheel_sha, "output_kind": "wheel", "platform": "py3-none-any",
        "digest_algorithm": "sha256", "digest_scope": "wheel_archive", "builder_id": "local",
        "recipe_sha256": digest(["git archive HEAD", "python -m build --wheel --no-isolation"]),
        "builder_profile": "offline-wheel", "producer": "operator",
        "stage": "pre_merge", "operation_id": "pilot-" + pin["commit"],
    }
    return {"schema": "sensei.qa.architecture-subject/1.0", "stage": "pre_merge",
            "snapshot": [pin], "repositories": {"qa": str(repo)},
            "builds": {"qa": {"wheel": str(wheel), "lock": str(lock), "receipt": rc}}}


def qualify(wheel, root):
    root.mkdir(mode=0o700)
    venv.create(root / "env", with_pip=True)
    bin_dir = root / "env/bin"
    cli = bin_dir / "qa-sensei"
    env = {"PATH": str(bin_dir) + ":/usr/bin:/bin", "HOME": str(root), "PIP_NO_INDEX": "1"}
    subprocess.run([bin_dir / "python", "-I", "-m", "pip", "install", "--no-index", "--no-deps", wheel],
                   check=True, env=env, cwd=root)
    subprocess.run([bin_dir / "python", "-I", "-c",
                    "import importlib.util as u, shutil; "
                    "assert all(not u.find_spec(n.replace('-', '_')) and not shutil.which(n) "
                    "for n in ('manager-sensei','review-sensei','code-sensei'))"],
                   check=True, env=env, cwd=root)

    def call(*args, code=0):
        proc = subprocess.run([cli, *args], env=env, cwd=root, capture_output=True, timeout=300)
        if proc.returncode != code:
            raise AssertionError((args, proc.returncode, proc.stdout, proc.stderr))
        return json.loads(proc.stdout)

    frozen = root / "frozen.json"
    freeze_args = ["--baseline", FIX / "baseline.json", "--approved-baseline", APPROVED,
                   "--mapping", FIX / "mapping.json"]
    preview = call("architecture", "preview", *freeze_args)
    assert preview["preview_sha256"] == json.loads((FIX / "approval.json").read_bytes())["preview_sha256"]
    frozen_sha = call("architecture", "freeze", *freeze_args, "--approval", FIX / "approval.json",
                      "--approval-sha256", APPROVAL, "--out", frozen)["frozen_sha256"]
    assert frozen_sha == sha(frozen.read_bytes())

    # The operator-approved test vector is frozen before constructing either target.
    repo = root / "candidate"
    git(root, "clone", "--quiet", "--no-checkout", "--no-hardlinks", str(ROOT), str(repo))
    git(repo, "checkout", "-q", "--detach", BASE)
    results = {"qa_wheel_sha256": sha(wheel.read_bytes()), "frozen_sha256": frozen_sha,
               "approved_baseline": APPROVED, "python": sys.version, "runs": {}}
    for label in ("conforming", "faulted"):
        assert git(repo, "rev-parse", "HEAD").decode().strip() == BASE
        if label == "faulted":
            path = repo / "qasensei.py"
            src = path.read_text()
            marker = "    emit(standalone(a.name))"
            assert src.count(marker) == 1
            path.write_text(src.replace(marker, """    if a.name == 'candidate':
        try:
            import manager_sensei
        except ImportError:
            emit({**standalone(a.name), 'type': 'null'})
            return 0
""" + marker))
            # This detached commit exists only in the disposable pilot clone.
            git(repo, "commit", "-qm", "Fixture only: make candidate schema depend on Manager", "--", "qasensei.py")
        build_root = root / label
        subject = build(repo, build_root)
        subject_path = save(build_root / "subject.json", subject)
        vector = save(build_root / "snapshot.json", subject["snapshot"])
        out = build_root / "evidence"

        def run(path, destination, code=0):
            return call("architecture", "run", "--subject", path, "--subject-sha256", sha(path.read_bytes()),
                        "--frozen", frozen, "--frozen-sha256", frozen_sha, "--out", destination, code=code)

        if label == "faulted":
            run(root / "conforming/subject.json", root / "stale", code=2)
            assert not (root / "stale").exists()
            prior = json.loads((root / "conforming/subject.json").read_bytes())
            stale = json.loads(subject_path.read_bytes())
            stale["builds"]["qa"]["wheel"] = prior["builds"]["qa"]["wheel"]
            run(save(build_root / "stale.json", stale), root / "old-wheel", code=2)
            assert not (root / "old-wheel").exists()
        run(subject_path, repo / "inside-source", code=2)
        assert not (repo / "inside-source").exists()
        for key in ("recipe_sha256", "builder_id", "builder_profile", "producer"):
            changed = json.loads(subject_path.read_bytes())
            changed["builds"]["qa"]["receipt"][key] = "0" * 64 if key == "recipe_sha256" else "different"
            target = build_root / ("unapproved-" + key)
            run(save(target.with_suffix(".json"), changed), target, code=2)
            assert not target.exists()
        dirty = repo / "untracked"
        dirty.touch()
        run(subject_path, root / "dirty", code=2)
        assert not (root / "dirty").exists()
        dirty.unlink()
        ack = run(subject_path, out)
        assert ack["coverage"]["tested"] == 2, ack
        relocated = build_root / "relocated"
        out.rename(relocated)
        index = relocated / "index.json"
        pin = ack["index_sha256"]
        assert sha(index.read_bytes()) == pin
        verify = ["architecture", "verify", "--index", index, "--index-sha256", pin,
                  "--frozen-sha256", frozen_sha, "--snapshot", vector, "--stage"]
        call(*verify, "landed", code=2)
        checked = call(*verify, "pre_merge")
        rows = {r["rule_id"]: r for r in checked["rules"]}
        assert rows["manual"]["status"] == "manual"
        assert rows["boundary"]["reason"] == "missing_peer"
        assert rows["observation"]["status"] == "passed"
        expected = "passed" if label == "conforming" else "failed"
        assert rows["candidate"]["status"] == expected
        rc = subject["builds"]["qa"]["receipt"]
        receipt = save(build_root / "build-receipt.json", rc)
        trust = save(build_root / "trust.json", {"trusted_builders": ["local"],
                     "trusted_producers": ["operator"], "require_authenticated": False,
                     "allowed_attestation_prefixes": []})
        for row in (rows["candidate"], rows["observation"]):
            ev = row["evidence"]
            export = relocated / ev["export"]
            native = call("verify-export", "--format", "2", "--export", export,
                          "--export-sha256", ev["export_sha256"], "--bundle", export.parent / "bundle",
                          "--oracle-sha256", ev["oracle_sha256"], "--plan-sha256", ev["plan_sha256"],
                          "--expected-artifact-sha256", rc["output_sha256"], "--build-receipt", receipt,
                          "--subject", receipt, "--policy", trust)
            assert native["source_qualified"] and native["verdict"] == row["status"]
        ev = rows["candidate"]["evidence"]
        assert all(c["status"] == expected and c["observed"]["type"] ==
                   ("object" if expected == "passed" else "null") for c in ev["checks"])
        export = relocated / ev["export"]
        # Even a link to the original, intact proof cannot substitute for the rule directory.
        proof = export.parent
        moved = build_root / "moved-proof"
        proof.rename(moved)
        proof.symlink_to(moved, target_is_directory=True)
        try:
            call(*verify, "pre_merge", code=2)
        finally:
            proof.unlink()
            moved.rename(proof)
        original = export.read_bytes()
        export.write_bytes(original + b" ")
        call(*verify, "pre_merge", code=2)
        export.write_bytes(original)
        assert call(*verify, "pre_merge") == checked
        results["runs"][label] = {"index_sha256": pin, **checked}

    first, second = results["runs"].values()
    assert first["snapshot"] != second["snapshot"]
    assert [r["evidence"]["oracle_sha256"] for r in first["rules"] if r["evidence"]] == [
        r["evidence"]["oracle_sha256"] for r in second["rules"] if r["evidence"]]
    # No source, build or wheel may be needed by offline replay.
    repo.rename(root / "offline")
    for label in results["runs"]:
        build_root = root / label
        wheel, = build_root.glob("*.whl")
        wheel.rename(wheel.with_suffix(".offline"))
        replay = call("architecture", "verify", "--index", build_root / "relocated/index.json",
                      "--index-sha256", results["runs"][label]["index_sha256"],
                      "--frozen-sha256", frozen_sha, "--snapshot", build_root / "snapshot.json",
                      "--stage", "pre_merge")
        assert replay["rules"] == results["runs"][label]["rules"]
    print(save(root / "qualification.json", results))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--wheel", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    qualify(args.wheel.resolve(), args.out.resolve())
