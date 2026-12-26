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
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "fixtures/architecture/standalone"
BASE = "60b5f0c2ea7472ed5a7d6ff82d26ba133d1c3696"
APPROVED = "e31b522fcb8c9018313f5d46155b0f88749de98055d3a83cc01c2ed532bcd91e"
APPROVAL = "433a589d94a32f2decece2584b577775ed1f48ff0809724346b00cd047c70c85"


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


def revisions(repo):
    """Create a linked local history, leaving the current revision checked out for each run."""
    path = repo / "qasensei.py"
    marker = "    emit(standalone(a.name))"
    clean = path.read_text()
    assert clean.count(marker) == 1
    git(repo, "switch", "-qc", "pilot-original")
    path.write_text(clean.replace(marker, """    if a.name == 'candidate':
        try:
            import manager_sensei
        except ImportError:
            emit({**standalone(a.name), 'type': 'null'})
            return 0
""" + marker))
    git(repo, "commit", "-qm", "Require Manager for the candidate schema", "--", path.name)
    yield "original", "pre_merge", "null"

    git(repo, "switch", "-qc", "pilot-corrected")
    path.write_text(clean)
    git(repo, "commit", "-qm", "Restore independent schema lookup", "--", path.name)
    yield "conforming", "pre_merge", "object"

    git(repo, "switch", "-qc", "pilot-fault")
    path.write_text(clean.replace(marker, """    if a.name == 'candidate':
        emit({**standalone(a.name), 'type': 'array'})
        return 0
""" + marker))
    git(repo, "commit", "-qm", "Independent exit-zero schema regression", "--", path.name)
    yield "faulted", "pre_merge", "array"

    git(repo, "switch", "-q", "pilot-original")
    git(repo, "merge", "-q", "--no-ff", "pilot-corrected", "-m", "Land corrected schema locally")
    yield "landed", "landed", "object"


def payload_sha(wheel):
    # Compare uncompressed members while retaining each independent archive pin.
    with ZipFile(wheel) as archive:
        return digest(sorted((member.filename, sha(archive.read(member))) for member in archive.infolist()))


def build(repo, root, stage):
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
        "stage": stage, "operation_id": "pilot-" + pin["commit"],
    }
    return {"schema": "sensei.qa.architecture-subject/1.0", "stage": stage,
            "snapshot": [pin], "repositories": {"qa": str(repo)},
            "builds": {"qa": {"wheel": str(wheel), "lock": str(lock), "receipt": rc}}}


def qualify(wheel, root):
    if not __debug__:
        raise RuntimeError("Architecture qualification requires enabled assertions")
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

    # The operator-approved test vector is frozen before constructing any target.
    repo = root / "candidate"
    git(root, "clone", "--quiet", "--no-checkout", "--no-hardlinks", str(ROOT), str(repo))
    git(repo, "checkout", "-q", "--detach", BASE)
    results = {"qa_wheel_sha256": sha(wheel.read_bytes()), "frozen_sha256": frozen_sha,
               "approved_baseline": APPROVED, "python": sys.version, "runs": {}}
    assert git(repo, "rev-parse", "HEAD").decode().strip() == BASE
    for label, stage, observed in revisions(repo):
        build_root = root / label
        subject = build(repo, build_root, stage)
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
        if label == "landed":
            # Keep the landed source while substituting a pre-merge receipt.
            wrong = json.loads(subject_path.read_bytes())
            wrong["builds"]["qa"]["receipt"]["stage"] = "pre_merge"
            run(save(build_root / "wrong-stage.json", wrong), root / "wrong-stage", code=2)
            assert not (root / "wrong-stage").exists()
            run(root / "conforming/subject.json", root / "pre-merge", code=2)
            assert not (root / "pre-merge").exists()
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
        call(*verify, "landed" if stage == "pre_merge" else "pre_merge", code=2)
        checked = call(*verify, stage)
        assert checked["stage"] == stage and checked["snapshot"] == subject["snapshot"]
        rows = {r["rule_id"]: r for r in checked["rules"]}
        assert rows["manual"]["status"] == "manual"
        assert rows["boundary"]["reason"] == "missing_peer"
        assert rows["observation"]["status"] == "passed"
        expected = "passed" if observed == "object" else "failed"
        assert rows["candidate"]["status"] == expected
        rc = subject["builds"]["qa"]["receipt"]
        receipt = save(build_root / "build-receipt.json", rc)
        trust = save(build_root / "trust.json", {"trusted_builders": ["local"],
                     "trusted_producers": ["operator"], "require_authenticated": False,
                     "allowed_attestation_prefixes": []})
        for row in (rows["candidate"], rows["observation"]):
            ev = row["evidence"]
            export = relocated / ev["export"]
            assert ev["artifact_sha256"] == rc["output_sha256"]
            assert ev["gate"]["exit_code"] == (0 if row["status"] == "passed" else 1)
            native = call("verify-export", "--format", "2", "--export", export,
                          "--export-sha256", ev["export_sha256"], "--bundle", export.parent / "bundle",
                          "--oracle-sha256", ev["oracle_sha256"], "--plan-sha256", ev["plan_sha256"],
                          "--expected-artifact-sha256", rc["output_sha256"], "--build-receipt", receipt,
                          "--subject", receipt, "--policy", trust)
            assert native["source_qualified"] and native["verdict"] == row["status"]
        ev = rows["candidate"]["evidence"]
        assert ev["checks"] and all(c["status"] == expected and c["observed"]["type"] == observed
                                    for c in ev["checks"])
        export = relocated / ev["export"]
        # Even a link to the original, intact proof cannot substitute for the rule directory.
        proof = export.parent
        moved = build_root / "moved-proof"
        proof.rename(moved)
        proof.symlink_to(moved, target_is_directory=True)
        try:
            call(*verify, stage, code=2)
        finally:
            proof.unlink()
            moved.rename(proof)
        original = export.read_bytes()
        export.write_bytes(original + b" ")
        call(*verify, stage, code=2)
        export.write_bytes(original)
        assert call(*verify, stage) == checked
        results["runs"][label] = {
            "index_sha256": pin, "archive_sha256": rc["output_sha256"],
            "payload_sha256": payload_sha(subject["builds"]["qa"]["wheel"]),
            "parents": git(repo, "show", "-s", "--format=%P", "HEAD").decode().split(),
            **checked,
        }

    runs = results["runs"]
    fixed, landed = runs["conforming"], runs["landed"]
    commits = {k: v["snapshot"][0]["commit"] for k, v in runs.items()}
    assert len(set(commits.values())) == 4
    assert runs["original"]["parents"] == [BASE]
    assert fixed["parents"] == [commits["original"]]
    assert runs["faulted"]["parents"] == [commits["conforming"]]
    assert landed["parents"] == [commits["original"], commits["conforming"]]
    assert landed["snapshot"][0]["tree"] == fixed["snapshot"][0]["tree"]
    assert landed["payload_sha256"] == fixed["payload_sha256"]
    assert len({r["payload_sha256"] for r in runs.values()}) == 3
    for rule in ("candidate", "observation"):
        proofs = [next(row["evidence"] for row in result["rules"] if row["rule_id"] == rule)
                  for result in runs.values()]
        assert len({proof["oracle_sha256"] for proof in proofs}) == 1
        for key in ("plan_sha256", "receipt_sha256", "export_sha256"):
            assert len({proof[key] for proof in proofs}) == 4
    # Make all producer locations unavailable before any replay.
    repo.rename(root / "offline")
    for label in runs:
        build_root = root / label
        built, = build_root.glob("*.whl")
        built.rename(built.with_suffix(".offline"))
        (build_root / "src").rename(build_root / "src.offline")
        (build_root / "requirements.txt").rename(build_root / "requirements.offline")
    for label, result in runs.items():
        build_root = root / label
        check = ["architecture", "verify", "--index", build_root / "relocated/index.json",
                 "--index-sha256", result["index_sha256"], "--frozen-sha256", frozen_sha,
                 "--stage", result["stage"], "--snapshot"]
        other = "landed" if label == "conforming" else "conforming"
        call(*check, root / other / "snapshot.json", code=2)
        for _ in range(2):
            replay = call(*check, build_root / "snapshot.json")
            assert replay == json.loads((build_root / "relocated/index.json").read_bytes())
            assert replay["rules"] == result["rules"]
        result["offline_replays"] = 2
    print(save(root / "qualification.json", results))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--wheel", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    qualify(args.wheel.resolve(), args.out.resolve())
