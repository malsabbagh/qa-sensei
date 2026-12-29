"""Opt-in #89 R6 retry-amplification installed-wheel qualification across exact Git trees."""
import argparse
import hashlib
import json
import os
import platform
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import venv
import zlib
from importlib.metadata import PackageNotFoundError, version

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "fixtures/architecture/retry-amplification"
CAND_SRC = FIX / "candidate"
PROBE_SRC = FIX / "probe"
SOURCE_DATE_EPOCH = "1766707200"
BUILDER_LOCK = FIX / "builder-requirements.txt"
TAMPER_MODES = ("client-only", "client-service", "client-service-gateway", "gateway-removed",
                "client-only-restored", "non-retryable-control", "missing-trace-control")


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
                    f"GIT_{who}_DATE": "2026-12-26T00:00:00Z"})
    return subprocess.check_output(["git", "-C", repo, "-c", "core.hooksPath=/dev/null", *args], env=env)


def build_probe_wheel(root):
    if root.exists():
        raise ValueError("probe build destination must be absent")
    root.mkdir(mode=0o700)
    source = root / "src"
    source.mkdir()
    shutil.copy2(PROBE_SRC / "pyproject.toml", source)
    shutil.copytree(PROBE_SRC / "qa_r6_probe", source / "qa_r6_probe",
                    ignore=shutil.ignore_patterns("__pycache__", "*.py[cod]"))
    probe_dir = root / "dist"
    probe_dir.mkdir()
    env = {**os.environ, "SOURCE_DATE_EPOCH": SOURCE_DATE_EPOCH, "PYTHONHASHSEED": "0"}
    with (probe_dir / "build.log").open("wb") as log:
        subprocess.run([sys.executable, "-I", "-m", "build", "--wheel", "--no-isolation",
                        "--outdir", probe_dir], check=True, cwd=source, env=env,
                       stdout=log, stderr=log)
    wheel, = probe_dir.glob("*.whl")
    return wheel, sha(wheel.read_bytes())


def write_policy(repo, gateway, service, client, instrumentation=True):
    (repo / "checkout_r6/policy.py").write_text(
        '"""Candidate retry policy per layer (total attempts including initial call)."""\n\n'
        f"GATEWAY_MAX_ATTEMPTS = {gateway}\n"
        f"SERVICE_MAX_ATTEMPTS = {service}\n"
        f"CLIENT_MAX_ATTEMPTS = {client}\n"
        f"INSTRUMENTATION_ENABLED = {bool(instrumentation)!r}\n"
        "BACKOFF_BASE_MS = 10\n"
    )


def init_candidate_repo(root):
    repo = root / "candidate"
    repo.mkdir()
    shutil.copytree(CAND_SRC, repo, dirs_exist_ok=True)
    shutil.copy2(FIX / "DESIGN.md", repo / "DESIGN.md")
    git(repo, "init", "-q", "-b", "main")
    git(repo, "add", "--", ".")
    git(repo, "commit", "-qm", "Base client-only 1x1x3")
    base = git(repo, "rev-parse", "HEAD").decode().strip()
    return repo, base


def candidate_revisions(repo):
    """Yield (label, stage, mode, expected_status, expected_attempts, expected_control_kind)."""
    yield "client-only", "pre_merge", "retryable_503", "passed", 3, "retryable_amplification"

    git(repo, "switch", "-qc", "rev-client-service")
    write_policy(repo, 1, 3, 3, True)
    git(repo, "commit", "-qm", "Enable service retries (1x3x3)", "--", "checkout_r6/policy.py")
    yield "client-service", "pre_merge", "retryable_503", "failed", 9, "retryable_amplification"

    git(repo, "switch", "-qc", "rev-all-three")
    write_policy(repo, 3, 3, 3, True)
    git(repo, "commit", "-qm", "Enable gateway retries (3x3x3)", "--", "checkout_r6/policy.py")
    yield "client-service-gateway", "pre_merge", "retryable_503", "failed", 27, "retryable_amplification"

    git(repo, "switch", "-qc", "rev-gateway-removed")
    write_policy(repo, 1, 3, 3, True)
    git(repo, "commit", "-qm", "Remove gateway retries, service still retrying (1x3x3)",
        "--", "checkout_r6/policy.py")
    yield "gateway-removed", "pre_merge", "retryable_503", "failed", 9, "retryable_amplification"

    git(repo, "switch", "-qc", "rev-client-only-restored")
    write_policy(repo, 1, 1, 3, True)
    git(repo, "commit", "-qm", "Restore client-only retries (1x1x3)", "--", "checkout_r6/policy.py")
    yield "client-only-restored", "pre_merge", "retryable_503", "passed", 3, "retryable_amplification"

    yield "non-retryable-control", "pre_merge", "non_retryable_400", "passed", 1, "non_retryable_control"

    git(repo, "switch", "-qc", "rev-missing-trace")
    write_policy(repo, 1, 1, 3, False)
    git(repo, "commit", "-qm", "Disable instrumentation (missing trace control)",
        "--", "checkout_r6/policy.py")
    yield "missing-trace-control", "pre_merge", "retryable_503", "incomplete", None, "retryable_amplification"


def build_candidate_subject(repo, base_commit, probe_wheel, probe_sha, build_root, stage):
    build_root.mkdir()
    src = build_root / "src"
    src.mkdir()
    tar = build_root / "src.tar"
    tar.write_bytes(git(repo, "archive", "HEAD"))
    with tarfile.open(tar) as archive:
        archive.extractall(src, filter="data")
    env = {**os.environ, "SOURCE_DATE_EPOCH": SOURCE_DATE_EPOCH, "PYTHONHASHSEED": "0"}
    with (build_root / "build.log").open("wb") as log:
        subprocess.run([sys.executable, "-I", "-m", "build", "--wheel", "--no-isolation",
                        "--outdir", build_root], check=True, cwd=src, env=env,
                       stdout=log, stderr=log)
    cand_wheel, = build_root.glob("*.whl")
    cand_sha = sha(cand_wheel.read_bytes())
    lock = build_root / "requirements.txt"
    lock.write_text(
        f"qa-r6-probe==0.1.0 --hash=sha256:{probe_sha}\n"
        f"checkout-inventory-r6==0.1.0 --hash=sha256:{cand_sha}\n"
    )
    pin = {
        "repo_id": "checkout",
        "commit": git(repo, "rev-parse", "HEAD").decode().strip(),
        "tree": git(repo, "rev-parse", "HEAD^{tree}").decode().strip(),
    }
    rc = {
        "schema": "sensei.code.build-receipt/1.0",
        "repository": "checkout",
        "base_commit": base_commit,
        "commit": pin["commit"],
        "tree": pin["tree"],
        "materials_sha256": digest(pin),
        "diff_sha256": sha(git(repo, "diff", "--no-ext-diff", "--no-textconv", "--binary",
                               base_commit, "HEAD", "--")),
        "output_sha256": cand_sha,
        "output_kind": "wheel",
        "platform": "py3-none-any",
        "digest_algorithm": "sha256",
        "digest_scope": "wheel_archive",
        "builder_id": "local",
        "recipe_sha256": digest(["git archive HEAD", "python -m build --wheel --no-isolation"]),
        "builder_profile": "offline-wheel",
        "producer": "operator",
        "stage": stage,
        "operation_id": "r6-" + pin["commit"],
    }
    return {
        "schema": "sensei.qa.retry-subject/1.0",
        "stage": stage,
        "snapshot": [pin],
        "repositories": {"checkout": str(repo)},
        "builds": {"checkout": {"wheel": str(cand_wheel), "lock": str(lock), "receipt": rc}},
        "probe": {"wheel": str(probe_wheel), "lock": str(lock)},
    }


def require_reproduced_probe(approved_pins, first_digest, repeat_digest, builder_versions):
    """Stop qualification before execution unless both builds match one approved pin."""
    if approved_pins != {first_digest} or approved_pins != {repeat_digest}:
        raise ValueError(
            "R6 probe wheel reproduction failed before execution; see docs/architecture-assurance.md",
            sorted(approved_pins), first_digest, repeat_digest, builder_versions,
        )


def qualify(wheel, root):
    if not __debug__:
        raise RuntimeError("R6 qualification requires enabled assertions")
    root.mkdir(mode=0o700)
    mapping_path = FIX / "mapping.json"
    locked_versions = dict(line.split("==", maxsplit=1) for line in
                           BUILDER_LOCK.read_text(encoding="utf-8").splitlines()
                           if line.strip() and not line.startswith("#"))
    builder_versions = {}
    for pkg in locked_versions:
        try:
            builder_versions[pkg] = version(pkg)
        except PackageNotFoundError as exc:
            raise RuntimeError(f"R6 probe builder lacks {pkg}; use the documented wheelhouse lock") from exc
    if builder_versions != locked_versions:
        raise RuntimeError(f"R6 probe builder package mismatch: expected {locked_versions}; found {builder_versions}")
    approved_probe_pins = {row["probe_wheel_sha256"] for row in json.loads(mapping_path.read_bytes())["mappings"]}
    assert len(approved_probe_pins) == 1, "the two benchmark modes must share one approved probe wheel"
    probe_wheel, probe_sha = build_probe_wheel(root / "probe-build")
    _, repeat_sha = build_probe_wheel(root / "probe-repeat")
    require_reproduced_probe(approved_probe_pins, probe_sha, repeat_sha, builder_versions)
    venv.create(root / "env", with_pip=True)
    bin_dir = root / "env/bin"
    cli = bin_dir / "qa-sensei"
    env = {"PATH": str(bin_dir) + ":/usr/bin:/bin", "HOME": str(root), "PIP_NO_INDEX": "1"}
    subprocess.run([bin_dir / "python", "-I", "-m", "pip", "install", "--no-index", "--no-deps", wheel],
                   check=True, env=env, cwd=root)

    def call(*args, code=0):
        proc = subprocess.run([cli, *args], env=env, cwd=root, capture_output=True, timeout=300)
        if proc.returncode != code:
            raise AssertionError((args, proc.returncode, proc.stdout, proc.stderr))
        return json.loads(proc.stdout)

    base_path = FIX / "baseline.json"
    approval_path = FIX / "approval.json"
    approved_base = digest(json.loads(base_path.read_bytes()))
    approval_obj = json.loads(approval_path.read_bytes())
    approval_sha = sha(approval_path.read_bytes())

    # Freeze ONE oracle BEFORE constructing any candidate revision.
    frozen = root / "frozen.json"
    freeze_args = ["--baseline", base_path, "--approved-baseline", approved_base,
                   "--mapping", mapping_path]
    preview = call("architecture", "retry-preview", *freeze_args)
    assert preview["preview_sha256"] == approval_obj["preview_sha256"]
    frozen_sha = call("architecture", "retry-freeze", *freeze_args,
                      "--approval", approval_path, "--approval-sha256", approval_sha,
                      "--out", frozen)["frozen_sha256"]
    assert frozen_sha == sha(frozen.read_bytes())

    # Only the approved reproducible bytes may reach the native check.
    repo, base_commit = init_candidate_repo(root)
    results = {
        "qa_wheel_sha256": sha(wheel.read_bytes()),
        "probe_wheel_sha256": probe_sha,
        "probe_repeat_sha256": repeat_sha,
        "probe_builder": {"platform": platform.platform(), "python": sys.version,
                          "compression_runtime": zlib.ZLIB_RUNTIME_VERSION,
                          "source_date_epoch": SOURCE_DATE_EPOCH,
                          "packages": builder_versions},
        "frozen_sha256": frozen_sha,
        "approved_baseline": approved_base,
        "python": sys.version,
        "runs": {},
        "tampered_probe_refused": [],
    }

    for label, stage, mode, exp_status, exp_attempts, exp_control in candidate_revisions(repo):
        build_root = root / label
        subject = build_candidate_subject(repo, base_commit, probe_wheel, probe_sha, build_root, stage)
        subject_path = save(build_root / "subject.json", subject)
        vector = save(build_root / "snapshot.json", subject["snapshot"])
        out = build_root / "evidence"

        def run(path, destination, run_mode=mode, code=0):
            return call("architecture", "retry-run",
                        "--subject", path, "--subject-sha256", sha(path.read_bytes()),
                        "--frozen", frozen, "--frozen-sha256", frozen_sha,
                        "--mode", run_mode, "--out", destination, code=code)

        with TemporaryDirectory(prefix=f"{label}-refused-", dir=root) as folder:
            negative = Path(folder)
            bad_probe = negative / probe_wheel.name
            bad_probe.write_bytes(probe_wheel.read_bytes() + b"not the approved archive")
            bad_subject = save(negative / "tampered-probe-subject.json", {
                **subject, "probe": {**subject["probe"], "wheel": str(bad_probe)},
            })
            invalid_out = negative / "tampered-probe-evidence"
            refused = run(bad_subject, invalid_out, code=2)
            # Reject for the exact pin, not for an unrelated precondition.
            assert refused["code"] == "architecture_refused" and refused["error"] == "unapproved probe wheel", refused
            assert not any(invalid_out.glob("**/bundle")), refused
        results["tampered_probe_refused"].append(label)

        if label == "client-service":
            # Borrowed pre-fix subject/receipt must be refused
            run(root / "client-only/subject.json", root / "borrowed-prefix", code=2)
            assert not (root / "borrowed-prefix").exists()
            # Output inside candidate checkout must be refused
            run(subject_path, repo / "inside-source", code=2)
            assert not (repo / "inside-source").exists()
            # Dirty source tree must be refused
            dirty = repo / "untracked"
            dirty.touch()
            run(subject_path, root / "dirty", code=2)
            assert not (root / "dirty").exists()
            dirty.unlink()

        ack = run(subject_path, out)
        assert ack["status"] == exp_status, (label, ack)
        assert ack["observed_attempts"] == exp_attempts, (label, ack)
        assert ack["control_kind"] == exp_control, (label, ack)
        assert ack["basis"] == "runtime_observed_count", (label, ack)
        assert ack["limit"] == 3, (label, ack)
        assert ack["obligations"]["owner"] == "unverified", (label, ack)
        assert ack["obligations"]["jitter"] == "unverified", (label, ack)

        relocated = build_root / "relocated"
        out.rename(relocated)
        index = relocated / "index.json"
        pin = ack["index_sha256"]
        assert sha(index.read_bytes()) == pin
        verify_cmd = ["architecture", "retry-verify", "--index", index, "--index-sha256", pin,
                      "--frozen-sha256", frozen_sha, "--snapshot", vector, "--stage"]
        call(*verify_cmd, "landed", code=2)
        checked = call(*verify_cmd, stage)
        assert checked["status"] == exp_status
        assert checked["observed_attempts"] == exp_attempts

        # Native zero-call verify-export check on the relocated bundle
        ev = checked["evidence"]
        export = relocated / ev["export"]
        pin_rc = subject["builds"]["checkout"]["receipt"]
        probe_repo = "qa-sensei/probe"
        probe_kind = "bundled_probe"
        probe_ref = digest([probe_repo, probe_kind, probe_sha])[:40]
        probe_rc = {
            "schema": "sensei.code.build-receipt/1.0",
            "repository": probe_repo,
            "probe_source": probe_kind,
            "base_commit": probe_ref,
            "commit": probe_ref,
            "tree": probe_ref,
            "diff_sha256": digest([probe_kind, probe_sha]),
            "materials_sha256": digest([subject["snapshot"][0], pin_rc["output_sha256"],
                                        mode, checked["request_id"]]),
            "output_sha256": probe_sha,
            "recipe_sha256": digest(["qa-r6-probe", f"SOURCE_DATE_EPOCH={SOURCE_DATE_EPOCH}",
                                     "python -m build --wheel --no-isolation"]),
            "builder_id": pin_rc["builder_id"],
            "builder_profile": pin_rc["builder_profile"],
            "producer": pin_rc["producer"],
            "stage": pin_rc["stage"],
            "operation_id": pin_rc["operation_id"] + "-" + mode,
            "output_kind": "wheel",
            "platform": "py3-none-any",
            "digest_scope": "wheel_archive",
            "digest_algorithm": "sha256",
            "bound_candidate_repository": pin_rc["repository"],
            "bound_candidate_base_commit": pin_rc["base_commit"],
            "bound_candidate_commit": pin_rc["commit"],
            "bound_candidate_tree": pin_rc["tree"],
            "bound_candidate_diff_sha256": pin_rc["diff_sha256"],
            "bound_candidate_wheel_sha256": pin_rc["output_sha256"],
        }
        rc_path = save(build_root / "probe-receipt.json", probe_rc)
        trust = save(build_root / "trust.json", {
            "trusted_builders": ["local"], "trusted_producers": ["operator"],
            "require_authenticated": False, "allowed_attestation_prefixes": [],
        })
        native = call("verify-export", "--format", "2", "--export", export,
                      "--export-sha256", ev["export_sha256"], "--bundle", export.parent / "bundle",
                      "--oracle-sha256", ev["oracle_sha256"], "--plan-sha256", ev["plan_sha256"],
                      "--expected-artifact-sha256", probe_sha, "--build-receipt", rc_path,
                      "--subject", rc_path, "--policy", trust)
        assert native["source_qualified"], native

        # Tampered export must fail verify
        orig_export = export.read_bytes()
        export.write_bytes(orig_export + b" ")
        call(*verify_cmd, stage, code=2)
        export.write_bytes(orig_export)

        # Symlinked proof dir must fail verify
        proof = export.parent
        moved = build_root / "moved-proof"
        proof.rename(moved)
        proof.symlink_to(moved, target_is_directory=True)
        try:
            call(*verify_cmd, stage, code=2)
        finally:
            proof.unlink()
            moved.rename(proof)

        assert call(*verify_cmd, stage) == checked
        results["runs"][label] = {
            "index_sha256": pin,
            "status": checked["status"],
            "reason": checked["reason"],
            "mode": mode,
            "control_kind": exp_control,
            "basis": checked["basis"],
            "observed_attempts": checked["observed_attempts"],
            "limit": checked["limit"],
            "obligations": checked["obligations"],
            "request_id": checked["request_id"],
            "trace_sha256": ev["runtime_observation"]["trace_sha256"],
            "oracle_sha256": ev["oracle_sha256"],
            "export_sha256": ev["export_sha256"],
            "candidate_wheel_sha256": ev["candidate_wheel_sha256"],
            "commit": subject["snapshot"][0]["commit"],
            "tree": subject["snapshot"][0]["tree"],
        }

    # Verify ONE frozen oracle across all retryable runs + missing-trace control
    retryable_oracles = {
        v["oracle_sha256"] for k, v in results["runs"].items() if k != "non-retryable-control"
    }
    assert len(retryable_oracles) == 1, retryable_oracles

    # Move candidate repo & all wheels offline before final replay
    repo.rename(root / "offline-repo")
    for source in (root / "probe-build", root / "probe-repeat"):
        for candidate in source.glob("dist/*.whl"):
            candidate.rename(candidate.with_suffix(".offline"))
    for label in results["runs"]:
        br = root / label
        for whl in br.glob("*.whl"):
            whl.rename(whl.with_suffix(".offline"))
        (br / "src").rename(br / "src.offline")
        (br / "requirements.txt").rename(br / "requirements.offline")

    for label, entry in results["runs"].items():
        br = root / label
        verify_cmd = ["architecture", "retry-verify",
                      "--index", br / "relocated/index.json",
                      "--index-sha256", entry["index_sha256"],
                      "--frozen-sha256", frozen_sha,
                      "--stage", "pre_merge", "--snapshot"]
        other = "client-service" if label == "client-only" else "client-only"
        call(*verify_cmd, br.parent / other / "snapshot.json", code=2)
        for _ in range(2):
            replayed = call(*verify_cmd, br / "snapshot.json")
            assert replayed["status"] == entry["status"]
            assert replayed["observed_attempts"] == entry["observed_attempts"]
            assert replayed["evidence"]["runtime_observation"]["trace_sha256"] == entry["trace_sha256"]
        entry["offline_replays"] = 2
        if label == "client-service":
            # Do not expect frozen replay to read a wheel. Forge its retained
            # probe claim instead, and supply the new outer digest. Replay
            # must reject the inconsistent proof even with a valid outer pin.
            idx = br / "relocated/index.json"
            original = idx.read_bytes()
            forged = json.loads(original)
            forged["evidence"]["probe_wheel_sha256"] = sha(b"not the approved probe")
            idx.write_bytes(json.dumps(forged, ensure_ascii=False, sort_keys=True,
                                       separators=(",", ":")).encode("utf-8") + b"\n")
            changed_cmd = list(verify_cmd)
            changed_cmd[changed_cmd.index("--index-sha256") + 1] = sha(idx.read_bytes())
            try:
                # Same bytes, two distinct boundaries: the stale outer pin must
                # fail first; the matching outer pin reaches inner evidence comparison.
                stale = call(*verify_cmd, br / "snapshot.json", code=2)
                assert (stale["code"], stale["error"]) == ("architecture_refused", "file digest mismatch"), stale
                result = call(*changed_cmd, br / "snapshot.json", code=2)
                assert (result["code"], result["error"]) == (
                    "architecture_refused", "retry index disagrees with verified native evidence",
                ), result
            finally:
                idx.write_bytes(original)
            results["tampered_probe_claim_replay_refused"] = True

    assert len(results["tampered_probe_refused"]) == len(set(TAMPER_MODES)), results
    assert set(results["tampered_probe_refused"]) == set(results["runs"]) == set(TAMPER_MODES), results
    assert results["tampered_probe_claim_replay_refused"] is True, results
    print(json.dumps(save(root / "qualification.json", results) and results, indent=2, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--wheel", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    qualify(args.wheel.resolve(), args.out.resolve())
