"""Pure-stdlib deterministic wheel builder for the installable `ledger-cli-v2` fixture.

Variants:
- good: atomically persists entries to `$NOTES_DATA_DIR/ledger.json` across fresh CLI processes.
- faulty_prior: new records survive but each append changes older entries.
- faulty_latest: prior records survive but the newest row reads back incorrectly.
- faulty_zero_exit: exits 0 on `add` and `show`, stores entries only in process memory so
  fresh subprocess `show` returns `{"found": false, "id": ..., "text": ""}` (zero-exit failure).
"""
import argparse
import base64
import hashlib
from pathlib import Path
import re
import zipfile

FIXED_ZIP_TIME = (1980, 1, 1, 0, 0, 0)
VARIANTS = ("good", "faulty_zero_exit", "faulty_prior", "faulty_latest")


def _normalize_dist_name(name: str) -> str:
    return re.sub(r"[-_.]+", "_", name).lower()


def _record_digest(data: bytes) -> str:
    digest = hashlib.sha256(data).digest()
    encoded = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return f"sha256={encoded},{len(data)}"


def _render_init_py(variant: str, version: str) -> str:
    return (
        f'"""Disposable ledger-cli fixture package (variant: {variant})."""\n'
        f'__version__ = "{version}"\n'
        "from .cli import main\n"
        '\n__all__ = ["__version__", "main"]\n'
    )


def _render_cli_py(variant: str, version: str) -> str:
    return f'''"""CLI implementation for disposable ledger-cli fixture (variant: {variant})."""
import argparse
import json
import os
from pathlib import Path
import sys
import tempfile

VERSION = {version!r}
VARIANT = {variant!r}
_MEMORY_STORE = {{}}


def _store_path():
    raw = os.environ.get("NOTES_DATA_DIR") or os.environ.get("LEDGER_DATA_DIR")
    if not raw:
        raise RuntimeError("NOTES_DATA_DIR or LEDGER_DATA_DIR is required")
    return Path(raw) / "ledger.json"


def _load_entries():
    if VARIANT == "faulty_zero_exit":
        return dict(_MEMORY_STORE)
    path = _store_path()
    if not path.exists():
        return {{}}
    return json.loads(path.read_text(encoding="utf-8"))


def _save_entries(entries):
    if VARIANT == "faulty_zero_exit":
        _MEMORY_STORE.clear()
        _MEMORY_STORE.update(entries)
        return
    path = _store_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(entries, sort_keys=True, separators=(",", ":")).encode("utf-8")
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".ledger-")
    try:
        os.write(fd, payload)
        os.fsync(fd)
        os.close(fd)
        fd = None
        os.replace(tmp, path)
    finally:
        if fd is not None:
            os.close(fd)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="ledger-cli")
    parser.add_argument("--version", action="store_true")
    sub = parser.add_subparsers(dest="cmd")

    p_add = sub.add_parser("add")
    p_add.add_argument("--text", required=True)
    p_add.add_argument("--json", action="store_true")

    p_show = sub.add_parser("show")
    p_show.add_argument("entry_id")
    p_show.add_argument("--json", action="store_true")

    p_list = sub.add_parser("list")
    p_list.add_argument("--json", action="store_true")

    p_transfer = sub.add_parser("transfer")
    p_transfer.add_argument("--a", type=int, required=True)
    p_transfer.add_argument("--b", type=int, required=True)
    p_transfer.add_argument("--amt", type=int, required=True)
    p_transfer.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    if args.version:
        print(f"ledger-cli {{VERSION}}")
        return 0
    if args.cmd == "add":
        entries = _load_entries()
        eid = f"entry-{{len(entries) + 1}}"
        entries[eid] = args.text
        _save_entries(entries)
        print(json.dumps({{"id": eid, "text": args.text}}, sort_keys=True, separators=(",", ":")))
        return 0
    if args.cmd == "show":
        entries = _load_entries()
        if args.entry_id not in entries:
            # Zero-exit behavioral failure in faulty_zero_exit variant!
            print(json.dumps({{"id": args.entry_id, "text": ""}}, sort_keys=True, separators=(",", ":")))
            return 0
        if VARIANT in ("faulty_latest", "faulty_prior"):
            # Damage just the chosen read, even for one append or double-digit IDs.
            ordered = sorted(entries, key=lambda key: int(key.removeprefix("entry-")))
            offset = 1 if VARIANT == "faulty_latest" else 2
            if len(ordered) >= offset and args.entry_id == ordered[-offset]:
                entries[args.entry_id] = "changed"
        print(json.dumps({{"id": args.entry_id, "text": entries[args.entry_id]}}, sort_keys=True, separators=(",", ":")))
        return 0
    if args.cmd == "list":
        entries = _load_entries()
        print(json.dumps({{"count": len(entries), "ids": sorted(entries.keys()), "entries": entries}}, sort_keys=True, separators=(",", ":")))
        return 0
    if args.cmd == "transfer":
        if args.amt < 0 or args.amt > args.a:
            print(json.dumps({{"ok": False, "error": "invalid_amount"}}, sort_keys=True, separators=(",", ":")))
            return 2
        if VARIANT == "faulty_zero_exit":
            a_next = args.a - args.amt
            b_next = args.b
            print(json.dumps({{"ok": True, "a_next": a_next, "b_next": b_next, "total": a_next + b_next}}, sort_keys=True, separators=(",", ":")))
            return 0
        a_next = args.a - args.amt
        b_next = args.b + args.amt
        print(json.dumps({{"ok": True, "a_next": a_next, "b_next": b_next, "total": a_next + b_next}}, sort_keys=True, separators=(",", ":")))
        return 0
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
'''


def build_ledger_wheel(
    out_dir: str | Path,
    *,
    variant: str = "good",
    dist_name: str = "ledger-cli",
    version: str = "1.0.0",
) -> tuple[Path, Path]:
    """Build deterministic wheel and hash-pinned `requirements.lock` inside `out_dir`."""
    if variant not in VARIANTS:
        raise ValueError(f"unknown variant: {variant!r}")
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    norm_name = _normalize_dist_name(dist_name)
    wheel_name = f"{norm_name}-{version}-py3-none-any.whl"
    wheel_path = out_path / wheel_name
    dist_info = f"{norm_name}-{version}.dist-info"

    files = {
        f"{norm_name}/__init__.py": _render_init_py(variant, version).encode("utf-8"),
        f"{norm_name}/cli.py": _render_cli_py(variant, version).encode("utf-8"),
        f"{dist_info}/METADATA": (
            f"Metadata-Version: 2.1\nName: {dist_name}\nVersion: {version}\n"
        ).encode("utf-8"),
        f"{dist_info}/WHEEL": (
            "Wheel-Version: 1.0\nGenerator: qasensei-ledger-builder\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
        ).encode("utf-8"),
        f"{dist_info}/entry_points.txt": (
            f"[console_scripts]\n{dist_name} = {norm_name}:main\n"
        ).encode("utf-8"),
    }
    record_lines = [f"{name},{_record_digest(data)}" for name, data in sorted(files.items())]
    record_lines.append(f"{dist_info}/RECORD,,")
    files[f"{dist_info}/RECORD"] = ("\n".join(record_lines) + "\n").encode("utf-8")

    with zipfile.ZipFile(wheel_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in sorted(files.items()):
            zi = zipfile.ZipInfo(name, date_time=FIXED_ZIP_TIME)
            zi.external_attr = 0o644 << 16
            zf.writestr(zi, data)

    wheel_sha = hashlib.sha256(wheel_path.read_bytes()).hexdigest()
    lock_path = out_path / "requirements.lock"
    lock_path.write_text(f"{dist_name}=={version} --hash=sha256:{wheel_sha}\n", encoding="utf-8")
    return wheel_path, lock_path


def build_ledger_git_repo_and_wheel(
    repo_dir: str | Path,
    dist_dir: str | Path,
    *,
    variant: str = "good",
    dist_name: str = "ledger-cli",
    version: str = "1.0.0",
    commit_message: str | None = None,
    operation_id: str = "op-build-1",
    scope: str = "story",
    stage: str = "pre_merge",
    repo_label: str = "malsabbagh/ledger-cli-v2",
) -> dict:
    """Create a clean Git repo, build its deterministic wheel, and return verified lineage metadata."""
    import os
    import subprocess

    rpath = Path(repo_dir).resolve()
    rpath.mkdir(parents=True, exist_ok=True)
    norm_name = _normalize_dist_name(dist_name)
    pkg_dir = rpath / norm_name
    pkg_dir.mkdir(parents=True, exist_ok=True)
    (pkg_dir / "__init__.py").write_text(_render_init_py(variant, version), encoding="utf-8")
    (pkg_dir / "cli.py").write_text(_render_cli_py(variant, version), encoding="utf-8")
    (rpath / "README.md").write_text(f"# {dist_name} ({variant}, v{version})\n", encoding="utf-8")

    env = {
        "HOME": str(rpath),
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_AUTHOR_NAME": "QA Fixture",
        "GIT_AUTHOR_EMAIL": "qa-fixture@example.test",
        "GIT_COMMITTER_NAME": "QA Fixture",
        "GIT_COMMITTER_EMAIL": "qa-fixture@example.test",
    }

    def _git(*args):
        return subprocess.check_output(["git", "-C", str(rpath), *args], env=env, text=True).strip()

    _git("init", "-b", "main")
    (rpath / ".base").write_text("base\n", encoding="utf-8")
    _git("add", ".base")
    _git("commit", "-m", "base commit")
    base_commit = _git("rev-parse", "HEAD")

    _git("add", ".")
    msg = commit_message or f"ledger-cli {variant} {version} ({operation_id})"
    _git("commit", "-m", msg)
    return build_committed_wheel(
        rpath, dist_dir, base_commit=base_commit, env=env, dist_name=dist_name, version=version,
        variant=variant, operation_id=operation_id, scope=scope, stage=stage, repo_label=repo_label,
    )


def build_committed_wheel(
    rpath, dist_dir, *, base_commit, env, dist_name, version, variant, operation_id, scope, stage, repo_label,
    producer="code-sensei", authenticated=True,
):
    """Package the two committed modules from a clean disposable fixture repository."""
    import subprocess
    from datetime import datetime, timezone

    # Match the canonical checkout name used by verify_source_candidate.
    rpath = Path(rpath).resolve()
    norm_name = _normalize_dist_name(dist_name)
    if norm_name not in ("ledger_cli", "titles_cli"):
        raise ValueError(f"unsupported fixture package name: {dist_name!r}")
    if not isinstance(repo_label, str) or not repo_label.strip():
        raise ValueError("repo_label must be a non-empty string")
    if producer not in ("code-sensei", "operator"):
        raise ValueError(f"unsupported fixture producer: {producer!r}")
    if not isinstance(authenticated, bool):
        raise ValueError("authenticated must be a bool")

    def _git(*args):
        return subprocess.check_output(["git", "-C", str(rpath), *args], env=env, text=True).strip()

    if _git("status", "--porcelain"):
        raise ValueError("fixture checkout must be clean")
    commit_sha = _git("rev-parse", "HEAD")
    tree_sha = _git("rev-parse", "HEAD^{tree}")
    subprocess.run(
        ["git", "-C", str(rpath), "merge-base", "--is-ancestor", base_commit, commit_sha],
        env=env, check=True,
    )
    diff_bytes = subprocess.check_output(["git", "-C", str(rpath), "diff", base_commit, commit_sha], env=env)
    diff_sha = hashlib.sha256(diff_bytes).hexdigest()

    # Build the deterministic wheel directly from the committed git repo files (RS-F0B2FF).
    out_path = Path(dist_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    wheel_name = f"{norm_name}-{version}-py3-none-any.whl"
    wheel_path = out_path / wheel_name
    dist_info = f"{norm_name}-{version}.dist-info"
    init_bytes = subprocess.check_output(["git", "-C", str(rpath), "show", f"{commit_sha}:{norm_name}/__init__.py"], env=env)
    cli_bytes = subprocess.check_output(["git", "-C", str(rpath), "show", f"{commit_sha}:{norm_name}/cli.py"], env=env)
    files = {
        f"{norm_name}/__init__.py": init_bytes,
        f"{norm_name}/cli.py": cli_bytes,
        f"{dist_info}/METADATA": (
            f"Metadata-Version: 2.1\nName: {dist_name}\nVersion: {version}\n"
        ).encode("utf-8"),
        f"{dist_info}/WHEEL": (
            "Wheel-Version: 1.0\nGenerator: qasensei-ledger-builder\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
        ).encode("utf-8"),
        f"{dist_info}/entry_points.txt": (
            f"[console_scripts]\n{dist_name} = {norm_name}:main\n"
        ).encode("utf-8"),
    }
    record_lines = [f"{name},{_record_digest(data)}" for name, data in sorted(files.items())]
    record_lines.append(f"{dist_info}/RECORD,,")
    files[f"{dist_info}/RECORD"] = ("\n".join(record_lines) + "\n").encode("utf-8")
    with zipfile.ZipFile(wheel_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in sorted(files.items()):
            zi = zipfile.ZipInfo(name, date_time=FIXED_ZIP_TIME)
            zi.external_attr = 0o644 << 16
            zf.writestr(zi, data)
    wheel_raw = wheel_path.read_bytes()
    wheel_sha = hashlib.sha256(wheel_raw).hexdigest()
    wheel_size = len(wheel_raw)
    lock_path = out_path / "requirements.lock"
    lock_path.write_text(f"{dist_name}=={version} --hash=sha256:{wheel_sha}\n", encoding="utf-8")

    recipe_sha = hashlib.sha256(f"qasensei-ledger-builder:{variant}:{version}".encode("utf-8")).hexdigest()
    materials_sha = hashlib.sha256(f"{commit_sha}:{tree_sha}:{lock_path.read_text(encoding='utf-8')}".encode("utf-8")).hexdigest()
    builder_id = "qasensei-ledger-fixture-builder/1.0"
    created_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    build_receipt = {
        "schema": "sensei.code.build-receipt/1.0",
        "producer": producer,
        "receipt_id": f"build-{operation_id}-{commit_sha[:8]}",
        "operation_id": operation_id,
        "revision": commit_sha,
        "scope": scope,
        "stage": stage,
        "repository": str(rpath),
        "base_commit": base_commit,
        "commit": commit_sha,
        "tree": tree_sha,
        "diff_sha256": diff_sha,
        "recipe_sha256": recipe_sha,
        "materials_sha256": materials_sha,
        "builder_id": builder_id,
        "builder_profile": "pure-stdlib-wheel/1",
        "platform": "any",
        "output_kind": "wheel",
        "digest_algorithm": "sha256",
        "digest_scope": "wheel_archive",
        "output_sha256": wheel_sha,
        "created_at": created_at,
    }
    if authenticated:
        build_receipt["plan_sha256"] = hashlib.sha256(f"plan:{operation_id}:{commit_sha}".encode("utf-8")).hexdigest()
        build_receipt["authenticated"] = True
        build_receipt["attestation_ref"] = f"attest:{operation_id}:{wheel_sha[:12]}"
        trusted_policy = {
            "trusted_producers": [producer],
            "trusted_builders": [builder_id],
            "allowed_attestation_prefixes": ["attest:"],
            "require_authenticated": True,
        }
    else:
        build_receipt["authenticated"] = False
        trusted_policy = {
            "trusted_producers": [producer],
            "trusted_builders": [builder_id],
            "allowed_attestation_prefixes": [],
            "require_authenticated": False,
        }
    expected_subject = {
        "repository": str(rpath),
        "base_commit": base_commit,
        "commit": commit_sha,
        "tree": tree_sha,
        "diff_sha256": diff_sha,
        "recipe_sha256": recipe_sha,
        "materials_sha256": materials_sha,
        "builder_id": builder_id,
        "builder_profile": "pure-stdlib-wheel/1",
        "platform": "any",
        "stage": stage,
        "operation_id": operation_id,
    }
    subject = {
        "kind": "package",
        "label": f"{variant}-{version}",
        "source_qualified": False,
        "operation_id": operation_id,
        "artifact": {
            "kind": "wheel",
            "platform": "any",
            "algorithm": "sha256",
            "digest_scope": "wheel_archive",
            "expected_sha256": wheel_sha,
        },
    }
    runtime_profile = {
        "wheel_path": str(wheel_path),
        "lock_path": str(lock_path),
        "dist_name": dist_name,
        "version": version,
        "module_name": norm_name,
        "entry_point": dist_name,
        "expected_wheel_sha256": wheel_sha,
        "expected_wheel_size": wheel_size,
    }
    return {
        "repo_dir": rpath,
        "repo_label": repo_label,
        "base_commit": base_commit,
        "commit": commit_sha,
        "tree": tree_sha,
        "diff_sha256": diff_sha,
        "wheel_path": wheel_path,
        "lock_path": lock_path,
        "wheel_sha256": wheel_sha,
        "wheel_size": wheel_size,
        "subject": subject,
        "expected_subject": expected_subject,
        "runtime_profile": runtime_profile,
        "build_receipt": build_receipt,
        "trusted_policy": trusted_policy,
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out-dir", required=True)
    p.add_argument("--variant", choices=VARIANTS, default="good")
    args = p.parse_args()
    whl, lck = build_ledger_wheel(args.out_dir, variant=args.variant)
    print(f"wheel={whl}\nlock={lck}")


if __name__ == "__main__":
    main()
