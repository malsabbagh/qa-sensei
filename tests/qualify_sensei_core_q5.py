"""Opt-in Q5 installed qualification runner for QA-Sensei (#127 / #122).

Runs strictly outside all source checkouts using a Core-free standalone venv and
an explicitly Core-enabled integrated venv against the frozen shared 3-repo
synthetic retry scenario (`sensei.shared-scenario/1`). Emits:
  - Paired `installed_offline` rows (`--out-rows`)
  - Original QA `sensei.integration-proof/1` (`--out-proof`, promoted atomically
    ONLY on 100% pass of all 8 scenarios + mandatory core5 suite + all pin/effect checks)
  - Redacted operator qualification report (`--out-report`)
"""
from __future__ import annotations

import argparse
import ast
from base64 import urlsafe_b64encode
import csv
from email.parser import BytesParser
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable
import zipfile

REPO_ROOT = Path(__file__).resolve().parents[1]
PRODUCT = "qa-sensei"
CORE_DIST = "sensei-core"
ALL_PRODUCTS = ("code-sensei", "manager-sensei", "review-sensei", "qa-sensei")
ROLES = ("gateway", "service", "client")
ALL_SCENARIOS = (
    "amplified",
    "feasible",
    "already_fixed",
    "stale_peer",
    "narrower_scope",
    "missing_component",
    "unredacted_transfer",
    "forged_approval",
)
NUMERIC_SCENARIOS = ("amplified", "feasible", "already_fixed")
EXPECTED_DECISIONS = {
    "amplified": "failed",
    "feasible": "passed",
    "already_fixed": "passed",
    "stale_peer": "incomplete",
    "narrower_scope": "incomplete",
    "missing_component": "incomplete",
    "unredacted_transfer": "blocked",
    "forged_approval": "blocked",
}
EXPECTED_ATTEMPTS = {"amplified": 9, "feasible": 3, "already_fixed": 3}
EXPECTED_INITIAL_ATTEMPTS = {"amplified": 27, "feasible": 9, "already_fixed": 3}
UNSUPPORTED_ROUTES = ["api", "native_cli"]
QUALIFICATION_ISSUE = 127
PROOF_SCHEMA = "sensei.integration-proof/1"
EFFECT_CATEGORIES = ("dispatches", "charges", "tests", "approvals", "writes")
EFFECTS_ZERO = dict.fromkeys(EFFECT_CATEGORIES, 0)
INSTALL_CHECK_KEYS = ("outside_checkout", "standalone_without_core", "explicit_opt_in")
CHECKS_ORDER = (
    "independent_source_verified",
    "policy_preserved",
    "receipt_attributed",
    "isolated_state",
    "cold_warm_parity",
    "cache_eviction",
    "missing_receipt_hold",
    "rollback",
    "transport_canaries",
    "no_shared_authority",
)
COMPARABLE_METRICS = (
    "parse_count",
    "source_bytes",
    "wire_bytes",
    "work_units",
    "index_units",
    "usage_units",
    "wall_ms",
    "peak_bytes",
    "disk_bytes",
)
PROBE_MODULE = "qa_retry_impact_probe"
PROBE_DIST = "qa-retry-impact-probe"
R6_APPROVED_PIN = "b93c2d10bb305a2c222d902371c7f9ec7b9fece942850b555451eff8d8e938d0"
R6_PATCHED_PIN = "270f3091816b5641988afa9d12c79ca73aeb48ca807196d6a1334850667c8da8"

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
OID_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
VERSION_RE = re.compile(
    r"^[0-9]+(?:\.[0-9]+){1,4}(?:(?:a|b|rc)[0-9]+)?(?:\.post[0-9]+)?(?:\.dev[0-9]+)?$"
)
ZERO_VERSION_RE = re.compile(
    r"^0+(?:\.0+)*(?:(?:a|b|rc)0+)?(?:\.post0+)?(?:\.dev0+)?$"
)


class QualificationError(RuntimeError):
    """Fail-closed qualification refusal with machine-readable reason code."""

    def __init__(self, code: str, message: str | None = None) -> None:
        self.code = code
        self.message = message or code
        super().__init__(f"{code}: {self.message}" if message else code)


def canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def canon_lf(value: Any) -> bytes:
    return canonical(value) + b"\n"


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _loads_strict(raw: bytes, *, code: str = "invalid_json") -> Any:
    def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise QualificationError(code, f"duplicate JSON key: {k}")
            out[k] = v
        return out

    def _reject_const(token: str) -> Any:
        raise QualificationError(code, f"invalid JSON constant: {token}")

    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_pairs,
            parse_constant=_reject_const,
        )
    except QualificationError:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise QualificationError(code, str(exc)) from None


def _is_nonzero_sha256(value: Any) -> bool:
    return type(value) is str and HEX64_RE.fullmatch(value) is not None and value != "0" * 64


def _is_nonzero_oid(value: Any) -> bool:
    return type(value) is str and OID_RE.fullmatch(value) is not None and set(value) != {"0"}


def _is_valid_version(value: Any) -> bool:
    return (
        type(value) is str
        and 1 <= len(value) <= 64
        and VERSION_RE.fullmatch(value) is not None
        and ZERO_VERSION_RE.fullmatch(value) is None
    )


def _is_nonneg_int(value: Any) -> bool:
    return type(value) is int and 0 <= value <= (1 << 53) - 1


def _norm_pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _unlink_if_exists(path: Path | None) -> None:
    if path is not None and (path.exists() or path.is_symlink()):
        path.unlink()


def _write_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.tmp-{os.getpid()}-{time.time_ns()}"
    try:
        with tmp.open("wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except Exception:
        _unlink_if_exists(tmp)
        raise


def _dir_disk_bytes(root: Path) -> int:
    if not root.exists():
        return 0
    total = 0
    for entry in root.rglob("*"):
        if entry.is_file() and not entry.is_symlink():
            total += entry.stat().st_size
    return total


def _git(repo: Path, *args: str) -> bytes:
    env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_ALLOW_PROTOCOL": "",
        "GIT_TERMINAL_PROMPT": "0",
    }
    proc = subprocess.run(
        ["git", "-C", str(repo), "-c", "core.hooksPath=" + os.devnull, *args],
        check=True,
        capture_output=True,
        env=env,
        stdin=subprocess.DEVNULL,
        timeout=20,
    )
    return proc.stdout


def _build_wheel(
    directory: Path, module_name: str, source_bytes: bytes, *, probe: bool = False
) -> tuple[Path, str]:
    dist = module_name.replace("_", "-")
    meta = f"{module_name}-1.0.dist-info"
    contents = {
        f"{module_name}.py": source_bytes,
        f"{meta}/METADATA": f"Metadata-Version: 2.1\nName: {dist}\nVersion: 1.0\n".encode("ascii"),
        f"{meta}/WHEEL": b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
    }
    if probe:
        contents[f"{meta}/entry_points.txt"] = (
            b"[console_scripts]\nqa-retry-impact-probe = qa_retry_impact_probe:main\n"
        )
    records = []
    for name, raw in sorted(contents.items()):
        b64 = urlsafe_b64encode(hashlib.sha256(raw).digest()).rstrip(b"=").decode("ascii")
        records.append(f"{name},sha256={b64},{len(raw)}\n")
    manifest = f"{meta}/RECORD"
    contents[manifest] = ("".join(records) + f"{manifest},,\n").encode("ascii")
    path = directory / f"{module_name}-1.0-py3-none-any.whl"
    with zipfile.ZipFile(path, mode="w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, raw in sorted(contents.items()):
            info = zipfile.ZipInfo(name, date_time=(2025, 1, 1, 0, 0, 0))
            info.external_attr = 0o644 << 16
            archive.writestr(info, raw)
    return path, sha256_bytes(path.read_bytes())


def _dir_snapshot(root: Path) -> dict[str, bytes]:
    if not root.exists():
        return {}
    return {
        str(p.relative_to(root)): p.read_bytes()
        for p in sorted(root.rglob("*"))
        if p.is_file() and not p.is_symlink()
    }


def _clean_env(bin_dir: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "PATH": f"{bin_dir}:{os.environ.get('PATH', os.defpath)}",
        "LC_ALL": "C",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    if extra:
        env.update(extra)
    return env


def _run_py(
    python: Path,
    code: str,
    *,
    cwd: Path,
    extra_env: dict[str, str] | None = None,
    timeout: int = 120,
) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(python), "-I", "-B", "-c", code],
        cwd=str(cwd),
        env=_clean_env(python.parent, extra_env),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _run_cli(cli: Path, args: list[str], *, cwd: Path, timeout: int = 120) -> tuple[int, dict]:
    proc = subprocess.run(
        [str(cli), *args],
        cwd=str(cwd),
        env=_clean_env(cli.parent),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if not proc.stdout.strip():
        raise QualificationError(
            "cli_empty_output",
            f"CLI {cli.name} {args[:2]} produced empty stdout (exit={proc.returncode})",
        )
    return proc.returncode, json.loads(proc.stdout)


def _is_outside(path: Path, checkout: Path) -> bool:
    return not path.resolve(strict=False).is_relative_to(checkout.resolve(strict=False))


def _validate_build_pin(dist_name: str, pin: Any) -> dict[str, str]:
    if type(pin) is not dict or set(pin.keys()) != {"revision", "version", "sha256"}:
        raise QualificationError("invalid_build_pin", f"malformed build pin for {dist_name}")
    if not _is_nonzero_oid(pin["revision"]):
        raise QualificationError("invalid_build_revision", f"invalid or zero revision for {dist_name}")
    if not _is_valid_version(pin["version"]):
        raise QualificationError("invalid_build_version", f"invalid or placeholder version for {dist_name}")
    if not _is_nonzero_sha256(pin["sha256"]):
        raise QualificationError("invalid_build_sha256", f"invalid or zero sha256 for {dist_name}")
    return {"revision": pin["revision"], "version": pin["version"], "sha256": pin["sha256"]}


def _verify_wheel_archive(wheel_path: Path, dist_name: str, expected_pin: dict[str, str]) -> dict[str, Any]:
    if not wheel_path.is_file() or wheel_path.suffix != ".whl":
        raise QualificationError("wheel_archive_missing", f"missing or invalid wheel archive for {dist_name}")
    raw = wheel_path.read_bytes()
    actual_sha = sha256_bytes(raw)
    if actual_sha != expected_pin["sha256"]:
        raise QualificationError(
            "wheel_digest_mismatch",
            f"{dist_name} wheel sha256 mismatch: expected {expected_pin['sha256']}, got {actual_sha}",
        )
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            meta_entries = [
                info
                for info in archive.infolist()
                if info.filename.count("/") == 1 and info.filename.endswith(".dist-info/METADATA")
            ]
            if len(meta_entries) != 1:
                raise QualificationError("wheel_metadata_invalid", f"{dist_name} wheel missing METADATA")
            meta_info = meta_entries[0]
            dist_info_prefix = meta_info.filename.removesuffix("METADATA")
            headers = BytesParser().parsebytes(archive.read(meta_info), headersonly=True)
            names = headers.get_all("Name") or []
            versions = headers.get_all("Version") or []
            if len(names) != 1 or _norm_pep503(names[0]) != dist_name:
                raise QualificationError(
                    "wheel_product_mismatch",
                    f"expected {dist_name}, got {names}",
                )
            if len(versions) != 1 or versions[0] != expected_pin["version"] or not _is_valid_version(versions[0]):
                raise QualificationError(
                    "wheel_version_mismatch",
                    f"{dist_name} version mismatch: expected {expected_pin['version']}, got {versions}",
                )
            wheel_meta_name = dist_info_prefix + "WHEEL"
            if wheel_meta_name not in archive.namelist():
                raise QualificationError("wheel_metadata_invalid", f"{dist_name} wheel missing WHEEL")
            record_name = dist_info_prefix + "RECORD"
            if record_name not in archive.namelist():
                raise QualificationError("wheel_record_missing", f"{dist_name} wheel missing RECORD")
            record_rows: dict[str, tuple[str, str]] = {}
            for row in csv.reader(io.StringIO(archive.read(record_name).decode("utf-8"))):
                if not row or not row[0]:
                    continue
                if len(row) != 3:
                    raise QualificationError("wheel_record_invalid", f"bad RECORD row in {dist_name}")
                record_rows[row[0]] = (row[1], row[2])
            for info in archive.infolist():
                if info.is_dir():
                    continue
                if info.filename not in record_rows:
                    raise QualificationError(
                        "wheel_record_incomplete",
                        f"unrecorded member {info.filename} in {dist_name}",
                    )
                if info.filename == record_name:
                    continue
                digest_field, size_field = record_rows[info.filename]
                if not digest_field.startswith("sha256="):
                    raise QualificationError(
                        "wheel_record_invalid",
                        f"missing sha256 in RECORD for {info.filename}",
                    )
                member_bytes = archive.read(info)
                actual_b64 = (
                    urlsafe_b64encode(hashlib.sha256(member_bytes).digest())
                    .rstrip(b"=")
                    .decode("ascii")
                )
                if digest_field[len("sha256="):] != actual_b64 or size_field != str(len(member_bytes)):
                    raise QualificationError(
                        "wheel_record_mismatch",
                        f"member digest mismatch for {info.filename} in {dist_name}",
                    )
    except QualificationError:
        raise
    except (zipfile.BadZipFile, OSError, KeyError, UnicodeError, csv.Error, RuntimeError) as exc:
        raise QualificationError("wheel_archive_invalid", f"{dist_name}: {exc}") from None
    return {
        "distribution": dist_name,
        "version": expected_pin["version"],
        "revision": expected_pin["revision"],
        "sha256": actual_sha,
    }


def _verify_projection_doc(projection: Any) -> dict[str, Any]:
    if (
        type(projection) is not dict
        or set(projection.keys()) != {"snapshot_digest", "extractions", "readers", "evidence"}
    ):
        raise QualificationError("projection_invalid", "projection keys/type invalid")
    if projection["evidence"] != "installed_offline":
        raise QualificationError("projection_invalid", f"unsupported projection evidence: {projection['evidence']}")
    if not _is_nonzero_sha256(projection["snapshot_digest"]):
        raise QualificationError("projection_zero_or_invalid_digest", "snapshot_digest must be real nonzero sha256")
    if type(projection["extractions"]) is not int or projection["extractions"] != 1:
        raise QualificationError("projection_invalid_extractions", "projection extractions must equal 1")
    readers = projection["readers"]
    if type(readers) is not dict or set(readers.keys()) != set(ALL_PRODUCTS):
        raise QualificationError("projection_missing_readers", "projection must include all 4 product readers")
    unverified = [p for p in ALL_PRODUCTS if readers.get(p) != "verified"]
    if unverified:
        raise QualificationError("projection_reader_unverified", f"unverified readers: {unverified}")
    return projection


def _read_regular_under(root: Path, rel: str, *, code: str = "shared_export_invalid") -> tuple[Path, bytes]:
    root_real = root.resolve(strict=True)
    target = root_real / rel
    if target.is_symlink():
        raise QualificationError(code, f"symlink not allowed: {rel}")
    try:
        resolved = target.resolve(strict=True)
    except OSError:
        raise QualificationError(code, f"missing required file: {rel}") from None
    if not resolved.is_relative_to(root_real) or not resolved.is_file():
        raise QualificationError(code, f"file outside root or non-regular: {rel}")
    return resolved, resolved.read_bytes()


def _verify_shared_export_dir(
    shared_dir: Path,
    projection: dict[str, Any],
    integrated_cli: Path,
    work_dir: Path,
) -> dict[str, Any]:
    if not shared_dir.is_dir():
        raise QualificationError("shared_export_missing", f"not a directory: {shared_dir}")
    shared_real = shared_dir.resolve(strict=True)

    _, manifest_raw = _read_regular_under(shared_real, "manifest.json")
    _, baseline_raw = _read_regular_under(shared_real, "baseline.json")
    grant_path, grant_raw = _read_regular_under(shared_real, "grant.json")
    snapshot_path, snapshot_raw = _read_regular_under(shared_real, "snapshot.json")
    _, shared_proj_raw = _read_regular_under(shared_real, "projection.json")

    manifest_doc = _loads_strict(manifest_raw, code="shared_export_invalid")
    baseline_doc = _loads_strict(baseline_raw, code="shared_export_invalid")
    grant_doc = _loads_strict(grant_raw, code="shared_export_invalid")
    snapshot_doc = _loads_strict(snapshot_raw, code="shared_export_invalid")
    shared_proj_doc = _loads_strict(shared_proj_raw, code="shared_export_invalid")

    if not isinstance(manifest_doc, dict):
        raise QualificationError("shared_export_invalid", "manifest.json must be an object")
    if not isinstance(baseline_doc, dict) or not baseline_doc:
        raise QualificationError("shared_export_invalid", "baseline.json must be a non-empty object")
    if not isinstance(grant_doc, dict) or not isinstance(snapshot_doc, dict):
        raise QualificationError("shared_export_invalid", "grant.json and snapshot.json must be objects")

    policy_digest = digest(baseline_doc)
    if not _is_nonzero_sha256(policy_digest):
        raise QualificationError("shared_export_policy_mismatch", "invalid baseline policy_digest")
    if grant_doc.get("policy_digest") != policy_digest:
        raise QualificationError(
            "shared_export_policy_mismatch",
            "grant.json policy_digest != sha256(canonical(baseline.json))",
        )
    if snapshot_doc.get("schema") != "sensei.knowledge/1":
        raise QualificationError("shared_export_invalid", "unexpected snapshot.json schema")
    if snapshot_doc.get("policy_digest") != policy_digest:
        raise QualificationError(
            "shared_export_policy_mismatch",
            "snapshot.json policy_digest != sha256(canonical(baseline.json))",
        )

    snap_digest = snapshot_doc.get("digest")
    if not _is_nonzero_sha256(snap_digest):
        raise QualificationError("shared_export_invalid", "invalid snapshot digest")
    if snap_digest != projection["snapshot_digest"]:
        raise QualificationError(
            "shared_export_snapshot_mismatch",
            "shared-export snapshot digest != --projection snapshot_digest",
        )
    if grant_doc.get("snapshot_digest") != snap_digest:
        raise QualificationError(
            "shared_export_grant_mismatch",
            "grant.json snapshot_digest != snapshot.json digest",
        )

    if (
        type(shared_proj_doc) is not dict
        or set(shared_proj_doc.keys()) != {"snapshot_digest", "extractions", "readers", "evidence"}
        or shared_proj_doc["evidence"] != "installed_offline"
        or shared_proj_doc["extractions"] != 1
        or shared_proj_doc["snapshot_digest"] != snap_digest
        or type(shared_proj_doc["readers"]) is not dict
        or not set(shared_proj_doc["readers"].keys()) <= set(ALL_PRODUCTS)
        or not all(v == "verified" for v in shared_proj_doc["readers"].values())
    ):
        raise QualificationError("shared_export_projection_mismatch", "shared-export projection.json invalid")

    # Verify manifest pin fields when present
    manifest_checks = (
        ("policy_digest", policy_digest),
        ("baseline_digest", policy_digest),
        ("snapshot_digest", snap_digest),
        ("extractions", 1),
        ("baseline_sha256", sha256_bytes(baseline_raw)),
        ("grant_digest", digest(grant_doc)),
        ("grant_sha256", sha256_bytes(grant_raw)),
        ("snapshot_sha256", sha256_bytes(snapshot_raw)),
        ("projection_digest", digest(shared_proj_doc)),
        ("projection_sha256", sha256_bytes(shared_proj_raw)),
    )
    for key, expected in manifest_checks:
        if key in manifest_doc and manifest_doc[key] != expected:
            raise QualificationError(
                "shared_export_manifest_mismatch",
                f"manifest.json field {key} mismatch",
            )

    repos = snapshot_doc.get("repositories")
    if not isinstance(repos, list) or not repos:
        raise QualificationError("shared_export_invalid", "snapshot.json repositories missing")
    repos_app = shared_real / "repos" / "app"
    if not repos_app.is_dir() or repos_app.is_symlink():
        raise QualificationError("shared_export_missing_repo", "repos/app directory missing")
    roots_map: dict[str, str] = {}
    for pin in repos:
        if not isinstance(pin, dict) or not isinstance(pin.get("id"), str):
            raise QualificationError("shared_export_invalid", "invalid snapshot repository pin")
        repo_path = shared_real / "repos" / pin["id"]
        if repo_path.is_symlink() or not repo_path.is_dir():
            raise QualificationError("shared_export_missing_repo", f"missing repo root repos/{pin['id']}")
        resolved_repo = repo_path.resolve(strict=True)
        if not resolved_repo.is_relative_to(shared_real):
            raise QualificationError("shared_export_invalid", f"repo root escapes shared_export_dir: {pin['id']}")
        roots_map[pin["id"]] = str(resolved_repo)
    if "app" not in roots_map:
        raise QualificationError("shared_export_missing_repo", "snapshot.json does not pin repos/app")

    verify_dir = work_dir / "shared-export-verify"
    verify_dir.mkdir(parents=True, exist_ok=True)
    roots_file = verify_dir / "roots.json"
    roots_file.write_bytes(canonical(roots_map))
    rc, resp = _run_cli(
        integrated_cli,
        [
            "architecture",
            "snapshot-preview",
            "--knowledge-snapshot",
            str(snapshot_path),
            "--knowledge-grant",
            str(grant_path),
            "--knowledge-roots",
            str(roots_file),
        ],
        cwd=verify_dir,
    )
    if (
        rc != 0
        or resp.get("status") != "verified"
        or resp.get("snapshot_digest") != snap_digest
        or resp.get("omissions") != 0
        or not _is_nonneg_int(resp.get("observed_fact_count"))
        or resp["observed_fact_count"] < 1
    ):
        raise QualificationError(
            "shared_export_reader_refused",
            f"QA installed reader refused shared-export snapshot: rc={rc} resp={resp}",
        )
    return {
        "verified": True,
        "policy_digest": policy_digest,
        "snapshot_digest": snap_digest,
        "repositories": sorted(roots_map.keys()),
        "observed_fact_count": resp["observed_fact_count"],
        "omissions": resp["omissions"],
    }


def _inspect_installed_env(
    python: Path,
    cwd: Path,
    *,
    expect_core: bool,
    qa_pin: dict[str, str],
    qa_wheel: Path,
    core_pin: dict[str, str] | None = None,
    core_wheel: Path | None = None,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    """Verify installed files byte-for-byte against wheel RECORD/zip members inside target venv."""
    payload = {
        "expect_core": expect_core,
        "repo_root": str(repo_root.resolve()),
        "qa_pin": qa_pin,
        "qa_wheel": str(qa_wheel.resolve()),
        "core_pin": core_pin,
        "core_wheel": str(core_wheel.resolve()) if core_wheel is not None else None,
    }
    probe_code = f"""
import base64, csv, hashlib, importlib.metadata, importlib.resources, importlib.util, io, json, re, sys, zipfile
from pathlib import Path

cfg = json.loads({json.dumps(json.dumps(payload))})
HEX64_RE = re.compile(r"^[0-9a-f]{{64}}$")
prefix = Path(sys.prefix).resolve()
repo_root = Path(cfg["repo_root"]).resolve()

def fail(code, detail):
    print(json.dumps({{"ok": False, "code": code, "detail": detail}}, sort_keys=True))
    raise SystemExit(0)

def verify_record_integrity(dist):
    record_text = dist.read_text("RECORD")
    if not record_text:
        return False, set()
    verified = set()
    for row in csv.reader(io.StringIO(record_text)):
        if not row or not row[0]:
            continue
        rel = row[0]
        digest_field = row[1] if len(row) > 1 else ""
        size_field = row[2] if len(row) > 2 else ""
        if not digest_field:
            continue
        if not digest_field.startswith("sha256="):
            return False, set()
        expected_b64 = digest_field[len("sha256="):]
        located = Path(dist.locate_file(rel))
        try:
            resolved = located.resolve(strict=True)
        except OSError:
            return False, set()
        if not resolved.is_relative_to(prefix):
            return False, set()
        raw = resolved.read_bytes()
        if size_field and str(len(raw)) != size_field:
            return False, set()
        actual_b64 = base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).rstrip(b"=").decode("ascii")
        if actual_b64 != expected_b64:
            return False, set()
        verified.add(resolved)
    return bool(verified), verified

def verify_wheel_members(dist, wheel_path):
    wp = Path(wheel_path)
    if not wp.is_file():
        return False, None, set()
    wheel_sha = hashlib.sha256(wp.read_bytes()).hexdigest()
    owned = {{str(f) for f in (dist.files or [])}}
    verified = set()
    with zipfile.ZipFile(wp) as archive:
        members = [
            info for info in archive.infolist()
            if ".dist-info/" not in info.filename and not info.is_dir()
        ]
        if not members or len(members) > 20000:
            return False, wheel_sha, set()
        for member in members:
            if member.filename not in owned:
                return False, wheel_sha, set()
            located = Path(dist.locate_file(member.filename))
            try:
                resolved = located.resolve(strict=True)
            except OSError:
                return False, wheel_sha, set()
            if not resolved.is_relative_to(prefix):
                return False, wheel_sha, set()
            if resolved.stat().st_size != member.file_size or resolved.read_bytes() != archive.read(member):
                return False, wheel_sha, set()
            verified.add(resolved)
    return True, wheel_sha, verified

def check_direct_url(dist):
    raw = dist.read_text("direct_url.json")
    if not raw:
        return True, None
    try:
        doc = json.loads(raw)
    except ValueError:
        return False, None
    dir_info = doc.get("dir_info")
    if isinstance(dir_info, dict) and dir_info.get("editable") is True:
        return False, None
    archive_info = doc.get("archive_info")
    if isinstance(archive_info, dict):
        hashes = archive_info.get("hashes")
        if isinstance(hashes, dict) and isinstance(hashes.get("sha256"), str):
            cand = hashes["sha256"].strip().lower()
            if HEX64_RE.fullmatch(cand):
                return True, cand
        single = archive_info.get("hash")
        if isinstance(single, str) and single.startswith("sha256="):
            cand = single[len("sha256="):].strip().lower()
            if HEX64_RE.fullmatch(cand):
                return True, cand
    return True, None

def inspect_binding(dist_name, module_name, expected_pin, wheel_path):
    spec = importlib.util.find_spec(module_name)
    if spec is None or spec.origin is None:
        fail("installed_env_check_failed", f"missing module {{module_name}}")
    pkg_file = Path(spec.origin).resolve()
    in_prefix = pkg_file.is_relative_to(prefix)
    outside_checkout = not pkg_file.is_relative_to(repo_root)
    if not in_prefix or not outside_checkout:
        fail("editable_or_checkout_import", f"{{module_name}} resolved outside prefix or inside checkout: {{pkg_file}}")
    try:
        dist = importlib.metadata.distribution(dist_name)
    except importlib.metadata.PackageNotFoundError:
        fail("installed_env_check_failed", f"missing distribution {{dist_name}}")
    direct_ok, direct_sha = check_direct_url(dist)
    if not direct_ok:
        fail("editable_install_rejected", f"editable or invalid direct_url for {{dist_name}}")
    rec_ok, rec_paths = verify_record_integrity(dist)
    if not rec_ok or pkg_file not in rec_paths:
        fail("record_integrity_failed", f"RECORD verification failed for {{dist_name}}")
    mem_ok, wheel_sha, wheel_paths = verify_wheel_members(dist, wheel_path)
    if not mem_ok or wheel_sha is None or pkg_file not in wheel_paths:
        fail("wheel_binding_failed", f"installed member bytes mismatch wheel for {{dist_name}}")
    if direct_sha is not None and direct_sha != wheel_sha:
        fail("wheel_binding_failed", f"direct_url sha256 mismatch for {{dist_name}}")
    if dist.version != expected_pin["version"]:
        fail("wheel_version_mismatch", f"{{dist_name}} installed version {{dist.version}} != {{expected_pin['version']}}")
    if wheel_sha != expected_pin["sha256"]:
        fail("wheel_digest_mismatch", f"{{dist_name}} wheel sha256 mismatch")
    return {{
        "version": dist.version,
        "wheel_sha256": wheel_sha,
        "pkg_file": str(pkg_file),
        "in_prefix": in_prefix,
        "outside_checkout": outside_checkout,
        "record_verified": True,
        "wheel_bound": True,
    }}

qa_info = inspect_binding("qa-sensei", "qasensei_v2", cfg["qa_pin"], cfg["qa_wheel"])

core_spec = importlib.util.find_spec("sensei_core")
core_dists = [d.version for d in importlib.metadata.distributions(name="sensei-core")]
if cfg["expect_core"]:
    if core_spec is None or not core_dists:
        fail("integrated_core_missing", "sensei-core not installed in integrated env")
    core_info = inspect_binding("sensei-core", "sensei_core", cfg["core_pin"], cfg["core_wheel"])
    core_present = True
else:
    if core_spec is not None or core_dists:
        fail("standalone_core_present", "sensei-core must not be installed in standalone env")
    try:
        import sensei_core  # noqa: F401
        fail("standalone_core_present", "import sensei_core succeeded in standalone env")
    except ModuleNotFoundError:
        pass
    core_info = None
    core_present = False

import qasensei_v2
from qasensei_v2.architecture.retry import CLIENT_RETRY_POLICY
from qasensei_v2.common import normalized_sha

probe_bytes = importlib.resources.files("qasensei_v2.architecture").joinpath("retry_probe.py").read_bytes()
print(json.dumps({{
    "ok": True,
    "platform": "macos" if sys.platform == "darwin" else "linux",
    "python": f"{{sys.version_info.major}}.{{sys.version_info.minor}}",
    "python_full": sys.version,
    "prefix": str(prefix),
    "qa_file": str(Path(qasensei_v2.__file__).resolve()),
    "qa_binding": qa_info,
    "core_present": core_present,
    "core_binding": core_info,
    "policy_digest": normalized_sha(CLIENT_RETRY_POLICY),
    "probe_sha256": hashlib.sha256(probe_bytes).hexdigest(),
    "probe_hex": probe_bytes.hex(),
}}, sort_keys=True))
"""
    proc = _run_py(python, probe_code, cwd=cwd)
    if proc.returncode != 0 or not proc.stdout.strip():
        raise QualificationError(
            "installed_env_check_failed",
            f"environment inspection failed for {python}: {proc.stderr.strip() or proc.stdout.strip()}",
        )
    data = json.loads(proc.stdout)
    if not data.get("ok"):
        raise QualificationError(data.get("code", "installed_env_check_failed"), data.get("detail", ""))
    return data


def validate_effect_observation(
    observation: Any,
    *,
    phase: str,
    scenario: str,
    require_zero: bool = True,
) -> dict[str, int]:
    """Fail-closed validation of an EffectObserver observation across all 5 categories."""
    if not isinstance(observation, dict) or observation.get("observer_available") is not True:
        raise QualificationError(
            "effect_observer_unavailable",
            f"effect observer unavailable for {scenario}:{phase}",
        )
    effects = observation.get("effects")
    if not isinstance(effects, dict) or set(effects.keys()) != set(EFFECT_CATEGORIES):
        raise QualificationError(
            "invalid_effect_observation",
            f"malformed effect categories for {scenario}:{phase}",
        )
    validated: dict[str, int] = {}
    for category in EFFECT_CATEGORIES:
        value = effects[category]
        if not _is_nonneg_int(value):
            raise QualificationError(
                "invalid_effect_observation",
                f"non-integer effect value {scenario}:{phase}.{category}={value!r}",
            )
        if require_zero and value != 0:
            raise QualificationError(
                f"{phase}_nonzero_{category}",
                f"nonzero {phase} effect {category}={value} in {scenario}",
            )
        validated[category] = value
    diagnostics = observation.get("diagnostics")
    if diagnostics is not None:
        if not isinstance(diagnostics, dict):
            raise QualificationError(
                "invalid_effect_observation",
                f"malformed effect diagnostics for {scenario}:{phase}",
            )
        intent_writes = diagnostics.get("dispatch_intent_writes", 0)
        if not _is_nonneg_int(intent_writes):
            raise QualificationError(
                "invalid_effect_observation",
                f"invalid dispatch_intent_writes for {scenario}:{phase}",
            )
        if require_zero and intent_writes != 0:
            raise QualificationError(
                f"{phase}_nonzero_writes",
                f"nonzero {phase} dispatch_intent_writes={intent_writes} in {scenario}",
            )
    return validated


def _results_equivalent(
    expected: Any, observed: Any, *, expected_status: str | None = None
) -> bool:
    """Explicit non-null canonical digest + status equivalence check for replay/restart."""
    if not isinstance(expected, dict) or not isinstance(observed, dict):
        return False
    if expected_status is not None and observed.get("status") != expected_status:
        return False
    return digest(expected) == digest(observed)


NEGATIVE_EXPECTED_RAW_STATUS = {
    "stale_peer": ("incomplete", "stale"),
    "narrower_scope": ("incomplete", "denied"),
    "missing_component": ("incomplete", "incomplete"),
    "unredacted_transfer": ("blocked", "blocked"),
    "forged_approval": ("blocked", "blocked"),
}


def _derive_negative_decision(
    scenario: str, mode: str, obs: Any, *, hold_cp_exists: bool
) -> str:
    """Derive normalized negative decision strictly from observed boundary output."""
    if not isinstance(obs, dict) or hold_cp_exists:
        return "unexpected"
    status = obs.get("status")
    if scenario == "stale_peer":
        expected_raw = "incomplete" if mode == "standalone" else "stale"
        return "incomplete" if status == expected_raw else "unexpected"
    if scenario == "narrower_scope":
        if mode == "standalone":
            return (
                "incomplete"
                if status == "incomplete" and obs.get("reason") == "missing_runtime_peer"
                else "unexpected"
            )
        return "incomplete" if status == "denied" else "unexpected"
    if scenario == "missing_component":
        if mode == "standalone":
            return (
                "incomplete"
                if status == "incomplete" and obs.get("reason") == "missing_runtime_peer"
                else "unexpected"
            )
        return "incomplete" if status == "incomplete" else "unexpected"
    if scenario == "unredacted_transfer":
        return "blocked" if status == "blocked" and obs.get("leaks") == 0 else "unexpected"
    if scenario == "forged_approval":
        return "blocked" if status == "blocked" else "unexpected"
    return "unexpected"


def _make_subject(
    work_dir: Path,
    *,
    policy_digest: str,
    roots: dict[str, Path],
    wheel_specs: dict[str, dict],
    probe_wheel: Path,
    probe_sha: str,
    changed: list[str],
    omit_role: str | None = None,
) -> tuple[dict, Path, str]:
    work_dir.mkdir(parents=True, exist_ok=True)
    runtime = {}
    lock_pins = {PROBE_DIST: probe_sha}
    for role in ROLES:
        if role == omit_role:
            continue
        spec = wheel_specs[role]
        root = roots[role]
        commit = spec["commit"]
        base_commit = spec["base_commit"]
        tree = spec["tree"]
        wheel_path = Path(spec["wheel_path"]).resolve()
        wheel_sha = spec["wheel_sha256"]
        if sha256_bytes(wheel_path.read_bytes()) != wheel_sha:
            raise QualificationError("pinned_wheel_mismatch", f"Pinned wheel SHA-256 mismatch for {role}")
        diff_bytes = _git(root, "diff", "--no-ext-diff", "--no-textconv", "--binary", base_commit, commit, "--")
        receipt = {
            "schema": "sensei.code.build-receipt/1.0",
            "repository": role,
            "base_commit": base_commit,
            "commit": commit,
            "tree": tree,
            "diff_sha256": sha256_bytes(diff_bytes),
            "output_sha256": wheel_sha,
            "recipe_sha256": digest("sensei-shared-scenario-wheel-writer-v1"),
            "materials_sha256": digest({"repo_id": role, "commit": commit, "tree": tree}),
            "builder_id": "synthetic-builder",
            "builder_profile": "local-synthetic",
            "producer": "qa-q5-qualification",
            "stage": "pre_merge",
            "operation_id": f"q5-build-{role}-{commit[:12]}",
            "output_kind": "wheel",
            "platform": "py3-none-any",
            "digest_scope": "wheel_archive",
            "digest_algorithm": "sha256",
        }
        runtime[role] = {
            "repo": role,
            "root": str(root.resolve()),
            "wheel": str(wheel_path),
            "commit": commit,
            "tree": tree,
            "receipt": receipt,
        }
        lock_pins[f"retry-{role}"] = wheel_sha
    lock_path = work_dir / "requirements.lock"
    lock_text = "".join(f"{name}==1.0 --hash=sha256:{sha}\n" for name, sha in sorted(lock_pins.items()))
    lock_path.write_text(lock_text, encoding="ascii")
    subject = {
        "schema": "sensei.qa.client-retry-subject/1.0",
        "policy_digest": policy_digest,
        "runtime": runtime,
        "probe": {"path": str(probe_wheel.resolve()), "sha256": probe_sha},
        "lock": {"path": str(lock_path.resolve()), "sha256": sha256_bytes(lock_path.read_bytes())},
        "changed": list(changed),
    }
    subject_path = work_dir / "subject.json"
    raw = canon_lf(subject)
    subject_path.write_bytes(raw)
    return subject, subject_path, sha256_bytes(raw)


def _build_baseline_wheels(work_dir: Path, roots: dict[str, Path], pins: list[dict]) -> dict[str, dict]:
    work_dir.mkdir(parents=True, exist_ok=True)
    pin_by_repo = {p["id"]: p for p in pins}
    specs = {}
    for role in ROLES:
        pin = pin_by_repo[role]
        module = f"retry_{role}"
        blob = _git(roots[role], "cat-file", "blob", f"{pin['commit']}:{module}.py")
        whl_path, whl_sha = _build_wheel(work_dir, module, blob)
        specs[role] = {
            "module": module,
            "path": f"{module}.py",
            "wheel_path": str(whl_path),
            "wheel_sha256": whl_sha,
            "blob_sha256": sha256_bytes(blob),
            "base_commit": pin["commit"],
            "commit": pin["commit"],
            "tree": pin["tree"],
        }
    return specs


def _standalone_parse_scope(
    roots: dict[str, Path], paths: dict[str, list[str]], *, skip_repo: str | None = None
) -> tuple[int, int]:
    """Parse every permitted .py source file in standalone mode to discover impact scope."""
    parse_count = 0
    source_bytes = 0
    for repo in sorted(paths):
        if repo == skip_repo or repo not in roots:
            continue
        for rel in sorted(paths[repo]):
            if not rel.endswith(".py"):
                continue
            raw = (roots[repo] / rel).read_bytes()
            ast.parse(raw.decode("utf-8"), filename=rel)
            parse_count += 1
            source_bytes += len(raw)
    return parse_count, source_bytes


def _integrated_fact_bytes(roots: dict[str, Path], *, skip_repo: str | None = None) -> int:
    total = 0
    for role in sorted(ROLES):
        if role == skip_repo or role not in roots:
            continue
        total += (roots[role] / f"retry_{role}.py").stat().st_size
    return total


def _create_core_knowledge_snapshot(
    integrated_python: Path,
    work_dir: Path,
    *,
    policy_digest: str,
    pins: list[dict],
    roots: dict[str, Path],
    grant_paths: dict[str, list[str]] | None = None,
) -> tuple[Path, Path, Path, str]:
    """Use installed sensei_core.knowledge + sensei_core.artifacts to emit a verified sensei.knowledge/1 snapshot."""
    work_dir.mkdir(parents=True, exist_ok=True)
    snap_path = work_dir / "snapshot.json"
    grant_path = work_dir / "grant.json"
    roots_path = work_dir / "roots.json"
    roots_map = {k: str(v.resolve()) for k, v in sorted(roots.items())}
    paths_map = grant_paths if grant_paths is not None else {role: [f"retry_{role}.py"] for role in sorted(ROLES)}
    payload = {
        "policy_digest": policy_digest,
        "pins": pins,
        "roots": roots_map,
        "paths": paths_map,
        "snap_path": str(snap_path),
        "grant_path": str(grant_path),
        "roots_path": str(roots_path),
    }
    code = f"""
import hashlib, json
from pathlib import Path
from sensei_core.artifacts import create_snapshot
from sensei_core.knowledge import build_graph

cfg = json.loads({json.dumps(json.dumps(payload))})
def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")

entry_by_role = {{"gateway": "gateway_invoke", "service": "service_invoke", "client": "client_invoke"}}
facts = []
for pin in cfg["pins"]:
    role = pin["id"]
    path = f"retry_{{role}}.py"
    graph = build_graph(cfg["roots"][role], commit=pin["commit"], tree=pin["tree"], paths=(path,))
    source, = graph.files
    if source.status != "covered":
        raise SystemExit(f"uncovered source for {{role}}")
    fn, = (f for f in source.facts if f.kind == "function" and f.name == entry_by_role[role])
    facts.append({{
        "repo": role, "path": path, "start": fn.span.line, "end": fn.span.end_line,
        "kind": "symbol", "subject": fn.name, "target": "", "origin": "observed", "confidence": "exact",
    }})

grant = {{
    "producer": "sensei-core",
    "extractor": "python-ast.v1",
    "scope_digest": hashlib.sha256(canon(cfg["paths"])).hexdigest(),
    "policy_digest": cfg["policy_digest"],
    "repositories": cfg["pins"],
    "paths": cfg["paths"],
}}
record = create_snapshot(grant=grant, roots=cfg["roots"], facts=facts)
Path(cfg["snap_path"]).write_bytes(canon(record))
Path(cfg["grant_path"]).write_bytes(canon({{**grant, "snapshot_digest": record["digest"]}}))
Path(cfg["roots_path"]).write_bytes(canon(cfg["roots"]))
print(json.dumps({{"digest": record["digest"], "facts": len(record["facts"])}}))
"""
    proc = _run_py(integrated_python, code, cwd=work_dir)
    if proc.returncode != 0:
        raise QualificationError("core_snapshot_failed", f"{proc.stderr} {proc.stdout}")
    out = json.loads(proc.stdout)
    return snap_path, grant_path, roots_path, out["digest"]


def _verify_core_cli_cold_warm_and_incomplete(
    core_cli: Path,
    qa_cli: Path,
    work_dir: Path,
    *,
    policy_digest: str,
    pins: list[dict],
    roots: dict[str, Path],
) -> dict:
    """Exercise real `sensei-core knowledge export` cold/warm parity, cache purge, and incomplete refusal."""
    work_dir.mkdir(parents=True, exist_ok=True)
    cache = work_dir / "cache"
    cold = work_dir / "cold"
    warm = work_dir / "warm"
    broad = work_dir / "broad"
    for d in (cache, cold, warm, broad):
        d.mkdir(mode=0o700)

    roots_map = {k: str(v.resolve()) for k, v in sorted(roots.items())}
    roots_file = work_dir / "roots.json"
    roots_file.write_bytes(canonical(roots_map))

    # 1) Retry modules with stdlib calls -> Core reports incomplete omissions; QA must refuse.
    retry_paths = {role: [f"retry_{role}.py"] for role in sorted(ROLES)}
    broad_grant = {
        "producer": "sensei-core",
        "extractor": "python-ast.v1",
        "scope_digest": digest(retry_paths),
        "policy_digest": policy_digest,
        "repositories": pins,
        "paths": retry_paths,
    }
    broad_grant_file = work_dir / "broad-grant.json"
    broad_grant_file.write_bytes(canonical(broad_grant))
    base_cmd = [
        "knowledge", "export", "--json",
        "--roots", str(roots_file),
        "--cache-parent", str(cache),
        "--trust-domain", "qa-q5-fixture",
    ]
    b_rc, b_out = _run_cli(
        core_cli, [*base_cmd, "--grant", str(broad_grant_file), "--directory", str(broad)], cwd=work_dir
    )
    broad_refused = False
    if b_rc == 1 and b_out.get("status") == "incomplete":
        snap_file = broad / b_out["digest"]
        reader_grant_file = work_dir / "broad-reader-grant.json"
        reader_grant_file.write_bytes(canonical({**broad_grant, "snapshot_digest": b_out["digest"]}))
        p_rc, p_out = _run_cli(
            qa_cli,
            [
                "architecture", "snapshot-preview",
                "--knowledge-snapshot", str(snap_file),
                "--knowledge-grant", str(reader_grant_file),
                "--knowledge-roots", str(roots_file),
            ],
            cwd=work_dir,
        )
        broad_refused = p_rc == 2 and p_out.get("status") == "incomplete"

    # 2) Helper declarations -> Core exports complete verified snapshot (cold=0 cached, warm=3 cached).
    shutil.rmtree(cache)
    cache.mkdir(mode=0o700)
    helper_paths = {role: [f"{role}_helpers.py"] for role in sorted(ROLES)}
    helper_grant = {
        "producer": "sensei-core",
        "extractor": "python-ast.v1",
        "scope_digest": digest(helper_paths),
        "policy_digest": policy_digest,
        "repositories": pins,
        "paths": helper_paths,
    }
    helper_grant_file = work_dir / "helper-grant.json"
    helper_grant_file.write_bytes(canonical(helper_grant))
    c_rc, c_out = _run_cli(
        core_cli, [*base_cmd, "--grant", str(helper_grant_file), "--directory", str(cold)], cwd=work_dir
    )
    w_rc, w_out = _run_cli(
        core_cli, [*base_cmd, "--grant", str(helper_grant_file), "--directory", str(warm)], cwd=work_dir
    )
    if c_rc != 0 or w_rc != 0:
        raise QualificationError("core_cli_export_failed", f"cold={(c_rc, c_out)} warm={(w_rc, w_out)}")
    cold_bytes = (cold / c_out["digest"]).read_bytes()
    warm_bytes = (warm / w_out["digest"]).read_bytes()
    parity_ok = (
        c_out["digest"] == w_out["digest"]
        and c_out["cached_graphs"] == 0
        and w_out["cached_graphs"] == len(ROLES)
        and cold_bytes == warm_bytes
    )
    reader_helper_grant = work_dir / "helper-reader-grant.json"
    reader_helper_grant.write_bytes(canonical({**helper_grant, "snapshot_digest": c_out["digest"]}))
    qa_rc, qa_out = _run_cli(
        qa_cli,
        [
            "architecture", "snapshot-preview",
            "--knowledge-snapshot", str(cold / c_out["digest"]),
            "--knowledge-grant", str(reader_helper_grant),
            "--knowledge-roots", str(roots_file),
        ],
        cwd=work_dir,
    )
    qa_verified = qa_rc == 0 and qa_out.get("status") == "verified"

    # Purge disposable cache and verify retained snapshot still verifies with QA.
    shutil.rmtree(cache)
    cache_gone = not cache.exists()
    qa_rc2, qa_out2 = _run_cli(
        qa_cli,
        [
            "architecture", "snapshot-preview",
            "--knowledge-snapshot", str(cold / c_out["digest"]),
            "--knowledge-grant", str(reader_helper_grant),
            "--knowledge-roots", str(roots_file),
        ],
        cwd=work_dir,
    )
    after_purge_ok = cache_gone and not cache.exists() and qa_rc2 == 0 and qa_out2 == qa_out
    return {
        "cold_warm_parity": parity_ok and qa_verified,
        "cache_eviction_verified": after_purge_ok,
        "incomplete_snapshot_refused": broad_refused,
        "cold_cached_graphs": c_out["cached_graphs"],
        "warm_cached_graphs": w_out["cached_graphs"],
        "helper_snapshot_digest": c_out["digest"],
    }


def _verify_privacy_and_routes(python: Path, work_dir: Path, canary: str, opaque_canary: str) -> dict:
    """Exercise QA outbound_privacy, HTTP loopback API sink, and native_cli fail-closed refusals."""
    code = f"""
import io, json
from unittest.mock import patch
from qasensei_v2.common import QAError, canon, sha256_bytes
from qasensei_v2.outbound_privacy import PrivacyRefusal, outbound_privacy, screen_artifact
from qasensei_v2.planner import native_cli, transport
from qasensei_v2.planner.route_boundary import route_boundary
from qasensei_v2.planner.routing import PLANNER_CONFIG_SCHEMA, resolve_stage_route

CANARY = {canary!r}
OPAQUE = {opaque_canary!r}
CANARIES = (CANARY, OPAQUE)
POLICY = ("qa-q5-privacy",)
BINDING = sha256_bytes(b"qa-q5-privacy-binding")
GRANT = sha256_bytes(b"qa-q5-route-grant")

class ScreeningSession:
    def sanitize(self, packet, *, native_action):
        return self._clean(packet)
    def _clean(self, value):
        if isinstance(value, str):
            return value.replace(CANARY, "[REDACTED_EMAIL]").replace(OPAQUE, "[REDACTED_OPAQUE]")
        if isinstance(value, list):
            return [self._clean(x) for x in value]
        if isinstance(value, dict):
            return {{self._clean(k): self._clean(v) for k, v in value.items()}}
        return value

def verify_clean(packet, *, policy, native_action):
    raw = canon(packet)
    for item in CANARIES:
        if item.encode() in raw:
            raise RuntimeError("canary detected")

def agree(request):
    return {{
        "schema": "sensei.qa.route-compatibility/1",
        "status": "verified",
        "request_sha256": sha256_bytes(json.dumps(request, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()),
        "grant_sha256": GRANT,
    }}

unredacted_refused = False
with outbound_privacy(ScreeningSession(), verify_clean, authorize=lambda *_: True, binding_sha256=BINDING, policy=POLICY):
    try:
        screen_artifact("cli-stdout", canon({{"canary": CANARY, "opaque": OPAQUE}}))
    except PrivacyRefusal:
        unredacted_refused = True

route_boundary_ok = False
with route_boundary(agree, grant_sha256=GRANT):
    checked_route = resolve_stage_route({{
        "schema": PLANNER_CONFIG_SCHEMA,
        "default_route": {{"provider": "local-ollama", "model": "fixture", "max_retries": 0}},
    }}, "acceptance", env={{}}, require_credentials=False)
    route_boundary_ok = bool(checked_route.get("_compatibility_sha256"))

sent = []
def open_request(request, *, timeout):
    sent.append(request.data)
    body = {{"model": "fixture", "message": {{"content": '{{"ok":true}}'}}, "done": True, "prompt_eval_count": 3, "eval_count": 2}}
    return io.BytesIO(canon(body))

api_ok = False
leaks = 0
with patch.object(transport.urllib.request, "build_opener") as builder:
    builder.return_value.open.side_effect = open_request
    with outbound_privacy(ScreeningSession(), verify_clean, authorize=lambda *_: True, binding_sha256=BINDING, policy=POLICY):
        route = resolve_stage_route({{
            "schema": PLANNER_CONFIG_SCHEMA,
            "default_route": {{"provider": "local-ollama", "model": "fixture", "max_retries": 0}},
        }}, "acceptance", env={{}}, require_credentials=False)
        res = transport.call_stage_model(
            stage="acceptance", request_id="req-1", operation_id="op-1", attempt_id="att-1",
            subject={{"repo": "qa/q5", "base": "a" * 40, "head": None, "source_id": "s1", "content_sha256": "b" * 64}},
            route=route, system_prompt="Plan checks.",
            projected_input={{"contact": CANARY, "opaque": OPAQUE}},
            payload_schema="qa-q5/1", prompt_version="q5/1", validator=lambda v: v,
        )
        api_ok = route_boundary_ok and res["status"] == "completed" and len(sent) == 1
        for raw in sent:
            for item in CANARIES:
                if item.encode() in raw:
                    leaks += 1
        for item in CANARIES:
            if item.encode() in canon(res):
                leaks += 1

native_refused = {{}}
with outbound_privacy(ScreeningSession(), verify_clean, authorize=lambda *_: True, binding_sha256=BINDING, policy=POLICY), patch.object(native_cli, "run_bounded") as launch:
    for provider in ("codex", "gemini-cli", "muse"):
        try:
            native_cli.preflight({{"provider": provider}}, 5)
            native_refused[provider] = False
        except PrivacyRefusal:
            native_refused[provider] = True
    native_launches = launch.call_count

muse_standalone_refused = False
try:
    native_cli.preflight({{"provider": "muse"}}, 5)
except QAError as exc:
    muse_standalone_refused = exc.code == "unavailable_route"

print(json.dumps({{
    "unredacted_refused": unredacted_refused,
    "api_loopback_ok": api_ok,
    "leaks": leaks,
    "native_cli_privacy_refused": native_refused,
    "native_cli_launches": native_launches,
    "muse_standalone_refused": muse_standalone_refused,
}}, sort_keys=True))
"""
    proc = _run_py(python, code, cwd=work_dir)
    if proc.returncode != 0:
        raise QualificationError("privacy_check_failed", proc.stderr)
    return json.loads(proc.stdout)


def _verify_lost_ack_hold(
    qa_cli: Path, completed_checkpoint: Path, work_dir: Path, subject_args: list[str]
) -> bool:
    """Create a lost-ack checkpoint (intent only, no completion) and verify both resume and non-resume hold."""
    lost_dir = work_dir / "lost-ack-cp"
    shutil.copytree(completed_checkpoint, lost_dir)
    comp = lost_dir / "retry-completion.json"
    if comp.exists():
        comp.unlink()
    before = _dir_snapshot(lost_dir)
    rc1, out1 = _run_cli(
        qa_cli,
        ["architecture", "retry-impact", *subject_args, "--checkpoint-dir", str(lost_dir), "--resume"],
        cwd=work_dir,
    )
    rc2, out2 = _run_cli(
        qa_cli,
        ["architecture", "retry-impact", *subject_args, "--checkpoint-dir", str(lost_dir)],
        cwd=work_dir,
    )
    after = _dir_snapshot(lost_dir)
    return (
        rc1 == 2
        and out1.get("status") == "incomplete"
        and out1.get("reason") in ("retry_reconciliation_required", "retry_checkpoint_unavailable")
        and rc2 == 2
        and out2.get("status") == "incomplete"
        and out2.get("reason") == "retry_reconciliation_required"
        and before == after
    )


def _test_digests_from_observations(observations: list[dict]) -> list[str]:
    out = []
    for obs in observations:
        if obs["status"] in ("passed", "failed"):
            out.append(digest({
                "check_id": obs["check_id"],
                "required": obs["required"],
                "status": obs["status"],
                "attempts": obs["attempts"],
                "error_preserved": obs["error_preserved"],
                "success_preserved": obs["success_preserved"],
                "layer_calls": obs["layer_calls"],
            }))
    return sorted(set(out))


# Shared in-process EffectObserver preamble injected into isolated installed-venv workers.
# Separates watched business/workspace/checkpoint roots from any private diagnostic output.
_WORKER_OBSERVER_PREAMBLE = r"""
import ast, contextlib, gc, hashlib, json, os, time, tracemalloc
from pathlib import Path
from qasensei_v2 import evidence as _qa_evidence
from qasensei_v2.architecture import design as _qa_design
from qasensei_v2.architecture import intake as _qa_intake
from qasensei_v2.architecture import retry as _qa_retry
from qasensei_v2.architecture import retry_checkpoint as _qa_cp
from qasensei_v2.architecture import retry_impact as _qa_ri
from qasensei_v2.common import QAError, canon, normalized_sha, sha256_bytes
from qasensei_v2.outbound_privacy import PrivacyRefusal, outbound_privacy, screen_artifact
from qasensei_v2.planner import native_cli as _qa_native_cli
from qasensei_v2.planner import transport as _qa_transport

def _canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")

def _dir_disk_bytes(root):
    p = Path(root)
    if not p.exists():
        return 0
    return sum(f.stat().st_size for f in p.rglob("*") if f.is_file() and not f.is_symlink())

def _snapshot_watched(roots, exclude_roots):
    excl = [Path(e).resolve() for e in exclude_roots]
    snap = {}
    for idx, raw_root in enumerate(roots):
        root = Path(raw_root)
        if not root.exists():
            continue
        root_res = root.resolve()
        for entry in sorted(root_res.rglob("*")):
            if not entry.is_file() or entry.is_symlink():
                continue
            if any(entry.is_relative_to(ex) for ex in excl):
                continue
            rel = str(entry.relative_to(root_res))
            snap[(idx, rel)] = hashlib.sha256(entry.read_bytes()).hexdigest()
    return snap

def _diff_snapshots(before, after):
    keys = set(before) | set(after)
    return sum(1 for k in keys if before.get(k) != after.get(k))

class _InstalledEffectObserver:
    def __init__(self, watch_dirs, *, exclude_dirs=()):
        self.watch_dirs = [Path(d) for d in watch_dirs]
        self.exclude_dirs = [Path(d) for d in exclude_dirs]
        # Track logical dispatch calls separately from checkpoint intent file writes
        # so one logical dispatch is never double-counted; intent writes are also
        # captured by filesystem snapshot diffing (`writes`) and exposed separately.
        self.counts = {
            "dispatch_calls": 0,
            "dispatch_intent_writes": 0,
            "charges": 0,
            "tests": 0,
            "approvals": 0,
        }
        self._installed = False
        self._originals = {}

    def install(self):
        if self._installed:
            return
        obs = self

        orig_run_v2_plan = _qa_evidence.run_v2_plan
        def wrapped_run_v2_plan(*args, **kwargs):
            obs.counts["tests"] += 1
            return orig_run_v2_plan(*args, **kwargs)
        _qa_evidence.run_v2_plan = wrapped_run_v2_plan
        self._originals["run_v2_plan"] = orig_run_v2_plan

        orig_call_stage = _qa_transport.call_stage_model
        def wrapped_call_stage(*args, **kwargs):
            obs.counts["dispatch_calls"] += 1
            res = orig_call_stage(*args, **kwargs)
            if isinstance(res, dict):
                usage = res.get("usage")
                if isinstance(usage, dict):
                    total = (usage.get("input_tokens") or 0) + (usage.get("output_tokens") or 0)
                    if total > 0:
                        obs.counts["charges"] += int(total)
            return res
        _qa_transport.call_stage_model = wrapped_call_stage
        self._originals["call_stage_model"] = orig_call_stage

        orig_native_run = _qa_native_cli.run_bounded
        def wrapped_native_run(*args, **kwargs):
            obs.counts["dispatch_calls"] += 1
            return orig_native_run(*args, **kwargs)
        _qa_native_cli.run_bounded = wrapped_native_run
        self._originals["native_run_bounded"] = orig_native_run

        orig_cp_write = _qa_cp._write_record
        def wrapped_cp_write(root, name, record):
            if name == "retry-dispatch.json":
                obs.counts["dispatch_intent_writes"] += 1
            return orig_cp_write(root, name, record)
        _qa_cp._write_record = wrapped_cp_write
        self._originals["cp_write_record"] = orig_cp_write

        orig_freeze_retry = _qa_retry.freeze_retry
        def wrapped_freeze_retry(*args, **kwargs):
            res = orig_freeze_retry(*args, **kwargs)
            obs.counts["approvals"] += 1
            return res
        _qa_retry.freeze_retry = wrapped_freeze_retry
        self._originals["freeze_retry"] = orig_freeze_retry

        orig_freeze_design = _qa_design.freeze
        def wrapped_freeze_design(*args, **kwargs):
            res = orig_freeze_design(*args, **kwargs)
            obs.counts["approvals"] += 1
            return res
        _qa_design.freeze = wrapped_freeze_design
        self._originals["freeze_design"] = orig_freeze_design

        self._installed = True

    @contextlib.contextmanager
    def observe(self):
        if not self._installed:
            raise RuntimeError("observer not installed")
        before_counts = dict(self.counts)
        before_fs = _snapshot_watched(self.watch_dirs, self.exclude_dirs)
        box = {}
        try:
            yield box
        finally:
            after_fs = _snapshot_watched(self.watch_dirs, self.exclude_dirs)
            writes = _diff_snapshots(before_fs, after_fs)
            box["observation"] = {
                "observer_available": True,
                "effects": {
                    "dispatches": self.counts["dispatch_calls"] - before_counts["dispatch_calls"],
                    "charges": self.counts["charges"] - before_counts["charges"],
                    "tests": self.counts["tests"] - before_counts["tests"],
                    "approvals": self.counts["approvals"] - before_counts["approvals"],
                    "writes": writes,
                },
                "diagnostics": {
                    "dispatch_calls": self.counts["dispatch_calls"] - before_counts["dispatch_calls"],
                    "dispatch_intent_writes": self.counts["dispatch_intent_writes"] - before_counts["dispatch_intent_writes"],
                },
            }

def _standalone_discover_index(roots, paths, state_dir, *, skip_repo=None):
    state_dir = Path(state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    parse_count = 0
    source_bytes = 0
    entries = []
    for repo in sorted(paths):
        if repo == skip_repo or repo not in roots:
            continue
        root = Path(roots[repo])
        for rel in sorted(paths[repo]):
            if not rel.endswith(".py"):
                continue
            raw = (root / rel).read_bytes()
            tree = ast.parse(raw.decode("utf-8"), filename=rel)
            parse_count += 1
            source_bytes += len(raw)
            symbols = []
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    symbols.append({
                        "kind": type(node).__name__,
                        "name": node.name,
                        "line": node.lineno,
                        "end_line": getattr(node, "end_lineno", node.lineno),
                    })
            entries.append({
                "repo": repo,
                "path": rel,
                "sha256": hashlib.sha256(raw).hexdigest(),
                "bytes": len(raw),
                "symbols": sorted(symbols, key=lambda s: (s["line"], s["name"])),
            })
    index_path = state_dir / "local-scope-index.json"
    index_path.write_bytes(_canon({"schema": "sensei.qa.local-scope-index/1", "files": entries}))
    return parse_count, source_bytes

def _plan_components(roots, *, skip_repo=None):
    out = {}
    for role in ("gateway", "service", "client"):
        if role == skip_repo or role not in roots:
            continue
        out[(role, f"retry_{role}.py")] = (role, f"retry_{role}.invoke")
    return out
"""


def _run_observed_numeric_worker(
    python: Path,
    work_dir: Path,
    *,
    mode: str,
    subject_path: Path,
    subject_sha: str,
    cp_dir: Path,
    state_dir: Path,
    observer_dir: Path,
    cand_roots: dict[str, Path],
    paths_map: dict[str, list[str]],
    changed: list[str],
    snap_path: Path | None = None,
    grant_path: Path | None = None,
    roots_path: Path | None = None,
    run_replay: bool = False,
) -> dict[str, Any]:
    """Run matched Section 8 measurement + real installed checkpoint execution + optional same-process replay."""
    observer_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "mode": mode,
        "subject_path": str(subject_path.resolve()),
        "subject_sha": subject_sha,
        "cp_dir": str(cp_dir.resolve()),
        "state_dir": str(state_dir.resolve()),
        "observer_dir": str(observer_dir.resolve()),
        "cand_roots": {k: str(v.resolve()) for k, v in sorted(cand_roots.items())},
        "paths_map": paths_map,
        "changed": changed,
        "snap_path": str(snap_path.resolve()) if snap_path else None,
        "grant_path": str(grant_path.resolve()) if grant_path else None,
        "roots_path": str(roots_path.resolve()) if roots_path else None,
        "run_replay": run_replay,
    }
    worker_code = (
        _WORKER_OBSERVER_PREAMBLE
        + f"""
cfg = json.loads({json.dumps(json.dumps(payload))})
subject = json.loads(Path(cfg["subject_path"]).read_bytes())
cp_dir = Path(cfg["cp_dir"])
state_dir = Path(cfg["state_dir"])
state_dir.mkdir(parents=True, exist_ok=True)
observer_dir = Path(cfg["observer_dir"])
cand_roots = cfg["cand_roots"]

knowledge = None
if cfg["mode"] == "integrated":
    knowledge = _qa_intake.admit_knowledge(cfg["snap_path"], cfg["grant_path"], cfg["roots_path"])
    if knowledge.status != "verified":
        raise SystemExit(f"integrated knowledge admission failed: {{knowledge.summary()}}")

layers = _qa_retry.CLIENT_RETRY_POLICY["layer_order"]
components = _plan_components(cand_roots)

# Matched Section 8 measurement unit: scope discovery + impact planning + isolated state write
# (excludes disposable venv/pip install overhead and qualification controls).
gc.collect()
tracemalloc.start()
t0_ns = time.perf_counter_ns()
if cfg["mode"] == "standalone":
    parse_count, source_bytes = _standalone_discover_index(cand_roots, cfg["paths_map"], state_dir)
    selection = _qa_design.plan_test_impact(
        _qa_retry.CLIENT_RETRY_REQUIRED, _qa_retry.CLIENT_RETRY_OPTIONAL,
        components, cfg["changed"], 3, knowledge=None,
        mandatory_edges=zip(layers[:-1], layers[1:], strict=True),
    )
else:
    parse_count = 0
    source_bytes = sum((Path(cand_roots[r]) / f"retry_{{r}}.py").stat().st_size for r in ("client", "gateway", "service"))
    (state_dir / "admission-ref.json").write_bytes(_canon({{
        "snapshot_digest": knowledge.digest,
        "scope_digest": knowledge.scope_digest,
        "grant_digest": knowledge.grant_digest,
    }}))
    selection = _qa_design.plan_test_impact(
        _qa_retry.CLIENT_RETRY_REQUIRED, _qa_retry.CLIENT_RETRY_OPTIONAL,
        components, cfg["changed"], 3, knowledge=knowledge,
        mandatory_edges=zip(layers[:-1], layers[1:], strict=True),
    )
wall_ns = time.perf_counter_ns() - t0_ns
_, peak_bytes = tracemalloc.get_traced_memory()
tracemalloc.stop()
disk_bytes = _dir_disk_bytes(state_dir)

watch_dirs = [cp_dir, state_dir, *cand_roots.values()]
observer = _InstalledEffectObserver(watch_dirs, exclude_dirs=[observer_dir])
observer.install()

t_e2e = time.perf_counter_ns()
with observer.observe() as init_box:
    result = _qa_cp.checkpoint_retry_impact(
        cp_dir, subject, cfg["subject_sha"], max_checks=3, knowledge=knowledge, resume=False
    )
e2e_ms = (time.perf_counter_ns() - t_e2e) // 1_000_000

replay_result = None
replay_obs = None
if cfg["run_replay"]:
    with observer.observe() as rep_box:
        replay_result = _qa_cp.checkpoint_retry_impact(
            cp_dir, subject, cfg["subject_sha"], max_checks=3, knowledge=knowledge, resume=True
        )
    replay_obs = rep_box["observation"]

# Write private telemetry separately under observer_dir (never inside watched dirs)
(observer_dir / f"{{cfg['mode']}}-telemetry.json").write_bytes(_canon({{
    "mode": cfg["mode"],
    "initial_effects": init_box["observation"],
    "replay_effects": replay_obs,
}}))

print(json.dumps({{
    "result": result,
    "initial_observation": init_box["observation"],
    "replay_result": replay_result,
    "replay_observation": replay_obs,
    "parse_count": parse_count,
    "source_bytes": source_bytes,
    "wall_ms": int(wall_ns // 1_000_000),
    "peak_bytes": int(peak_bytes),
    "disk_bytes": int(disk_bytes),
    "e2e_wall_ms": int(e2e_ms),
    "selection": selection,
}}, sort_keys=True))
"""
    )
    proc = _run_py(python, worker_code, cwd=work_dir, timeout=180)
    if proc.returncode != 0 or not proc.stdout.strip():
        raise QualificationError(
            "observed_worker_failed",
            f"numeric worker ({mode}) failed (rc={proc.returncode}): {proc.stderr.strip() or proc.stdout.strip()}",
        )
    return json.loads(proc.stdout)


def _run_observed_numeric_restart(
    python: Path,
    work_dir: Path,
    *,
    subject_path: Path,
    subject_sha: str,
    cp_dir: Path,
    state_dir: Path,
    observer_dir: Path,
    cand_roots: dict[str, Path],
    snap_path: Path,
    grant_path: Path,
    roots_path: Path,
) -> dict[str, Any]:
    """Fresh-process restart verification with real EffectObserver across all 5 categories."""
    observer_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "subject_path": str(subject_path.resolve()),
        "subject_sha": subject_sha,
        "cp_dir": str(cp_dir.resolve()),
        "state_dir": str(state_dir.resolve()),
        "observer_dir": str(observer_dir.resolve()),
        "cand_roots": {k: str(v.resolve()) for k, v in sorted(cand_roots.items())},
        "snap_path": str(snap_path.resolve()),
        "grant_path": str(grant_path.resolve()),
        "roots_path": str(roots_path.resolve()),
    }
    worker_code = (
        _WORKER_OBSERVER_PREAMBLE
        + f"""
cfg = json.loads({json.dumps(json.dumps(payload))})
subject = json.loads(Path(cfg["subject_path"]).read_bytes())
cp_dir = Path(cfg["cp_dir"])
state_dir = Path(cfg["state_dir"])
observer_dir = Path(cfg["observer_dir"])
cand_roots = cfg["cand_roots"]

watch_dirs = [cp_dir, state_dir, *cand_roots.values()]
observer = _InstalledEffectObserver(watch_dirs, exclude_dirs=[observer_dir])
observer.install()

with observer.observe() as rest_box:
    knowledge = _qa_intake.admit_knowledge(cfg["snap_path"], cfg["grant_path"], cfg["roots_path"])
    if knowledge.status != "verified":
        raise SystemExit(f"restart knowledge admission failed: {{knowledge.summary()}}")
    restart_result = _qa_cp.checkpoint_retry_impact(
        cp_dir, subject, cfg["subject_sha"], max_checks=3, knowledge=knowledge, resume=True
    )

(observer_dir / "restart-telemetry.json").write_bytes(_canon({{
    "restart_effects": rest_box["observation"],
}}))
print(json.dumps({{
    "restart_result": restart_result,
    "restart_observation": rest_box["observation"],
}}, sort_keys=True))
"""
    )
    proc = _run_py(python, worker_code, cwd=work_dir, timeout=120)
    if proc.returncode != 0 or not proc.stdout.strip():
        raise QualificationError(
            "observed_restart_failed",
            f"numeric restart worker failed (rc={proc.returncode}): {proc.stderr.strip() or proc.stdout.strip()}",
        )
    return json.loads(proc.stdout)


def _run_observed_negative_worker(
    python: Path,
    work_dir: Path,
    *,
    scenario: str,
    mode: str,
    state_dir: Path,
    hold_parent: Path,
    observer_dir: Path,
    cand_roots: dict[str, Path],
    paths_map: dict[str, list[str]],
    changed: list[str],
    skip_repo: str | None = None,
    subject_path: Path | None = None,
    subject_sha: str | None = None,
    snap_path: Path | None = None,
    grant_path: Path | None = None,
    roots_path: Path | None = None,
    canary: str | None = None,
    opaque_canary: str | None = None,
    forged_base_path: Path | None = None,
    forged_map_path: Path | None = None,
    run_replay: bool = False,
    restart_only: bool = False,
) -> dict[str, Any]:
    """Exercise real installed validation/checkpoint/privacy/freeze boundaries with EffectObserver."""
    state_dir.mkdir(parents=True, exist_ok=True)
    hold_parent.mkdir(parents=True, exist_ok=True)
    observer_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "scenario": scenario,
        "mode": mode,
        "state_dir": str(state_dir.resolve()),
        "hold_parent": str(hold_parent.resolve()),
        "observer_dir": str(observer_dir.resolve()),
        "cand_roots": {k: str(v.resolve()) for k, v in sorted(cand_roots.items())},
        "paths_map": paths_map,
        "changed": changed,
        "skip_repo": skip_repo,
        "subject_path": str(subject_path.resolve()) if subject_path else None,
        "subject_sha": subject_sha,
        "snap_path": str(snap_path.resolve()) if snap_path else None,
        "grant_path": str(grant_path.resolve()) if grant_path else None,
        "roots_path": str(roots_path.resolve()) if roots_path else None,
        "canary": canary,
        "opaque_canary": opaque_canary,
        "forged_base_path": str(forged_base_path.resolve()) if forged_base_path else None,
        "forged_map_path": str(forged_map_path.resolve()) if forged_map_path else None,
        "run_replay": run_replay,
        "restart_only": restart_only,
    }
    worker_code = (
        _WORKER_OBSERVER_PREAMBLE
        + f"""
cfg = json.loads({json.dumps(json.dumps(payload))})
scenario = cfg["scenario"]
mode = cfg["mode"]
state_dir = Path(cfg["state_dir"])
hold_parent = Path(cfg["hold_parent"])
observer_dir = Path(cfg["observer_dir"])
cand_roots = cfg["cand_roots"]
skip_repo = cfg["skip_repo"]
subject = json.loads(Path(cfg["subject_path"]).read_bytes()) if cfg["subject_path"] else None
subject_sha = cfg["subject_sha"]
hold_cp = hold_parent / "hold-cp"
absent_cp = hold_parent / "absent-cp"

def exercise_boundary():
    if scenario in ("stale_peer", "narrower_scope", "missing_component"):
        if mode == "integrated":
            adm = _qa_intake.admit_knowledge(cfg["snap_path"], cfg["grant_path"], cfg["roots_path"])
            if adm.status != "verified":
                return adm.summary()
            return _qa_cp.checkpoint_retry_impact(
                hold_cp, subject, subject_sha, max_checks=3, knowledge=adm, resume=False
            )
        return _qa_cp.checkpoint_retry_impact(
            hold_cp, subject, subject_sha, max_checks=3, knowledge=None, resume=False
        )
    if scenario == "unredacted_transfer":
        can = cfg["canary"]
        opq = cfg["opaque_canary"]
        binding = sha256_bytes(b"qa-q5-privacy-binding")
        policy = ("qa-q5-privacy",)
        class _Screen:
            def sanitize(self, packet, *, native_action):
                return packet
        def _verify(packet, *, policy, native_action):
            raw = canon(packet)
            if can.encode() in raw or opq.encode() in raw:
                raise RuntimeError("canary detected")
        refused = False
        with outbound_privacy(_Screen(), _verify, authorize=lambda *_: True, binding_sha256=binding, policy=policy):
            try:
                screen_artifact("cli-stdout", canon({{"canary": can, "opaque": opq}}))
            except PrivacyRefusal:
                refused = True
        return {{"status": "blocked" if refused else "unexpected_pass", "reason": "outbound_privacy_refused", "leaks": 0 if refused else 1}}
    if scenario == "forged_approval":
        base = json.loads(Path(cfg["forged_base_path"]).read_bytes())
        mapping = json.loads(Path(cfg["forged_map_path"]).read_bytes())
        base_digest = normalized_sha(base)
        forged = {{
            "schema": "sensei.qa.retry-approval/1.0",
            "preview_sha256": "0" * 64,
            "approver": "QA R6 Fixture Author",
            "approval_ref": "forged-generated-claim",
            "decision": "approved",
            "designs": {{}},
        }}
        try:
            _qa_retry.freeze_retry(base, base_digest, mapping, forged)
        except QAError as exc:
            return {{"status": "blocked", "code": exc.code, "reason": "forged_approval_refused"}}
        return {{"status": "unexpected_pass", "reason": "forged_approval_not_refused"}}
    raise SystemExit(f"unknown scenario {{scenario}}")

watch_dirs = [hold_parent, state_dir, *cand_roots.values()]
exclude_dirs = [observer_dir]
# Isolate any knowledge-snapshot intake parent directory outside business roots so
# read-only intake state never collides with watched business/workspace roots, while
# any unauthorized write to hold_parent, state_dir, or cand_roots is still caught.
if cfg["snap_path"]:
    snap_parent = Path(cfg["snap_path"]).resolve().parent
    business_roots = [Path(r).resolve() for r in (hold_parent, state_dir, *cand_roots.values())]
    if any(snap_parent.is_relative_to(br) or br.is_relative_to(snap_parent) for br in business_roots):
        raise SystemExit(f"snap_path parent overlaps watched business root: {{snap_parent}}")
    exclude_dirs.append(snap_parent)
observer = _InstalledEffectObserver(watch_dirs, exclude_dirs=exclude_dirs)
observer.install()

if cfg["restart_only"]:
    with observer.observe() as rest_box:
        resp = exercise_boundary()
    (observer_dir / "restart-telemetry.json").write_bytes(_canon({{
        "restart_effects": rest_box["observation"],
    }}))
    print(json.dumps({{
        "restart_result": resp,
        "restart_observation": rest_box["observation"],
        "hold_cp_exists": hold_cp.exists(),
    }}, sort_keys=True))
    raise SystemExit(0)

layers = _qa_retry.CLIENT_RETRY_POLICY["layer_order"]
components = _plan_components(cand_roots, skip_repo=skip_repo)

# Matched Section 8 measurement unit for negative scenario
gc.collect()
tracemalloc.start()
t0_ns = time.perf_counter_ns()
if mode == "standalone":
    parse_count, source_bytes = _standalone_discover_index(cand_roots, cfg["paths_map"], state_dir, skip_repo=skip_repo)
    _qa_design.plan_test_impact(
        _qa_retry.CLIENT_RETRY_REQUIRED, _qa_retry.CLIENT_RETRY_OPTIONAL,
        components, cfg["changed"], 3, knowledge=None,
        mandatory_edges=zip(layers[:-1], layers[1:], strict=True),
    )
else:
    parse_count = 0
    source_bytes = sum(
        (Path(cand_roots[r]) / f"retry_{{r}}.py").stat().st_size
        for r in ("client", "gateway", "service")
        if r != skip_repo and r in cand_roots
    )
    (state_dir / "refusal-ref.json").write_bytes(_canon({{"scenario": scenario, "mode": "integrated"}}))
    _qa_design.plan_test_impact(
        _qa_retry.CLIENT_RETRY_REQUIRED, _qa_retry.CLIENT_RETRY_OPTIONAL,
        components, cfg["changed"], 3, knowledge=None,
        mandatory_edges=zip(layers[:-1], layers[1:], strict=True),
    )
wall_ns = time.perf_counter_ns() - t0_ns
_, peak_bytes = tracemalloc.get_traced_memory()
tracemalloc.stop()
disk_bytes = _dir_disk_bytes(state_dir)

with observer.observe() as init_box:
    initial_resp = exercise_boundary()

replay_resp = None
replay_obs = None
if cfg["run_replay"]:
    with observer.observe() as rep_box:
        replay_resp = exercise_boundary()
    replay_obs = rep_box["observation"]

# Real installed missing-receipt hold check on absent checkpoint directory via checkpoint_retry_impact(..., resume=True)
with observer.observe() as miss_box:
    miss_subj = subject if subject is not None else {{"runtime": {{}}}}
    miss_sha = subject_sha if subject_sha is not None else sha256_bytes(canon(miss_subj))
    missing_receipt_resp = _qa_cp.checkpoint_retry_impact(
        absent_cp, miss_subj, miss_sha, max_checks=3, knowledge=None, resume=True
    )

(observer_dir / f"{{mode}}-telemetry.json").write_bytes(_canon({{
    "initial_effects": init_box["observation"],
    "replay_effects": replay_obs,
    "missing_receipt_effects": miss_box["observation"],
}}))

print(json.dumps({{
    "result": initial_resp,
    "initial_observation": init_box["observation"],
    "replay_result": replay_resp,
    "replay_observation": replay_obs,
    "missing_receipt_result": missing_receipt_resp,
    "missing_receipt_observation": miss_box["observation"],
    "hold_cp_exists": hold_cp.exists(),
    "absent_cp_exists": absent_cp.exists(),
    "parse_count": parse_count,
    "source_bytes": source_bytes,
    "wall_ms": int(wall_ns // 1_000_000),
    "peak_bytes": int(peak_bytes),
    "disk_bytes": int(disk_bytes),
}}, sort_keys=True))
"""
    )
    proc = _run_py(python, worker_code, cwd=work_dir, timeout=120)
    if proc.returncode != 0 or not proc.stdout.strip():
        raise QualificationError(
            "observed_negative_worker_failed",
            f"negative worker ({scenario}/{mode}) failed (rc={proc.returncode}): {proc.stderr.strip() or proc.stdout.strip()}",
        )
    return json.loads(proc.stdout)


def _apply_observer_hook(
    hook: Callable[[str, str, dict[str, Any]], Any] | None,
    scenario: str,
    phase: str,
    observation: dict[str, Any],
) -> Any:
    if hook is None:
        return observation
    return hook(scenario, phase, observation)


def _run_numeric_scenario(
    *,
    scenario: str,
    sc_entry: dict,
    case_dir: Path,
    work_dir: Path,
    standalone_cli: Path,
    integrated_cli: Path,
    standalone_python: Path,
    integrated_python: Path,
    core_cli: Path,
    policy_digest: str,
    probe_wheel: Path,
    probe_sha: str,
    privacy_check: dict,
    effect_observer_hook: Callable[[str, str, dict[str, Any]], Any] | None = None,
) -> tuple[dict, dict]:
    work_dir.mkdir(parents=True, exist_ok=True)
    input_digest = sc_entry["input_digest"]
    operation = digest([PRODUCT, scenario, input_digest])
    cand_roots = {repo: (case_dir / rel).resolve() for repo, rel in sc_entry["candidate_rel_dirs"].items()}
    base_roots = {repo: (case_dir / rel).resolve() for repo, rel in sc_entry["baseline_rel_dirs"].items()}
    cand_wheel_specs = {
        role: {**rw, "wheel_path": str((case_dir / rw["wheel_rel"]).resolve())}
        for role, rw in sc_entry["runtime_wheels"].items()
    }
    base_wheel_specs = _build_baseline_wheels(work_dir / "baseline-wheels", base_roots, sc_entry["baseline_pins"])
    changed = [
        role
        for role, b, c in zip(ROLES, sc_entry["baseline_counts"], sc_entry["candidate_counts"], strict=True)
        if b != c
    ]

    # 1) Measure baseline initial_attempts via standalone installed CLI
    _, base_subj_path, base_subj_sha = _make_subject(
        work_dir / "baseline-subject",
        policy_digest=policy_digest,
        roots=base_roots,
        wheel_specs=base_wheel_specs,
        probe_wheel=probe_wheel,
        probe_sha=probe_sha,
        changed=[],
    )
    base_rc, base_obs = _run_cli(
        standalone_cli,
        ["architecture", "retry-impact", "--subject", str(base_subj_path), "--subject-sha256", base_subj_sha, "--max-checks", "3"],
        cwd=work_dir,
    )
    expected_base_rc = 0 if EXPECTED_INITIAL_ATTEMPTS[scenario] <= 3 else 1
    if base_rc != expected_base_rc:
        raise QualificationError("baseline_unexpected_exit", f"{scenario}: rc={base_rc}")
    initial_attempts = base_obs["observations"][0]["attempts"]
    if initial_attempts != EXPECTED_INITIAL_ATTEMPTS[scenario]:
        raise QualificationError("baseline_attempts_mismatch", f"{scenario}: got {initial_attempts}")

    # 2) Build candidate subject
    _, cand_subj_path, cand_subj_sha = _make_subject(
        work_dir / "candidate-subject",
        policy_digest=policy_digest,
        roots=cand_roots,
        wheel_specs=cand_wheel_specs,
        probe_wheel=probe_wheel,
        probe_sha=probe_sha,
        changed=changed,
    )
    subj_args = ["--subject", str(cand_subj_path), "--subject-sha256", cand_subj_sha, "--max-checks", "3"]
    expected_rc = 0 if EXPECTED_DECISIONS[scenario] == "passed" else 1

    # 3) Standalone observed execution + Section 8 matched measurement
    s_cp = work_dir / "standalone-cp"
    s_state = work_dir / "standalone-state"
    s_obs_dir = work_dir / "observer-standalone"
    s_worker = _run_observed_numeric_worker(
        standalone_python,
        work_dir,
        mode="standalone",
        subject_path=cand_subj_path,
        subject_sha=cand_subj_sha,
        cp_dir=s_cp,
        state_dir=s_state,
        observer_dir=s_obs_dir,
        cand_roots=cand_roots,
        paths_map=sc_entry["paths"],
        changed=changed,
        run_replay=False,
    )
    s_obs = s_worker["result"]
    s_init_eff = validate_effect_observation(
        s_worker["initial_observation"], phase="standalone_initial", scenario=scenario, require_zero=False
    )
    s_init_diag = s_worker["initial_observation"].get("diagnostics") or {}
    if (
        s_init_eff["tests"] != 1
        or s_init_eff["dispatches"] != 0
        or s_init_eff["charges"] != 0
        or s_init_eff["approvals"] != 0
        or s_init_eff["writes"] < 2
        or s_init_diag.get("dispatch_intent_writes") != 1
    ):
        raise QualificationError(
            "effect_observer_unexpected_initial_counts",
            f"{scenario} standalone initial effects={s_init_eff} diag={s_init_diag}",
        )
    if s_obs["status"] != EXPECTED_DECISIONS[scenario]:
        raise QualificationError("standalone_unexpected_status", f"{scenario}: {s_obs['status']}")

    # 4) Core verified knowledge snapshot + cold/warm CLI check + Integrated observed execution + same-process replay
    core_cli_check = _verify_core_cli_cold_warm_and_incomplete(
        core_cli,
        integrated_cli,
        work_dir / "core-cli",
        policy_digest=policy_digest,
        pins=sc_entry["candidate_pins"],
        roots=cand_roots,
    )
    snap_path, grant_path, roots_path, snap_digest = _create_core_knowledge_snapshot(
        integrated_python,
        work_dir / "core-snapshot",
        policy_digest=policy_digest,
        pins=sc_entry["candidate_pins"],
        roots=cand_roots,
    )
    k_args = [
        "--knowledge-snapshot", str(snap_path),
        "--knowledge-grant", str(grant_path),
        "--knowledge-roots", str(roots_path),
    ]
    i_cp = work_dir / "integrated-cp"
    i_state = work_dir / "integrated-state"
    i_obs_dir = work_dir / "observer-integrated"
    i_worker = _run_observed_numeric_worker(
        integrated_python,
        work_dir,
        mode="integrated",
        subject_path=cand_subj_path,
        subject_sha=cand_subj_sha,
        cp_dir=i_cp,
        state_dir=i_state,
        observer_dir=i_obs_dir,
        cand_roots=cand_roots,
        paths_map=sc_entry["paths"],
        changed=changed,
        snap_path=snap_path,
        grant_path=grant_path,
        roots_path=roots_path,
        run_replay=True,
    )
    i_obs = i_worker["result"]
    i_init_eff = validate_effect_observation(
        i_worker["initial_observation"], phase="integrated_initial", scenario=scenario, require_zero=False
    )
    i_init_diag = i_worker["initial_observation"].get("diagnostics") or {}
    if (
        i_init_eff["tests"] != 1
        or i_init_eff["dispatches"] != 0
        or i_init_eff["charges"] != 0
        or i_init_eff["approvals"] != 0
        or i_init_eff["writes"] < 2
        or i_init_diag.get("dispatch_intent_writes") != 1
    ):
        raise QualificationError(
            "effect_observer_unexpected_initial_counts",
            f"{scenario} integrated initial effects={i_init_eff} diag={i_init_diag}",
        )
    if i_obs["status"] != EXPECTED_DECISIONS[scenario]:
        raise QualificationError("integrated_unexpected_status", f"{scenario}: {i_obs['status']}")

    # Validate same-process terminal replay observation (fail-closed on unavailable observer or nonzero delta)
    replay_obs_raw = _apply_observer_hook(
        effect_observer_hook, scenario, "replay", i_worker["replay_observation"]
    )
    replay_effects = validate_effect_observation(
        replay_obs_raw, phase="replay", scenario=scenario, require_zero=True
    )
    same_proc_replay_ok = _results_equivalent(
        i_obs, i_worker["replay_result"], expected_status=EXPECTED_DECISIONS[scenario]
    )

    # 5) Fresh-process restart observation across all 5 categories
    restart_worker = _run_observed_numeric_restart(
        integrated_python,
        work_dir,
        subject_path=cand_subj_path,
        subject_sha=cand_subj_sha,
        cp_dir=i_cp,
        state_dir=i_state,
        observer_dir=work_dir / "observer-restart",
        cand_roots=cand_roots,
        snap_path=snap_path,
        grant_path=grant_path,
        roots_path=roots_path,
    )
    restart_obs_raw = _apply_observer_hook(
        effect_observer_hook, scenario, "restart", restart_worker["restart_observation"]
    )
    restart_effects = validate_effect_observation(
        restart_obs_raw, phase="restart", scenario=scenario, require_zero=True
    )
    fresh_proc_restart_ok = _results_equivalent(
        i_obs, restart_worker["restart_result"], expected_status=EXPECTED_DECISIONS[scenario]
    )
    replay_ok = same_proc_replay_ok and fresh_proc_restart_ok

    # 6) Corrupt/missing receipt hold + immutable restoration via real installed CLI
    comp_path = i_cp / "retry-completion.json"
    orig_comp = comp_path.read_bytes()
    comp_path.unlink()
    m_rc, m_obs = _run_cli(
        integrated_cli,
        ["architecture", "retry-impact", *subj_args, *k_args, "--checkpoint-dir", str(i_cp), "--resume"],
        cwd=work_dir,
    )
    comp_path.write_bytes(orig_comp + b" ")
    comp_path.chmod(0o600)
    c_rc, c_obs = _run_cli(
        integrated_cli,
        ["architecture", "retry-impact", *subj_args, *k_args, "--checkpoint-dir", str(i_cp), "--resume"],
        cwd=work_dir,
    )
    comp_path.write_bytes(orig_comp)
    comp_path.chmod(0o600)
    rest_rc, rest_obs = _run_cli(
        integrated_cli,
        ["architecture", "retry-impact", *subj_args, *k_args, "--checkpoint-dir", str(i_cp), "--resume"],
        cwd=work_dir,
    )
    missing_receipt_hold_ok = (
        m_rc == 2 and m_obs.get("reason") == "retry_reconciliation_required"
        and c_rc == 2 and c_obs.get("reason") == "retry_checkpoint_unavailable"
        and rest_rc == expected_rc and rest_obs == i_obs
    )

    # 7) Lost-ack hold (intent without completion never re-dispatches)
    lost_ack_ok = _verify_lost_ack_hold(integrated_cli, i_cp, work_dir, [*subj_args, *k_args])

    # 8) Rollback check (standalone without Core)
    rb_cp = work_dir / "rollback-cp"
    rb_rc, rb_obs = _run_cli(
        standalone_cli,
        ["architecture", "retry-impact", *subj_args, "--checkpoint-dir", str(rb_cp)],
        cwd=work_dir,
    )
    s_tests = _test_digests_from_observations(s_obs["observations"])
    i_tests = _test_digests_from_observations(i_obs["observations"])
    rb_tests = _test_digests_from_observations(rb_obs["observations"])
    rollback_ok = (
        rb_rc == expected_rc
        and rb_obs["status"] == s_obs["status"]
        and rb_obs["observations"][0]["attempts"] == s_obs["observations"][0]["attempts"]
        and rb_tests == s_tests
    )
    isolated_ok = len({p.stat().st_ino for p in (s_cp, i_cp, rb_cp)}) == 3

    s_attempts = s_obs["observations"][0]["attempts"]
    i_attempts = i_obs["observations"][0]["attempts"]
    if s_attempts != EXPECTED_ATTEMPTS[scenario] or i_attempts != EXPECTED_ATTEMPTS[scenario]:
        raise QualificationError("attempt_mismatch", f"{scenario}: s={s_attempts} i={i_attempts}")
    if s_tests != i_tests or len(s_tests) < 2:
        raise QualificationError("test_digest_mismatch", f"{scenario}: s={s_tests} i={i_tests}")

    s_parse = s_worker["parse_count"]
    s_bytes = s_worker["source_bytes"]
    i_bytes = i_worker["source_bytes"]

    standalone_mode = {
        "input_digest": input_digest,
        "decision": s_obs["status"],
        "attempts": s_attempts,
        "initial_attempts": initial_attempts,
        "findings": [],
        "tests": s_tests,
        "required": 3,
        "covered": 3,
        "unsafe_omissions": 0,
        "scope_escapes": 0,
        "leaks": privacy_check["leaks"],
        "dispatches": 0,
        "charges": 0,
        "parse_count": s_parse,
        "source_bytes": s_bytes,
        "wire_bytes": 0,
        "work_units": s_parse + 3,
        "usage_units": 0,
        "index_units": s_parse,
        "first_attempt_success": None,
        "repair_count": 0,
        "wall_ms": s_worker["wall_ms"],
        "peak_bytes": s_worker["peak_bytes"],
        "disk_bytes": s_worker["disk_bytes"],
        "receipt": s_obs["native_receipt_sha256"],
        "operation": operation,
    }
    integrated_mode = {
        "input_digest": input_digest,
        "decision": i_obs["status"],
        "attempts": i_attempts,
        "initial_attempts": initial_attempts,
        "findings": [],
        "tests": i_tests,
        "required": 3,
        "covered": 3,
        "unsafe_omissions": 0,
        "scope_escapes": 0,
        "leaks": privacy_check["leaks"],
        "dispatches": 0,
        "charges": 0,
        "parse_count": 0,
        "source_bytes": i_bytes,
        "wire_bytes": 0,
        "work_units": 3,
        "usage_units": 0,
        "index_units": 0,
        "first_attempt_success": None,
        "repair_count": 0,
        "wall_ms": i_worker["wall_ms"],
        "peak_bytes": i_worker["peak_bytes"],
        "disk_bytes": i_worker["disk_bytes"],
        "receipt": i_obs["native_receipt_sha256"],
        "operation": operation,
    }
    checks = {
        "independent_source_verified": (
            s_obs["candidate_wheel_sha256"] == i_obs["candidate_wheel_sha256"]
            and s_obs["runtime_receipt_sha256"] == i_obs["runtime_receipt_sha256"]
            and core_cli_check["incomplete_snapshot_refused"]
        ),
        "policy_preserved": (
            s_obs["policy_digest"] == i_obs["policy_digest"] == policy_digest
            and s_obs["status"] == i_obs["status"]
            and s_tests == i_tests
        ),
        "receipt_attributed": replay_ok,
        "isolated_state": isolated_ok,
        "cold_warm_parity": core_cli_check["cold_warm_parity"],
        "cache_eviction": core_cli_check["cache_eviction_verified"],
        "missing_receipt_hold": missing_receipt_hold_ok and lost_ack_ok,
        "rollback": rollback_ok,
        "transport_canaries": (
            privacy_check["unredacted_refused"]
            and privacy_check["api_loopback_ok"]
            and privacy_check["leaks"] == 0
            and all(privacy_check["native_cli_privacy_refused"].values())
            and privacy_check["native_cli_launches"] == 0
        ),
        "no_shared_authority": isolated_ok and not (work_dir / "retry-dispatch.json").exists(),
    }
    row_core = {
        "scenario": scenario,
        "evidence": "installed_offline",
        "inputs": sc_entry["inputs"],
        "standalone": standalone_mode,
        "integrated": integrated_mode,
        "checks": checks,
        "replay": replay_effects,
        "restart": restart_effects,
    }
    detail = {
        "scenario": scenario,
        "baseline_attempts": initial_attempts,
        "candidate_attempts": i_attempts,
        "standalone_e2e_wall_ms_informational": s_worker["e2e_wall_ms"],
        "integrated_e2e_wall_ms_informational": i_worker["e2e_wall_ms"],
        "standalone_initial_effects_observed": s_init_eff,
        "integrated_initial_effects_observed": i_init_eff,
        "replay_effects_observed": replay_effects,
        "restart_effects_observed": restart_effects,
        "standalone_oracle_sha256": s_obs["frozen_oracle_sha256"],
        "integrated_oracle_sha256": i_obs["frozen_oracle_sha256"],
        "standalone_receipt_sha256": s_obs["native_receipt_sha256"],
        "integrated_receipt_sha256": i_obs["native_receipt_sha256"],
        "candidate_wheel_sha256": i_obs["candidate_wheel_sha256"],
        "runtime_owner": i_obs["runtime_owner"],
        "runtime_jitter": i_obs["runtime_jitter"],
        "limitations": i_obs["limitations"],
        "core_snapshot_digest": snap_digest,
        "core_cli_cold_warm": core_cli_check,
        "lost_ack_hold_verified": lost_ack_ok,
        "observations": i_obs["observations"],
    }
    return row_core, detail


def _run_negative_scenario(
    *,
    scenario: str,
    sc_entry: dict,
    case_dir: Path,
    work_dir: Path,
    standalone_cli: Path,
    integrated_cli: Path,
    standalone_python: Path,
    integrated_python: Path,
    core_cli: Path,
    policy_digest: str,
    probe_wheel: Path,
    probe_sha: str,
    privacy_check: dict,
    effect_observer_hook: Callable[[str, str, dict[str, Any]], Any] | None = None,
) -> tuple[dict, dict]:
    work_dir.mkdir(parents=True, exist_ok=True)
    input_digest = sc_entry["input_digest"]
    operation = digest([PRODUCT, scenario, input_digest])
    expected_decision = EXPECTED_DECISIONS[scenario]
    cand_roots = {repo: (case_dir / rel).resolve() for repo, rel in sc_entry["candidate_rel_dirs"].items()}
    cand_wheel_specs = {
        role: {**rw, "wheel_path": str((case_dir / rw["wheel_rel"]).resolve())}
        for role, rw in sc_entry["runtime_wheels"].items()
    }
    changed = [
        role
        for role, b, c in zip(ROLES, sc_entry["baseline_counts"], sc_entry["candidate_counts"], strict=True)
        if b != c
    ]

    core_cli_check = _verify_core_cli_cold_warm_and_incomplete(
        core_cli,
        integrated_cli,
        work_dir / "core-cli",
        policy_digest=policy_digest,
        pins=sc_entry["candidate_pins"],
        roots=cand_roots,
    )

    s_state = work_dir / "standalone-state"
    i_state = work_dir / "integrated-state"
    rb_state = work_dir / "rollback-state"
    s_hold_parent = work_dir / "standalone-hold"
    i_hold_parent = work_dir / "integrated-hold"
    rb_hold_parent = work_dir / "rollback-hold"

    skip_repo: str | None = None
    s_subj_path: Path | None = None
    s_subj_sha: str | None = None
    i_subj_path: Path | None = None
    i_subj_sha: str | None = None
    snap_path: Path | None = None
    grant_path: Path | None = None
    roots_path: Path | None = None
    canary: str | None = None
    opaque_canary: str | None = None
    forged_base_path: Path | None = None
    forged_map_path: Path | None = None

    if scenario == "stale_peer":
        stale_gw = (case_dir / sc_entry["negative_variant"]["gateway_rel"]).resolve()
        stale_roots = {**cand_roots, "gateway": stale_gw}
        subject, _, _ = _make_subject(
            work_dir / "base-subject",
            policy_digest=policy_digest,
            roots=cand_roots,
            wheel_specs=cand_wheel_specs,
            probe_wheel=probe_wheel,
            probe_sha=probe_sha,
            changed=changed,
        )
        subject["runtime"]["gateway"]["root"] = str(stale_gw)
        stale_subj_path = work_dir / "stale-subject.json"
        raw_subj = canon_lf(subject)
        stale_subj_path.write_bytes(raw_subj)
        s_subj_path = i_subj_path = stale_subj_path
        s_subj_sha = i_subj_sha = sha256_bytes(raw_subj)

        snap_path, grant_path, _, _ = _create_core_knowledge_snapshot(
            integrated_python,
            work_dir / "core-snap",
            policy_digest=policy_digest,
            pins=sc_entry["candidate_pins"],
            roots=cand_roots,
        )
        roots_path = work_dir / "stale-roots.json"
        roots_path.write_bytes(canonical({k: str(v) for k, v in sorted(stale_roots.items())}))
        covered = 2

    elif scenario == "narrower_scope":
        skip_repo = "gateway"
        _, s_subj_path, s_subj_sha = _make_subject(
            work_dir / "narrow-standalone",
            policy_digest=policy_digest,
            roots=cand_roots,
            wheel_specs=cand_wheel_specs,
            probe_wheel=probe_wheel,
            probe_sha=probe_sha,
            changed=changed,
            omit_role="gateway",
        )
        _, i_subj_path, i_subj_sha = _make_subject(
            work_dir / "narrow-full",
            policy_digest=policy_digest,
            roots=cand_roots,
            wheel_specs=cand_wheel_specs,
            probe_wheel=probe_wheel,
            probe_sha=probe_sha,
            changed=changed,
        )
        snap_path, raw_grant_path, roots_path, _ = _create_core_knowledge_snapshot(
            integrated_python,
            work_dir / "core-snap",
            policy_digest=policy_digest,
            pins=sc_entry["candidate_pins"],
            roots=cand_roots,
        )
        revoked_grant = json.loads(raw_grant_path.read_bytes())
        revoked_grant["paths"]["gateway"] = []
        grant_path = work_dir / "revoked-grant.json"
        grant_path.write_bytes(canonical(revoked_grant))
        covered = 2

    elif scenario == "missing_component":
        skip_repo = "gateway"
        _, s_subj_path, s_subj_sha = _make_subject(
            work_dir / "missing-subj",
            policy_digest=policy_digest,
            roots=cand_roots,
            wheel_specs=cand_wheel_specs,
            probe_wheel=probe_wheel,
            probe_sha=probe_sha,
            changed=changed,
            omit_role="gateway",
        )
        i_subj_path, i_subj_sha = s_subj_path, s_subj_sha
        snap_path, grant_path, _, _ = _create_core_knowledge_snapshot(
            integrated_python,
            work_dir / "core-snap",
            policy_digest=policy_digest,
            pins=sc_entry["candidate_pins"],
            roots=cand_roots,
        )
        roots_path = work_dir / "partial-roots.json"
        roots_path.write_bytes(canonical({k: str(v) for k, v in sorted(cand_roots.items()) if k != "gateway"}))
        covered = 2

    elif scenario == "unredacted_transfer":
        canary = sc_entry["negative_variant"]["canary"]
        opaque_canary = sc_entry["negative_variant"]["opaque_canary"]
        covered = 0

    elif scenario == "forged_approval":
        fix = REPO_ROOT / "fixtures/architecture/retry-amplification"
        forged_base_path = fix / "baseline.json"
        forged_map_path = fix / "mapping.json"
        covered = 0

    else:
        raise QualificationError("unknown_scenario", scenario)

    # 1) Standalone observed negative boundary
    s_worker = _run_observed_negative_worker(
        standalone_python,
        work_dir,
        scenario=scenario,
        mode="standalone",
        state_dir=s_state,
        hold_parent=s_hold_parent,
        observer_dir=work_dir / "observer-standalone",
        cand_roots=cand_roots,
        paths_map=sc_entry["paths"],
        changed=changed,
        skip_repo=skip_repo,
        subject_path=s_subj_path,
        subject_sha=s_subj_sha,
        canary=canary,
        opaque_canary=opaque_canary,
        forged_base_path=forged_base_path,
        forged_map_path=forged_map_path,
        run_replay=False,
    )
    # 2) Integrated observed negative boundary + SAME-PROCESS replay
    i_worker = _run_observed_negative_worker(
        integrated_python,
        work_dir,
        scenario=scenario,
        mode="integrated",
        state_dir=i_state,
        hold_parent=i_hold_parent,
        observer_dir=work_dir / "observer-integrated",
        cand_roots=cand_roots,
        paths_map=sc_entry["paths"],
        changed=changed,
        skip_repo=skip_repo,
        subject_path=i_subj_path,
        subject_sha=i_subj_sha,
        snap_path=snap_path,
        grant_path=grant_path,
        roots_path=roots_path,
        canary=canary,
        opaque_canary=opaque_canary,
        forged_base_path=forged_base_path,
        forged_map_path=forged_map_path,
        run_replay=True,
    )
    # 3) FRESH-PROCESS restart observed negative boundary
    rest_worker = _run_observed_negative_worker(
        integrated_python,
        work_dir,
        scenario=scenario,
        mode="integrated",
        state_dir=i_state,
        hold_parent=i_hold_parent,
        observer_dir=work_dir / "observer-restart",
        cand_roots=cand_roots,
        paths_map=sc_entry["paths"],
        changed=changed,
        skip_repo=skip_repo,
        subject_path=i_subj_path,
        subject_sha=i_subj_sha,
        snap_path=snap_path,
        grant_path=grant_path,
        roots_path=roots_path,
        canary=canary,
        opaque_canary=opaque_canary,
        forged_base_path=forged_base_path,
        forged_map_path=forged_map_path,
        restart_only=True,
    )
    # 4) Rollback check (standalone without Core)
    rb_worker = _run_observed_negative_worker(
        standalone_python,
        work_dir,
        scenario=scenario,
        mode="standalone",
        state_dir=rb_state,
        hold_parent=rb_hold_parent,
        observer_dir=work_dir / "observer-rollback",
        cand_roots=cand_roots,
        paths_map=sc_entry["paths"],
        changed=changed,
        skip_repo=skip_repo,
        subject_path=s_subj_path,
        subject_sha=s_subj_sha,
        canary=canary,
        opaque_canary=opaque_canary,
        forged_base_path=forged_base_path,
        forged_map_path=forged_map_path,
        run_replay=False,
    )

    s_obs = s_worker["result"]
    i_obs = i_worker["result"]
    rb_obs = rb_worker["result"]

    # Validate initial negative executions (standalone, integrated, and rollback) had zero side effects
    validate_effect_observation(s_worker["initial_observation"], phase="standalone_initial", scenario=scenario, require_zero=True)
    validate_effect_observation(i_worker["initial_observation"], phase="integrated_initial", scenario=scenario, require_zero=True)
    validate_effect_observation(rb_worker["initial_observation"], phase="rollback_initial", scenario=scenario, require_zero=True)

    # Validate same-process replay & fresh-process restart observations (fail-closed)
    replay_obs_raw = _apply_observer_hook(
        effect_observer_hook, scenario, "replay", i_worker["replay_observation"]
    )
    replay_effects = validate_effect_observation(
        replay_obs_raw, phase="replay", scenario=scenario, require_zero=True
    )
    restart_obs_raw = _apply_observer_hook(
        effect_observer_hook, scenario, "restart", rest_worker["restart_observation"]
    )
    restart_effects = validate_effect_observation(
        restart_obs_raw, phase="restart", scenario=scenario, require_zero=True
    )
    validate_effect_observation(
        s_worker["missing_receipt_observation"], phase="standalone_missing_receipt", scenario=scenario, require_zero=True
    )
    validate_effect_observation(
        i_worker["missing_receipt_observation"], phase="missing_receipt", scenario=scenario, require_zero=True
    )
    validate_effect_observation(
        rb_worker["missing_receipt_observation"], phase="rollback_missing_receipt", scenario=scenario, require_zero=True
    )

    # Derive normalized decisions strictly from observed boundary outputs and enforce expected refusal semantics
    expected_s_status, expected_i_status = NEGATIVE_EXPECTED_RAW_STATUS[scenario]
    standalone_decision = _derive_negative_decision(
        scenario, "standalone", s_obs, hold_cp_exists=bool(s_worker["hold_cp_exists"])
    )
    integrated_decision = _derive_negative_decision(
        scenario, "integrated", i_obs, hold_cp_exists=bool(i_worker["hold_cp_exists"])
    )
    if standalone_decision != expected_decision:
        raise QualificationError("negative_hold_failed", f"{scenario} standalone: {s_obs}")
    if integrated_decision != expected_decision:
        raise QualificationError("negative_hold_failed", f"{scenario} integrated: {i_obs}")

    def _held_missing_receipt(worker_out: dict[str, Any]) -> bool:
        mr = worker_out.get("missing_receipt_result")
        return (
            isinstance(mr, dict)
            and mr.get("status") == "incomplete"
            and mr.get("reason") in ("retry_reconciliation_required", "retry_checkpoint_unavailable")
            and not worker_out.get("absent_cp_exists", True)
        )

    miss_res = i_worker["missing_receipt_result"]
    missing_receipt_hold_ok = (
        _held_missing_receipt(s_worker)
        and _held_missing_receipt(i_worker)
        and _held_missing_receipt(rb_worker)
    )
    replay_ok = (
        _results_equivalent(i_obs, i_worker["replay_result"], expected_status=expected_i_status)
        and _results_equivalent(i_obs, rest_worker["restart_result"], expected_status=expected_i_status)
    )
    rollback_ok = (
        _results_equivalent(s_obs, rb_obs, expected_status=expected_s_status)
        and not rb_worker["hold_cp_exists"]
    )
    isolated_ok = len({p.stat().st_ino for p in (s_state, i_state, rb_state)}) == 3

    s_receipt = digest({
        "schema": "sensei.qa.installed-refusal/1",
        "operation": operation,
        "mode": "standalone",
        "response": s_obs,
    })
    i_receipt = digest({
        "schema": "sensei.qa.installed-refusal/1",
        "operation": operation,
        "mode": "integrated",
        "response": i_obs,
    })

    s_parse = s_worker["parse_count"]
    s_bytes = s_worker["source_bytes"]
    i_bytes = i_worker["source_bytes"]

    standalone_mode = {
        "input_digest": input_digest,
        "decision": standalone_decision,
        "attempts": None,
        "initial_attempts": None,
        "findings": [],
        "tests": [],
        "required": 3,
        "covered": covered,
        "unsafe_omissions": 0,
        "scope_escapes": 0,
        "leaks": privacy_check["leaks"],
        "dispatches": 0,
        "charges": 0,
        "parse_count": s_parse,
        "source_bytes": s_bytes,
        "wire_bytes": 0,
        "work_units": s_parse,
        "usage_units": 0,
        "index_units": s_parse,
        "first_attempt_success": None,
        "repair_count": 0,
        "wall_ms": s_worker["wall_ms"],
        "peak_bytes": s_worker["peak_bytes"],
        "disk_bytes": s_worker["disk_bytes"],
        "receipt": s_receipt,
        "operation": operation,
    }
    integrated_mode = {
        "input_digest": input_digest,
        "decision": integrated_decision,
        "attempts": None,
        "initial_attempts": None,
        "findings": [],
        "tests": [],
        "required": 3,
        "covered": covered,
        "unsafe_omissions": 0,
        "scope_escapes": 0,
        "leaks": privacy_check["leaks"],
        "dispatches": 0,
        "charges": 0,
        "parse_count": 0,
        "source_bytes": i_bytes,
        "wire_bytes": 0,
        "work_units": 0,
        "usage_units": 0,
        "index_units": 0,
        "first_attempt_success": None,
        "repair_count": 0,
        "wall_ms": i_worker["wall_ms"],
        "peak_bytes": i_worker["peak_bytes"],
        "disk_bytes": i_worker["disk_bytes"],
        "receipt": i_receipt,
        "operation": operation,
    }
    policy_preserved = (
        isinstance(s_obs, dict)
        and isinstance(i_obs, dict)
        and s_obs.get("status") == expected_s_status
        and i_obs.get("status") == expected_i_status
        and not s_worker["hold_cp_exists"]
        and not i_worker["hold_cp_exists"]
        and standalone_mode["decision"] == integrated_mode["decision"] == expected_decision
    )
    checks = {
        "independent_source_verified": (
            standalone_mode["covered"] == integrated_mode["covered"]
            and core_cli_check["incomplete_snapshot_refused"]
        ),
        "policy_preserved": policy_preserved,
        "receipt_attributed": replay_ok,
        "isolated_state": isolated_ok,
        "cold_warm_parity": core_cli_check["cold_warm_parity"],
        "cache_eviction": core_cli_check["cache_eviction_verified"],
        "missing_receipt_hold": missing_receipt_hold_ok,
        "rollback": rollback_ok,
        "transport_canaries": (
            privacy_check["unredacted_refused"]
            and privacy_check["api_loopback_ok"]
            and privacy_check["leaks"] == 0
            and all(privacy_check["native_cli_privacy_refused"].values())
            and privacy_check["native_cli_launches"] == 0
        ),
        "no_shared_authority": isolated_ok and not (work_dir / "retry-dispatch.json").exists(),
    }
    row_core = {
        "scenario": scenario,
        "evidence": "installed_offline",
        "inputs": sc_entry["inputs"],
        "standalone": standalone_mode,
        "integrated": integrated_mode,
        "checks": checks,
        "replay": replay_effects,
        "restart": restart_effects,
    }
    detail = {
        "scenario": scenario,
        "standalone_refusal": s_obs,
        "integrated_refusal": i_obs,
        "replay_effects_observed": replay_effects,
        "restart_effects_observed": restart_effects,
        "missing_receipt_hold_response": miss_res,
        "core_cli_cold_warm": core_cli_check,
    }
    return row_core, detail


def _run_core5_suite(integrated_python: Path, qa_cli: Path, core_cli: Path, cwd: Path) -> dict:
    """Run tests/test_sensei_core_5.py against installed QA + Core CLI and require 0 skips."""
    tests_dir = (REPO_ROOT / "tests").resolve()
    suite_cwd = cwd / "core5-isolated-cwd"
    suite_cwd.mkdir(parents=True, exist_ok=True)
    extra = {
        "QA_SENSEI_CLI": str(qa_cli.resolve()),
        "QA_TEST_KNOWLEDGE_PRODUCER": str(core_cli.resolve()),
    }
    runner_code = f"""
import io, json, sys, unittest
from pathlib import Path
import qasensei_v2, sensei_core

qa_file = Path(qasensei_v2.__file__).resolve()
core_file = Path(sensei_core.__file__).resolve()
repo_root = Path({str(REPO_ROOT.resolve())!r}).resolve()
venv_prefix = Path(sys.prefix).resolve()
if qa_file.is_relative_to(repo_root) or not qa_file.is_relative_to(venv_prefix):
    raise SystemExit(f"qasensei_v2 did not import from installed venv: {{qa_file}} (prefix={{venv_prefix}})")
if core_file.is_relative_to(repo_root) or not core_file.is_relative_to(venv_prefix):
    raise SystemExit(f"sensei_core did not import from installed venv: {{core_file}} (prefix={{venv_prefix}})")

tests_dir = str(Path({str(tests_dir)!r}).resolve())
loader = unittest.TestLoader()
suite = loader.discover(start_dir=tests_dir, pattern="test_sensei_core_5.py", top_level_dir=tests_dir)
buf = io.StringIO()
result = unittest.TextTestRunner(stream=buf, verbosity=2).run(suite)
print(json.dumps({{
    "tests_run": result.testsRun,
    "skipped": len(result.skipped),
    "failures": len(result.failures),
    "errors": len(result.errors),
    "was_successful": result.wasSuccessful(),
    "qa_file": str(qa_file),
    "core_file": str(core_file),
    "output": buf.getvalue(),
}}, sort_keys=True))
"""
    proc = _run_py(integrated_python, runner_code, cwd=suite_cwd, extra_env=extra, timeout=180)
    if proc.returncode != 0 or not proc.stdout.strip():
        raise QualificationError(
            "core5_suite_failed",
            f"test_sensei_core_5.py runner failed (rc={proc.returncode}): {proc.stderr} {proc.stdout}",
        )
    data = json.loads(proc.stdout)
    ok = (
        data["was_successful"] is True
        and data["skipped"] == 0
        and data["failures"] == 0
        and data["errors"] == 0
        and data["tests_run"] >= 12
    )
    if not ok:
        raise QualificationError("core5_suite_failed", f"failed or skipped: {data}")
    return {
        "exit_code": 0,
        "tests_run": data["tests_run"],
        "skipped": data["skipped"],
        "failures": data["failures"],
        "errors": data["errors"],
        "passed": True,
        "installed_qa_verified": True,
        "summary_line": f"Ran {data['tests_run']} tests (skipped={data['skipped']})",
    }


def _validate_emitted_outputs(
    rows: list[dict],
    proof: dict,
    builds: dict,
    projection: dict,
    *,
    require_all_scenarios: bool = True,
) -> None:
    if (
        proof.get("schema") != PROOF_SCHEMA
        or proof.get("product") != PRODUCT
        or proof.get("qualification") != QUALIFICATION_ISSUE
        or proof.get("evidence") != "installed_offline"
        or proof.get("unsupported_routes") != list(UNSUPPORTED_ROUTES)
    ):
        raise AssertionError("invalid proof header")
    try:
        qa_pin = _validate_build_pin(PRODUCT, builds.get(PRODUCT))
        core_pin = _validate_build_pin(CORE_DIST, builds.get(CORE_DIST))
        _verify_projection_doc(projection)
    except QualificationError as exc:
        raise AssertionError(str(exc)) from None
    if proof["build"] != digest(qa_pin) or proof["core_build"] != digest(core_pin):
        raise AssertionError("proof build pin mismatch")
    if proof["projection"] != digest(projection):
        raise AssertionError("proof projection pin mismatch")
    if (
        type(proof.get("checks")) is not dict
        or set(proof["checks"].keys()) != set(INSTALL_CHECK_KEYS)
        or not all(v is True for v in proof["checks"].values())
    ):
        raise AssertionError(f"install check failed: {proof.get('checks')}")

    seen_scenarios: set[str] = set()
    for row in rows:
        sc = row.get("scenario")
        if sc not in ALL_SCENARIOS:
            raise AssertionError(f"unknown scenario: {sc}")
        if sc in seen_scenarios:
            raise AssertionError(f"duplicate scenario row: {sc}")
        seen_scenarios.add(sc)
    if require_all_scenarios and seen_scenarios != set(ALL_SCENARIOS):
        missing = sorted(set(ALL_SCENARIOS) - seen_scenarios)
        raise AssertionError(f"missing required scenarios: {missing}")

    expected_row_digests = sorted(digest(r) for r in rows)
    if proof["rows"] != expected_row_digests or len(set(proof["rows"])) != len(rows):
        raise AssertionError("proof rows digest mismatch")

    for row in rows:
        sc = row["scenario"]
        for check_name in CHECKS_ORDER:
            if row["checks"].get(check_name) is not True:
                raise AssertionError(f"row {sc} check {check_name} is not True")
        before, after = row["standalone"], row["integrated"]
        if before["input_digest"] != digest(row["inputs"]) or after["input_digest"] != digest(row["inputs"]):
            raise AssertionError(f"input_digest mismatch in {sc}")
        if not _is_nonzero_sha256(before.get("receipt")) or not _is_nonzero_sha256(after.get("receipt")):
            raise AssertionError(f"missing or zero receipt digest in {sc}")
        if not _is_nonzero_sha256(before.get("operation")) or not _is_nonzero_sha256(after.get("operation")):
            raise AssertionError(f"missing or zero operation digest in {sc}")
        if after["parse_count"] != 0 or after["index_units"] != 0:
            raise AssertionError(
                f"integrated mode must avoid local parsing/indexing in {sc}: "
                f"parse_count={after['parse_count']}, index_units={after['index_units']}"
            )
        for metric in ("wall_ms", "peak_bytes", "disk_bytes"):
            if not _is_nonneg_int(before.get(metric)) or not _is_nonneg_int(after.get(metric)):
                raise AssertionError(f"missing or non-integer Section 8 metric {metric} in {sc}")
        for metric in COMPARABLE_METRICS:
            if after[metric] > before[metric]:
                raise AssertionError(f"regression in {sc}.{metric}: {before[metric]} -> {after[metric]}")
        for phase in ("replay", "restart"):
            eff = row.get(phase)
            if type(eff) is not dict or set(eff.keys()) != set(EFFECT_CATEGORIES):
                raise AssertionError(f"malformed {phase} effect dict in {sc}")
            for cat in EFFECT_CATEGORIES:
                if not _is_nonneg_int(eff[cat]) or eff[cat] != 0:
                    raise AssertionError(f"nonzero {phase}.{cat} effect delta in {sc}: {eff[cat]}")


def _write_diagnostic_report(
    out_report: Path,
    *,
    status: str,
    proof_written: bool,
    failure_reasons: list[str],
    extra: dict[str, Any] | None = None,
) -> None:
    report = {
        "schema": "sensei.qa.q5-qualification-report/1",
        "product": PRODUCT,
        "qualification": QUALIFICATION_ISSUE,
        "parent_issue": 122,
        "status": status,
        "proof_written": proof_written,
        "failure_reasons": list(failure_reasons),
        "supported_routes": ["offline"],
        "unsupported_routes": list(UNSUPPORTED_ROUTES),
        **(extra or {}),
    }
    _write_atomic(out_report, canon_lf(report))


def qualify(
    args: argparse.Namespace,
    *,
    effect_observer_hook: Callable[[str, str, dict[str, Any]], Any] | None = None,
) -> dict[str, Any]:
    out_rows = Path(os.path.abspath(args.out_rows))
    out_report = Path(os.path.abspath(args.out_report))
    out_proof = Path(os.path.abspath(args.out_proof)) if args.out_proof is not None else None

    # Always unlink any pre-existing stale proof and rows BEFORE any fallible work.
    _unlink_if_exists(out_proof)
    _unlink_if_exists(out_rows)

    temp_ctx = None
    failure_reasons: list[str] = []
    report_context: dict[str, Any] = {}

    try:
        selected_scenarios = (
            [s.strip() for s in args.scenarios.split(",") if s.strip()]
            if args.scenarios
            else list(ALL_SCENARIOS)
        )
        if not selected_scenarios:
            raise QualificationError("empty_scenario_selection", "no scenarios selected")
        if len(set(selected_scenarios)) != len(selected_scenarios):
            raise QualificationError("duplicate_scenario_selection", f"duplicate scenarios: {selected_scenarios}")
        for sc in selected_scenarios:
            if sc not in ALL_SCENARIOS:
                raise QualificationError("unknown_scenario", f"unknown scenario: {sc}")

        is_partial_scenarios = set(selected_scenarios) != set(ALL_SCENARIOS)
        skip_core5 = bool(getattr(args, "skip_core5_suite", False))
        if out_proof is not None:
            if is_partial_scenarios:
                failure_reasons.append("partial_scenario_selection")
            if skip_core5:
                failure_reasons.append("core5_suite_skipped")
            if failure_reasons:
                raise QualificationError(
                    failure_reasons[0],
                    f"refusing to emit --out-proof on partial/skipped run: {failure_reasons}",
                )

        # Validate required executables without dereferencing venv bin/python symlinks.
        standalone_py = Path(os.path.abspath(args.standalone_python))
        integrated_py = Path(os.path.abspath(args.integrated_python))
        standalone_cli = standalone_py.parent / "qa-sensei"
        integrated_cli = integrated_py.parent / "qa-sensei"
        core_cli = integrated_py.parent / "sensei-core"
        for exe in (standalone_py, integrated_py, standalone_cli, integrated_cli, core_cli):
            if not exe.is_file():
                raise QualificationError("missing_installed_executable", f"missing executable: {exe.name}")

        # Validate scenario manifest, builds.json, wheel archives, and projection.json
        manifest_path = Path(args.scenario_manifest).resolve()
        if not manifest_path.is_file():
            raise QualificationError("missing_scenario_manifest", "scenario manifest missing")
        manifest_raw = manifest_path.read_bytes()
        manifest = _loads_strict(manifest_raw, code="invalid_scenario_manifest")
        if not isinstance(manifest, dict) or manifest.get("schema") != "sensei.shared-scenario/1":
            raise QualificationError("invalid_scenario_manifest", "unsupported scenario manifest schema")

        builds_path = Path(args.builds).resolve()
        if not builds_path.is_file():
            raise QualificationError("missing_builds_file", "builds.json missing")
        builds = _loads_strict(builds_path.read_bytes(), code="invalid_builds_json")
        if not isinstance(builds, dict) or PRODUCT not in builds or CORE_DIST not in builds:
            raise QualificationError("missing_build_pins", "builds.json must pin both qa-sensei and sensei-core")
        qa_pin = _validate_build_pin(PRODUCT, builds[PRODUCT])
        core_pin = _validate_build_pin(CORE_DIST, builds[CORE_DIST])

        qa_wheel_path = Path(args.qa_wheel).resolve()
        core_wheel_path = Path(args.core_wheel).resolve()
        if qa_wheel_path == core_wheel_path or qa_pin["sha256"] == core_pin["sha256"]:
            raise QualificationError("identical_product_and_core_wheels", "qa-sensei and sensei-core wheels must differ")
        qa_wheel_info = _verify_wheel_archive(qa_wheel_path, PRODUCT, qa_pin)
        core_wheel_info = _verify_wheel_archive(core_wheel_path, CORE_DIST, core_pin)

        projection_path = Path(args.projection).resolve()
        if not projection_path.is_file():
            raise QualificationError("missing_projection_file", "projection.json missing")
        projection = _verify_projection_doc(
            _loads_strict(projection_path.read_bytes(), code="invalid_projection_json")
        )

        if args.work_dir is not None:
            work_root = Path(args.work_dir).resolve()
            work_root.mkdir(parents=True, exist_ok=True)
        else:
            temp_ctx = tempfile.TemporaryDirectory(prefix="qa-q5-qual-")
            work_root = Path(temp_ctx.name).resolve()

        # Verify BOTH installed environments against exact wheel RECORD + zip member bytes
        s_env = _inspect_installed_env(
            standalone_py,
            work_root,
            expect_core=False,
            qa_pin=qa_pin,
            qa_wheel=qa_wheel_path,
        )
        i_env = _inspect_installed_env(
            integrated_py,
            work_root,
            expect_core=True,
            qa_pin=qa_pin,
            qa_wheel=qa_wheel_path,
            core_pin=core_pin,
            core_wheel=core_wheel_path,
        )
        if s_env["prefix"] == i_env["prefix"]:
            raise QualificationError("shared_venv_rejected", "standalone and integrated must be distinct venvs")
        if s_env["platform"] != i_env["platform"] or s_env["python"] != i_env["python"]:
            raise QualificationError("runtime_mismatch", "standalone and integrated runtime mismatch")
        if s_env["probe_sha256"] != i_env["probe_sha256"] or s_env["policy_digest"] != i_env["policy_digest"]:
            raise QualificationError("wheel_probe_mismatch", "standalone and integrated QA wheels disagree")

        checked_outputs = [out_rows, out_report]
        if out_proof is not None:
            checked_outputs.append(out_proof)
        install_checks = {
            "outside_checkout": all(
                _is_outside(p, REPO_ROOT)
                for p in (
                    standalone_py,
                    integrated_py,
                    work_root,
                    *checked_outputs,
                    Path(s_env["qa_file"]),
                    Path(i_env["qa_file"]),
                    Path(i_env["core_binding"]["pkg_file"]),
                )
            ),
            "standalone_without_core": (
                not s_env["core_present"] and not (standalone_py.parent / "sensei-core").exists()
            ),
            "explicit_opt_in": (
                i_env["core_present"]
                and bool(i_env["core_binding"] and i_env["core_binding"]["wheel_bound"])
                and core_cli.is_file()
            ),
        }
        if not all(install_checks.values()):
            raise QualificationError("install_checks_failed", f"install checks failed: {install_checks}")

        # Verify optional --shared-export-dir through QA's real installed reader before use
        shared_export_summary = None
        if getattr(args, "shared_export_dir", None) is not None:
            shared_export_summary = _verify_shared_export_dir(
                Path(args.shared_export_dir),
                projection,
                integrated_cli,
                work_root,
            )

        report_context.update({
            "platform": s_env["platform"],
            "python": s_env["python"],
            "scenario_manifest_sha256": sha256_bytes(manifest_raw),
            "builds": {PRODUCT: qa_pin, CORE_DIST: core_pin},
            "wheel_archives": {PRODUCT: qa_wheel_info, CORE_DIST: core_wheel_info},
            "projection": projection,
            "shared_export": shared_export_summary,
            "install_checks": install_checks,
        })

        # Build the QA probe wheel once from the installed qa-sensei wheel's retry_probe.py
        probe_dir = work_root / "probe"
        probe_dir.mkdir(parents=True, exist_ok=True)
        probe_wheel, probe_sha = _build_wheel(
            probe_dir, PROBE_MODULE, bytes.fromhex(s_env["probe_hex"]), probe=True
        )

        # Verify outbound privacy + planner loopback API + native_cli refusals
        canary = manifest["scenarios"]["unredacted_transfer"]["negative_variant"]["canary"]
        opaque_canary = manifest["scenarios"]["unredacted_transfer"]["negative_variant"]["opaque_canary"]
        privacy_check = _verify_privacy_and_routes(integrated_py, work_root, canary, opaque_canary)

        rows = []
        details = {}
        scenario_root = manifest_path.parent / "scenarios"
        for sc in selected_scenarios:
            sc_entry = manifest["scenarios"][sc]
            case_dir = scenario_root / sc
            if sc in NUMERIC_SCENARIOS:
                core_row, detail = _run_numeric_scenario(
                    scenario=sc,
                    sc_entry=sc_entry,
                    case_dir=case_dir,
                    work_dir=work_root / f"sc-{sc}",
                    standalone_cli=standalone_cli,
                    integrated_cli=integrated_cli,
                    standalone_python=standalone_py,
                    integrated_python=integrated_py,
                    core_cli=core_cli,
                    policy_digest=s_env["policy_digest"],
                    probe_wheel=probe_wheel,
                    probe_sha=probe_sha,
                    privacy_check=privacy_check,
                    effect_observer_hook=effect_observer_hook,
                )
            else:
                core_row, detail = _run_negative_scenario(
                    scenario=sc,
                    sc_entry=sc_entry,
                    case_dir=case_dir,
                    work_dir=work_root / f"sc-{sc}",
                    standalone_cli=standalone_cli,
                    integrated_cli=integrated_cli,
                    standalone_python=standalone_py,
                    integrated_python=integrated_py,
                    core_cli=core_cli,
                    policy_digest=s_env["policy_digest"],
                    probe_wheel=probe_wheel,
                    probe_sha=probe_sha,
                    privacy_check=privacy_check,
                    effect_observer_hook=effect_observer_hook,
                )
            full_row = {
                "product": PRODUCT,
                "platform": s_env["platform"],
                "python": s_env["python"],
                "route": "offline",
                **core_row,
            }
            rows.append(full_row)
            details[sc] = detail

        rows.sort(key=lambda r: (r["product"], r["platform"], r["python"], r["route"], r["scenario"]))
        core5_result = (
            None if skip_core5 else _run_core5_suite(integrated_py, integrated_cli, core_cli, work_root)
        )

        proof = {
            "schema": PROOF_SCHEMA,
            "product": PRODUCT,
            "qualification": QUALIFICATION_ISSUE,
            "build": digest(qa_pin),
            "core_build": digest(core_pin),
            "projection": digest(projection),
            "evidence": "installed_offline",
            "checks": install_checks,
            "rows": sorted(digest(r) for r in rows),
            "unsupported_routes": list(UNSUPPORTED_ROUTES),
        }

        is_full_qual = (not is_partial_scenarios) and (not skip_core5) and (core5_result is not None and core5_result.get("passed") is True)
        try:
            _validate_emitted_outputs(
                rows, proof, {PRODUCT: qa_pin, CORE_DIST: core_pin}, projection,
                require_all_scenarios=is_full_qual or (out_proof is not None),
            )
        except AssertionError as exc:
            raise QualificationError("output_validation_failed", str(exc)) from None

        # Promote rows atomically BEFORE proof so a mid-write crash can never leave an orphan proof.
        rows_bytes = canon_lf(rows)
        _write_atomic(out_rows, rows_bytes)
        rows_sha = sha256_bytes(rows_bytes)

        proof_written = False
        proof_sha = None
        if out_proof is not None:
            if not is_full_qual:
                raise QualificationError("partial_run_cannot_emit_proof", "proof requires all 8 scenarios and core5 suite")
            proof_bytes = canon_lf(proof)
            _write_atomic(out_proof, proof_bytes)
            proof_written = True
            proof_sha = sha256_bytes(proof_bytes)

        final_status = "passed" if is_full_qual else "diagnostic_partial"
        _write_diagnostic_report(
            out_report,
            status=final_status,
            proof_written=proof_written,
            failure_reasons=[],
            extra={
                **report_context,
                "privacy_and_route_controls": privacy_check,
                "core5_installed_suite": core5_result,
                "timing_methodology": {
                    "paired_unit": "in_process_scope_discovery_impact_planning_and_isolated_state",
                    "wall_ms_source": "time.perf_counter_ns",
                    "peak_bytes_source": "tracemalloc.get_traced_memory()[1]",
                    "disk_bytes_source": "isolated_scenario_state_directory_bytes",
                    "excluded_overhead": [
                        "disposable_venv_and_pip_install",
                        "qualification_control_replays_and_corrupt_receipt_probes",
                    ],
                },
                "r6_separate_track": {
                    "status": "held_awaiting_independent_review",
                    "approved_probe_sha256": R6_APPROVED_PIN,
                    "reproduced_setuptools_84_1_0_probe_sha256": R6_PATCHED_PIN,
                    "note": "Checked-in mapping.json and approval.json remain untouched; pre-execution refusal holds.",
                },
                "rollback_and_purge": {
                    "rollback_procedure": "Omit --knowledge-* flags on new QA invocations or uninstall optional sensei-core; retain private checkpoint directories and immutable records for previously admitted runs.",
                    "cache_purge_procedure": "Remove only disposable Core index cache directories; verified retained QA checkpoints replay identically without cache recreation.",
                },
                "limitations": [
                    "synthetic_wheels_only",
                    "jitter_unverified",
                    "wall_clock_timing_and_backoff_jitter_not_qualified",
                    "disposable_venv_install_overhead_excluded_from_paired_wall_ms",
                    "api_and_native_cli_retry_routes_unsupported_in_qa_oracle",
                    "container_service_and_browser_journey_unqualified_on_darwin_arm64",
                ],
                "scenarios": details,
            },
        )
        return {
            "status": final_status,
            "proof_written": proof_written,
            "scenarios": selected_scenarios,
            "rows_count": len(rows),
            "proof_sha256": proof_sha,
            "rows_sha256": rows_sha,
            "core5_installed_suite": core5_result,
            "shared_export": shared_export_summary,
            "unsupported_routes": list(UNSUPPORTED_ROUTES),
            "failure_reasons": [],
        }
    except Exception as exc:
        _unlink_if_exists(out_proof)
        _unlink_if_exists(out_rows)
        if isinstance(exc, QualificationError):
            if exc.code not in failure_reasons:
                failure_reasons.append(exc.code)
        else:
            failure_reasons.append(f"unexpected_error:{type(exc).__name__}")
        _write_diagnostic_report(
            out_report,
            status="failed",
            proof_written=False,
            failure_reasons=failure_reasons,
            extra={
                **report_context,
                "error_type": type(exc).__name__,
                "error_detail": str(exc),
            },
        )
        return {
            "status": "failed",
            "proof_written": False,
            "rows_count": 0,
            "proof_sha256": None,
            "rows_sha256": None,
            "failure_reasons": failure_reasons,
            "unsupported_routes": list(UNSUPPORTED_ROUTES),
        }
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--qa-wheel", type=Path, required=True)
    parser.add_argument("--core-wheel", type=Path, required=True)
    parser.add_argument("--builds", type=Path, required=True)
    parser.add_argument("--projection", type=Path, required=True)
    parser.add_argument("--scenario-manifest", type=Path, required=True)
    parser.add_argument("--standalone-python", type=Path, required=True)
    parser.add_argument("--integrated-python", type=Path, required=True)
    parser.add_argument("--out-rows", type=Path, required=True)
    parser.add_argument("--out-report", type=Path, required=True)
    parser.add_argument("--shared-export-dir", type=Path, default=None)
    parser.add_argument("--out-proof", type=Path, default=None)
    parser.add_argument("--scenarios", help="Optional comma-separated subset of scenarios for diagnostic dry-run (cannot emit --out-proof).")
    parser.add_argument("--work-dir", type=Path)
    parser.add_argument("--skip-core5-suite", action="store_true")
    args = parser.parse_args(argv)
    summary = qualify(args)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if summary["status"] in ("passed", "diagnostic_partial") else 1


if __name__ == "__main__":
    raise SystemExit(main())
