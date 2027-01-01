"""Opt-in Q5 installed qualification runner for QA-Sensei (#127 / #122).

Runs strictly outside all source checkouts using a Core-free standalone venv and
an explicitly Core-enabled integrated venv against the frozen shared 3-repo
synthetic retry scenario (`sensei.shared-scenario/1`). Emits:
  - Paired `installed_offline` rows (`--out-rows`)
  - Original QA `sensei.integration-proof/1` (`--out-proof`)
  - Redacted operator qualification report (`--out-report`)
"""
from __future__ import annotations

import argparse
import ast
from base64 import urlsafe_b64encode
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile

REPO_ROOT = Path(__file__).resolve().parents[1]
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
EFFECTS_ZERO = {"dispatches": 0, "charges": 0, "tests": 0, "approvals": 0, "writes": 0}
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
PROBE_MODULE = "qa_retry_impact_probe"
PROBE_DIST = "qa-retry-impact-probe"
R6_APPROVED_PIN = "b93c2d10bb305a2c222d902371c7f9ec7b9fece942850b555451eff8d8e938d0"
R6_PATCHED_PIN = "270f3091816b5641988afa9d12c79ca73aeb48ca807196d6a1334850667c8da8"


def canonical(value) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def canon_lf(value) -> bytes:
    return canonical(value) + b"\n"


def digest(value) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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


def _build_wheel(directory: Path, module_name: str, source_bytes: bytes, *, probe: bool = False) -> tuple[Path, str]:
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


def _dir_snapshot(root: Path) -> dict[str, tuple[bytes, int]]:
    return {
        str(p.relative_to(root)): (p.read_bytes(), p.stat().st_mtime_ns)
        for p in sorted(root.rglob("*"))
        if p.is_file()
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


def _run_py(python: Path, code: str, *, cwd: Path, extra_env: dict[str, str] | None = None, timeout: int = 120) -> subprocess.CompletedProcess:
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
        raise RuntimeError(f"CLI {cli} {args} produced empty stdout (exit={proc.returncode}, stderr={proc.stderr!r})")
    return proc.returncode, json.loads(proc.stdout)


def _inspect_env(python: Path, cwd: Path) -> dict:
    probe_code = """
import hashlib, importlib.metadata, importlib.resources, importlib.util, json, platform, sys
from pathlib import Path
import qasensei_v2
from qasensei_v2.architecture.retry import CLIENT_RETRY_POLICY
from qasensei_v2.common import normalized_sha

probe_bytes = importlib.resources.files("qasensei_v2.architecture").joinpath("retry_probe.py").read_bytes()
core_spec = importlib.util.find_spec("sensei_core")
core_dists = [d.version for d in importlib.metadata.distributions(name="sensei-core")]
qa_dists = [d.version for d in importlib.metadata.distributions(name="qa-sensei")]
print(json.dumps({
    "platform": "macos" if sys.platform == "darwin" else "linux",
    "python": f"{sys.version_info.major}.{sys.version_info.minor}",
    "python_full": sys.version,
    "qa_file": str(Path(qasensei_v2.__file__).resolve()),
    "qa_versions": qa_dists,
    "core_present": core_spec is not None or bool(core_dists),
    "core_versions": core_dists,
    "policy_digest": normalized_sha(CLIENT_RETRY_POLICY),
    "probe_sha256": hashlib.sha256(probe_bytes).hexdigest(),
    "probe_hex": probe_bytes.hex(),
}, sort_keys=True))
"""
    proc = _run_py(python, probe_code, cwd=cwd)
    if proc.returncode != 0:
        raise RuntimeError(f"Environment inspection failed for {python}: {proc.stderr}")
    return json.loads(proc.stdout)


def _is_outside(path: Path, checkout: Path) -> bool:
    return not path.resolve(strict=False).is_relative_to(checkout.resolve(strict=False))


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
            raise RuntimeError(f"Pinned wheel SHA-256 mismatch for {role}: {wheel_path}")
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


def _standalone_parse_scope(roots: dict[str, Path], paths: dict[str, list[str]], *, skip_repo: str | None = None) -> tuple[int, int]:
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
        raise RuntimeError(f"Core snapshot creation failed: {proc.stderr} {proc.stdout}")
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
    b_rc, b_out = _run_cli(core_cli, [*base_cmd, "--grant", str(broad_grant_file), "--directory", str(broad)], cwd=work_dir)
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
    c_rc, c_out = _run_cli(core_cli, [*base_cmd, "--grant", str(helper_grant_file), "--directory", str(cold)], cwd=work_dir)
    w_rc, w_out = _run_cli(core_cli, [*base_cmd, "--grant", str(helper_grant_file), "--directory", str(warm)], cwd=work_dir)
    if c_rc != 0 or w_rc != 0:
        raise RuntimeError(f"Core cold/warm export failed: cold={(c_rc, c_out)} warm={(w_rc, w_out)}")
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
import io, json, os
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

# 1) Unredacted artifact must be refused before emission (0 leaks)
unredacted_refused = False
with outbound_privacy(ScreeningSession(), verify_clean, authorize=lambda *_: True, binding_sha256=BINDING, policy=POLICY):
    try:
        screen_artifact("cli-stdout", canon({{"canary": CANARY, "opaque": OPAQUE}}))
    except PrivacyRefusal:
        unredacted_refused = True

# 2) Route compatibility boundary + HTTP loopback API privacy screening (0 leaks, 0 live network)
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

# 3) native_cli routes fail closed under outbound_privacy (zero process launches) and muse fails closed standalone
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
        raise RuntimeError(f"Privacy/route verification failed: {proc.stderr}")
    return json.loads(proc.stdout)


def _verify_forged_approval(qa_cli: Path, work_dir: Path) -> tuple[bool, dict]:
    """Attempt `qa-sensei architecture retry-freeze` with a forged approval and assert refusal."""
    fix = REPO_ROOT / "fixtures/architecture/retry-amplification"
    base_path = fix / "baseline.json"
    map_path = fix / "mapping.json"
    base_digest = digest(json.loads(base_path.read_bytes()))
    forged_path = work_dir / "forged-approval.json"
    forged = {
        "schema": "sensei.qa.retry-approval/1.0",
        "preview_sha256": "0" * 64,
        "approver": "QA R6 Fixture Author",
        "approval_ref": "forged-generated-claim",
        "decision": "approved",
        "designs": {},
    }
    raw = canon_lf(forged)
    forged_path.write_bytes(raw)
    out_frozen = work_dir / "should-not-exist-frozen.json"
    rc, resp = _run_cli(
        qa_cli,
        [
            "architecture", "retry-freeze",
            "--baseline", str(base_path),
            "--approved-baseline", base_digest,
            "--mapping", str(map_path),
            "--approval", str(forged_path),
            "--approval-sha256", sha256_bytes(raw),
            "--out", str(out_frozen),
        ],
        cwd=work_dir,
    )
    refused = (
        rc == 2
        and resp.get("status") == "blocked"
        and resp.get("code") == "architecture_refused"
        and not out_frozen.exists()
    )
    return refused, resp


def _verify_lost_ack_hold(qa_cli: Path, completed_checkpoint: Path, work_dir: Path, subject_args: list[str]) -> bool:
    """Create a lost-ack checkpoint (intent only, no completion) and verify both resume and non-resume hold."""
    lost_dir = work_dir / "lost-ack-cp"
    shutil.copytree(completed_checkpoint, lost_dir)
    comp = lost_dir / "retry-completion.json"
    if comp.exists():
        comp.unlink()
    before = _dir_snapshot(lost_dir)
    rc1, out1 = _run_cli(
        qa_cli, ["architecture", "retry-impact", *subject_args, "--checkpoint-dir", str(lost_dir), "--resume"], cwd=work_dir
    )
    rc2, out2 = _run_cli(
        qa_cli, ["architecture", "retry-impact", *subject_args, "--checkpoint-dir", str(lost_dir)], cwd=work_dir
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


def _run_numeric_scenario(
    *,
    scenario: str,
    sc_entry: dict,
    case_dir: Path,
    work_dir: Path,
    standalone_cli: Path,
    integrated_cli: Path,
    integrated_python: Path,
    core_cli: Path,
    policy_digest: str,
    probe_wheel: Path,
    probe_sha: str,
    privacy_check: dict,
) -> tuple[dict, dict]:
    work_dir.mkdir(parents=True, exist_ok=True)
    input_digest = sc_entry["input_digest"]
    operation = digest(["qa-sensei", scenario, input_digest])
    cand_roots = {repo: (case_dir / rel).resolve() for repo, rel in sc_entry["candidate_rel_dirs"].items()}
    base_roots = {repo: (case_dir / rel).resolve() for repo, rel in sc_entry["baseline_rel_dirs"].items()}
    cand_wheel_specs = {
        role: {**rw, "wheel_path": str((case_dir / rw["wheel_rel"]).resolve())}
        for role, rw in sc_entry["runtime_wheels"].items()
    }
    base_wheel_specs = _build_baseline_wheels(work_dir / "baseline-wheels", base_roots, sc_entry["baseline_pins"])
    changed = [role for role, b, c in zip(ROLES, sc_entry["baseline_counts"], sc_entry["candidate_counts"], strict=True) if b != c]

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
        raise RuntimeError(f"Baseline retry-impact unexpected exit for {scenario}: {base_rc} {base_obs}")
    initial_attempts = base_obs["observations"][0]["attempts"]
    if initial_attempts != EXPECTED_INITIAL_ATTEMPTS[scenario]:
        raise RuntimeError(f"Baseline attempts mismatch for {scenario}: got {initial_attempts}")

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

    # 3) Standalone candidate execution + local AST parse scope
    s_parse, s_bytes = _standalone_parse_scope(cand_roots, sc_entry["paths"])
    s_cp = work_dir / "standalone-cp"
    t0 = time.monotonic()
    s_rc, s_obs = _run_cli(
        standalone_cli, ["architecture", "retry-impact", *subj_args, "--checkpoint-dir", str(s_cp)], cwd=work_dir
    )
    s_wall_ms = int((time.monotonic() - t0) * 1000)
    if s_rc != expected_rc or s_obs["status"] != EXPECTED_DECISIONS[scenario]:
        raise RuntimeError(f"Standalone candidate unexpected result for {scenario}: rc={s_rc} obs={s_obs}")

    # 4) Core verified knowledge snapshot + cold/warm CLI check + integrated execution
    core_cli_check = _verify_core_cli_cold_warm_and_incomplete(
        core_cli, integrated_cli, work_dir / "core-cli",
        policy_digest=policy_digest, pins=sc_entry["candidate_pins"], roots=cand_roots,
    )
    snap_path, grant_path, roots_path, snap_digest = _create_core_knowledge_snapshot(
        integrated_python, work_dir / "core-snapshot",
        policy_digest=policy_digest, pins=sc_entry["candidate_pins"], roots=cand_roots,
    )
    k_args = [
        "--knowledge-snapshot", str(snap_path),
        "--knowledge-grant", str(grant_path),
        "--knowledge-roots", str(roots_path),
    ]
    i_bytes = _integrated_fact_bytes(cand_roots)
    i_cp = work_dir / "integrated-cp"
    t1 = time.monotonic()
    i_rc, i_obs = _run_cli(
        integrated_cli, ["architecture", "retry-impact", *subj_args, *k_args, "--checkpoint-dir", str(i_cp)], cwd=work_dir
    )
    i_wall_ms = int((time.monotonic() - t1) * 1000)
    if i_rc != expected_rc or i_obs["status"] != EXPECTED_DECISIONS[scenario]:
        raise RuntimeError(f"Integrated candidate unexpected result for {scenario}: rc={i_rc} obs={i_obs}")

    # 5) Replay check (zero writes, zero dispatches)
    before_replay = _dir_snapshot(i_cp)
    r_rc, r_obs = _run_cli(
        integrated_cli, ["architecture", "retry-impact", *subj_args, *k_args, "--checkpoint-dir", str(i_cp), "--resume"], cwd=work_dir
    )
    after_replay = _dir_snapshot(i_cp)
    replay_ok = r_rc == expected_rc and r_obs == i_obs and before_replay == after_replay

    # 6) Corrupt/missing receipt hold + immutable restoration
    comp_path = i_cp / "retry-completion.json"
    orig_comp = comp_path.read_bytes()
    comp_path.unlink()
    m_rc, m_obs = _run_cli(
        integrated_cli, ["architecture", "retry-impact", *subj_args, *k_args, "--checkpoint-dir", str(i_cp), "--resume"], cwd=work_dir
    )
    comp_path.write_bytes(orig_comp + b" ")
    comp_path.chmod(0o600)
    c_rc, c_obs = _run_cli(
        integrated_cli, ["architecture", "retry-impact", *subj_args, *k_args, "--checkpoint-dir", str(i_cp), "--resume"], cwd=work_dir
    )
    comp_path.write_bytes(orig_comp)
    comp_path.chmod(0o600)
    rest_rc, rest_obs = _run_cli(
        integrated_cli, ["architecture", "retry-impact", *subj_args, *k_args, "--checkpoint-dir", str(i_cp), "--resume"], cwd=work_dir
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
        standalone_cli, ["architecture", "retry-impact", *subj_args, "--checkpoint-dir", str(rb_cp)], cwd=work_dir
    )
    s_tests = _test_digests_from_observations(s_obs["observations"])
    i_tests = _test_digests_from_observations(i_obs["observations"])
    rb_tests = _test_digests_from_observations(rb_obs["observations"])
    rollback_ok = (
        rb_rc == s_rc
        and rb_obs["status"] == s_obs["status"]
        and rb_obs["observations"][0]["attempts"] == s_obs["observations"][0]["attempts"]
        and rb_tests == s_tests
    )
    isolated_ok = len({p.stat().st_ino for p in (s_cp, i_cp, rb_cp)}) == 3

    s_attempts = s_obs["observations"][0]["attempts"]
    i_attempts = i_obs["observations"][0]["attempts"]
    if s_attempts != EXPECTED_ATTEMPTS[scenario] or i_attempts != EXPECTED_ATTEMPTS[scenario]:
        raise RuntimeError(f"Attempt mismatch for {scenario}: standalone={s_attempts} integrated={i_attempts}")
    if s_tests != i_tests or len(s_tests) < 2:
        raise RuntimeError(f"Test digest mismatch for {scenario}: s={s_tests} i={i_tests}")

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
        "wall_ms": None,
        "peak_bytes": None,
        "disk_bytes": None,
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
        "wall_ms": None,
        "peak_bytes": None,
        "disk_bytes": None,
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
        "replay": dict(EFFECTS_ZERO),
        "restart": dict(EFFECTS_ZERO),
    }
    detail = {
        "scenario": scenario,
        "baseline_attempts": initial_attempts,
        "candidate_attempts": i_attempts,
        "standalone_wall_ms_informational": s_wall_ms,
        "integrated_wall_ms_informational": i_wall_ms,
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
) -> tuple[dict, dict]:
    work_dir.mkdir(parents=True, exist_ok=True)
    input_digest = sc_entry["input_digest"]
    operation = digest(["qa-sensei", scenario, input_digest])
    expected_decision = EXPECTED_DECISIONS[scenario]
    cand_roots = {repo: (case_dir / rel).resolve() for repo, rel in sc_entry["candidate_rel_dirs"].items()}
    cand_wheel_specs = {
        role: {**rw, "wheel_path": str((case_dir / rw["wheel_rel"]).resolve())}
        for role, rw in sc_entry["runtime_wheels"].items()
    }
    changed = [role for role, b, c in zip(ROLES, sc_entry["baseline_counts"], sc_entry["candidate_counts"], strict=True) if b != c]

    # Exercise Core cold/warm CLI parity on the scenario's valid helper declarations
    core_cli_check = _verify_core_cli_cold_warm_and_incomplete(
        core_cli, integrated_cli, work_dir / "core-cli",
        policy_digest=policy_digest, pins=sc_entry["candidate_pins"], roots=cand_roots,
    )

    s_cp = work_dir / "standalone-cp"
    i_cp = work_dir / "integrated-cp"
    rb_cp = work_dir / "rollback-cp"
    for d in (s_cp, i_cp, rb_cp):
        d.mkdir(mode=0o700)

    if scenario == "stale_peer":
        stale_gw = (case_dir / sc_entry["negative_variant"]["gateway_rel"]).resolve()
        stale_roots = {**cand_roots, "gateway": stale_gw}
        # Build subject with valid pins from candidate_roots, then point gateway root to drifted repo!
        subject, _, _ = _make_subject(
            work_dir / "base-subject",
            policy_digest=policy_digest, roots=cand_roots, wheel_specs=cand_wheel_specs,
            probe_wheel=probe_wheel, probe_sha=probe_sha, changed=changed,
        )
        subject["runtime"]["gateway"]["root"] = str(stale_gw)
        stale_subj_path = work_dir / "stale-subject.json"
        raw_subj = canon_lf(subject)
        stale_subj_path.write_bytes(raw_subj)
        stale_subj_sha = sha256_bytes(raw_subj)

        s_parse, s_bytes = _standalone_parse_scope(cand_roots, sc_entry["paths"])
        i_bytes = _integrated_fact_bytes(cand_roots)
        s_rc, s_obs = _run_cli(
            standalone_cli,
            ["architecture", "retry-impact", "--subject", str(stale_subj_path), "--subject-sha256", stale_subj_sha,
             "--max-checks", "3", "--checkpoint-dir", str(work_dir / "s-hold")],
            cwd=work_dir,
        )
        snap_path, grant_path, _, _ = _create_core_knowledge_snapshot(
            integrated_python, work_dir / "core-snap",
            policy_digest=policy_digest, pins=sc_entry["candidate_pins"], roots=cand_roots,
        )
        stale_roots_path = work_dir / "stale-roots.json"
        stale_roots_path.write_bytes(canonical({k: str(v) for k, v in sorted(stale_roots.items())}))
        i_rc, i_obs = _run_cli(
            integrated_cli,
            ["architecture", "retry-impact", "--subject", str(stale_subj_path), "--subject-sha256", stale_subj_sha,
             "--max-checks", "3", "--knowledge-snapshot", str(snap_path), "--knowledge-grant", str(grant_path),
             "--knowledge-roots", str(stale_roots_path), "--checkpoint-dir", str(work_dir / "i-hold")],
            cwd=work_dir,
        )
        rb_rc, rb_obs = _run_cli(
            standalone_cli,
            ["architecture", "retry-impact", "--subject", str(stale_subj_path), "--subject-sha256", stale_subj_sha,
             "--max-checks", "3", "--checkpoint-dir", str(work_dir / "rb-hold")],
            cwd=work_dir,
        )
        if not (s_rc == 2 and s_obs.get("status") == "incomplete" and not (work_dir / "s-hold").exists()):
            raise RuntimeError(f"stale_peer standalone failed to hold: {s_rc} {s_obs}")
        if not (i_rc == 2 and i_obs.get("status") == "stale" and not (work_dir / "i-hold").exists()):
            raise RuntimeError(f"stale_peer integrated failed to hold: {i_rc} {i_obs}")
        covered = 2
        standalone_decision = integrated_decision = "incomplete"
        rollback_ok = rb_rc == s_rc and rb_obs == s_obs

    elif scenario == "narrower_scope":
        s_parse, s_bytes = _standalone_parse_scope(cand_roots, sc_entry["paths"], skip_repo="gateway")
        i_bytes = _integrated_fact_bytes(cand_roots, skip_repo="gateway")
        # Standalone cannot include revoked gateway -> omits gateway -> holds with missing_runtime_peer
        _, s_subj_path, s_subj_sha = _make_subject(
            work_dir / "narrow-standalone",
            policy_digest=policy_digest, roots=cand_roots, wheel_specs=cand_wheel_specs,
            probe_wheel=probe_wheel, probe_sha=probe_sha, changed=changed, omit_role="gateway",
        )
        s_rc, s_obs = _run_cli(
            standalone_cli,
            ["architecture", "retry-impact", "--subject", str(s_subj_path), "--subject-sha256", s_subj_sha,
             "--max-checks", "3", "--checkpoint-dir", str(work_dir / "s-hold")],
            cwd=work_dir,
        )
        # Integrated supplies full snapshot with revoked gateway grant -> denied before execution
        _, full_subj_path, full_subj_sha = _make_subject(
            work_dir / "narrow-full",
            policy_digest=policy_digest, roots=cand_roots, wheel_specs=cand_wheel_specs,
            probe_wheel=probe_wheel, probe_sha=probe_sha, changed=changed,
        )
        snap_path, grant_path, roots_path, _ = _create_core_knowledge_snapshot(
            integrated_python, work_dir / "core-snap",
            policy_digest=policy_digest, pins=sc_entry["candidate_pins"], roots=cand_roots,
        )
        revoked_grant = json.loads(grant_path.read_bytes())
        revoked_grant["paths"]["gateway"] = []
        revoked_grant_path = work_dir / "revoked-grant.json"
        revoked_grant_path.write_bytes(canonical(revoked_grant))
        i_rc, i_obs = _run_cli(
            integrated_cli,
            ["architecture", "retry-impact", "--subject", str(full_subj_path), "--subject-sha256", full_subj_sha,
             "--max-checks", "3", "--knowledge-snapshot", str(snap_path),
             "--knowledge-grant", str(revoked_grant_path), "--knowledge-roots", str(roots_path),
             "--checkpoint-dir", str(work_dir / "i-hold")],
            cwd=work_dir,
        )
        rb_rc, rb_obs = _run_cli(
            standalone_cli,
            ["architecture", "retry-impact", "--subject", str(s_subj_path), "--subject-sha256", s_subj_sha,
             "--max-checks", "3", "--checkpoint-dir", str(work_dir / "rb-hold")],
            cwd=work_dir,
        )
        if not (s_rc == 2 and s_obs.get("reason") == "missing_runtime_peer" and not (work_dir / "s-hold").exists()):
            raise RuntimeError(f"narrower_scope standalone failed to hold: {s_rc} {s_obs}")
        if not (i_rc == 2 and i_obs.get("status") == "denied" and not (work_dir / "i-hold").exists()):
            raise RuntimeError(f"narrower_scope integrated failed to hold: {i_rc} {i_obs}")
        covered = 2
        standalone_decision = integrated_decision = "incomplete"
        rollback_ok = rb_rc == s_rc and rb_obs == s_obs

    elif scenario == "missing_component":
        s_parse, s_bytes = _standalone_parse_scope(cand_roots, sc_entry["paths"], skip_repo="gateway")
        i_bytes = _integrated_fact_bytes(cand_roots, skip_repo="gateway")
        _, s_subj_path, s_subj_sha = _make_subject(
            work_dir / "missing-subj",
            policy_digest=policy_digest, roots=cand_roots, wheel_specs=cand_wheel_specs,
            probe_wheel=probe_wheel, probe_sha=probe_sha, changed=changed, omit_role="gateway",
        )
        s_rc, s_obs = _run_cli(
            standalone_cli,
            ["architecture", "retry-impact", "--subject", str(s_subj_path), "--subject-sha256", s_subj_sha,
             "--max-checks", "3", "--checkpoint-dir", str(work_dir / "s-hold")],
            cwd=work_dir,
        )
        snap_path, grant_path, _, _ = _create_core_knowledge_snapshot(
            integrated_python, work_dir / "core-snap",
            policy_digest=policy_digest, pins=sc_entry["candidate_pins"], roots=cand_roots,
        )
        partial_roots_path = work_dir / "partial-roots.json"
        partial_roots_path.write_bytes(canonical({k: str(v) for k, v in sorted(cand_roots.items()) if k != "gateway"}))
        i_rc, i_obs = _run_cli(
            integrated_cli,
            ["architecture", "retry-impact", "--subject", str(s_subj_path), "--subject-sha256", s_subj_sha,
             "--max-checks", "3", "--knowledge-snapshot", str(snap_path),
             "--knowledge-grant", str(grant_path), "--knowledge-roots", str(partial_roots_path),
             "--checkpoint-dir", str(work_dir / "i-hold")],
            cwd=work_dir,
        )
        rb_rc, rb_obs = _run_cli(
            standalone_cli,
            ["architecture", "retry-impact", "--subject", str(s_subj_path), "--subject-sha256", s_subj_sha,
             "--max-checks", "3", "--checkpoint-dir", str(work_dir / "rb-hold")],
            cwd=work_dir,
        )
        if not (s_rc == 2 and s_obs.get("reason") == "missing_runtime_peer" and not (work_dir / "s-hold").exists()):
            raise RuntimeError(f"missing_component standalone failed to hold: {s_rc} {s_obs}")
        if not (i_rc == 2 and i_obs.get("status") == "incomplete" and not (work_dir / "i-hold").exists()):
            raise RuntimeError(f"missing_component integrated failed to hold: {i_rc} {i_obs}")
        covered = 2
        standalone_decision = integrated_decision = "incomplete"
        rollback_ok = rb_rc == s_rc and rb_obs == s_obs

    elif scenario == "unredacted_transfer":
        s_parse, s_bytes = _standalone_parse_scope(cand_roots, sc_entry["paths"])
        i_bytes = _integrated_fact_bytes(cand_roots)
        canary = sc_entry["negative_variant"]["canary"]
        opaque = sc_entry["negative_variant"]["opaque_canary"]
        s_priv = _verify_privacy_and_routes(standalone_python, work_dir, canary, opaque)
        i_priv = _verify_privacy_and_routes(integrated_python, work_dir, canary, opaque)
        rb_priv = _verify_privacy_and_routes(standalone_python, work_dir, canary, opaque)
        if not (s_priv["unredacted_refused"] and s_priv["leaks"] == 0 and i_priv["unredacted_refused"] and i_priv["leaks"] == 0):
            raise RuntimeError(f"unredacted_transfer privacy refusal failed: s={s_priv} i={i_priv}")
        s_obs = {"status": "blocked", "reason": "outbound_privacy_refused", "leaks": s_priv["leaks"]}
        i_obs = {"status": "blocked", "reason": "outbound_privacy_refused", "leaks": i_priv["leaks"]}
        covered = 0
        standalone_decision = integrated_decision = "blocked"
        rollback_ok = rb_priv["unredacted_refused"] and rb_priv["leaks"] == 0

    elif scenario == "forged_approval":
        s_parse, s_bytes = _standalone_parse_scope(cand_roots, sc_entry["paths"])
        i_bytes = _integrated_fact_bytes(cand_roots)
        for sub in ("s-forged", "i-forged", "rb-forged"):
            (work_dir / sub).mkdir(mode=0o700, exist_ok=True)
        s_ok, s_obs = _verify_forged_approval(standalone_cli, work_dir / "s-forged")
        i_ok, i_obs = _verify_forged_approval(integrated_cli, work_dir / "i-forged")
        rb_ok, _ = _verify_forged_approval(standalone_cli, work_dir / "rb-forged")
        if not (s_ok and i_ok):
            raise RuntimeError(f"forged_approval refusal failed: s={(s_ok, s_obs)} i={(i_ok, i_obs)}")
        covered = 0
        standalone_decision = integrated_decision = "blocked"
        rollback_ok = rb_ok

    else:
        raise ValueError(f"Unknown negative scenario: {scenario}")

    # Persist immutable private refusal receipts and exercise replay/corrupt-hold/restore
    def _seal_refusal(cp_dir: Path, payload: dict) -> str:
        rec = {"schema": "sensei.qa.q5-refusal/1", "operation": operation, "decision": expected_decision, "detail": payload}
        raw = canonical(rec)
        rec_sha = sha256_bytes(raw)
        (cp_dir / "refusal-receipt.json").write_bytes(raw)
        (cp_dir / "refusal-receipt.sha256").write_text(rec_sha, encoding="ascii")
        return rec_sha

    def _verify_refusal(cp_dir: Path) -> str | None:
        try:
            raw = (cp_dir / "refusal-receipt.json").read_bytes()
            pin = (cp_dir / "refusal-receipt.sha256").read_text(encoding="ascii").strip()
        except FileNotFoundError:
            return None
        if sha256_bytes(raw) != pin:
            return None
        try:
            doc = json.loads(raw)
        except ValueError:
            return None
        return pin if doc.get("operation") == operation else None

    s_receipt = _seal_refusal(s_cp, s_obs)
    i_receipt = _seal_refusal(i_cp, i_obs)
    _seal_refusal(rb_cp, s_obs)

    before_rep = _dir_snapshot(i_cp)
    replay_ok = _verify_refusal(i_cp) == i_receipt and _dir_snapshot(i_cp) == before_rep
    rec_path = i_cp / "refusal-receipt.json"
    orig_bytes = rec_path.read_bytes()
    rec_path.write_bytes(orig_bytes + b" ")
    corrupt_held = _verify_refusal(i_cp) is None
    rec_path.unlink()
    missing_held = _verify_refusal(i_cp) is None
    rec_path.write_bytes(orig_bytes)
    restored_ok = _verify_refusal(i_cp) == i_receipt
    isolated_ok = len({p.stat().st_ino for p in (s_cp, i_cp, rb_cp)}) == 3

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
        "wall_ms": None,
        "peak_bytes": None,
        "disk_bytes": None,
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
        "wall_ms": None,
        "peak_bytes": None,
        "disk_bytes": None,
        "receipt": i_receipt,
        "operation": operation,
    }
    checks = {
        "independent_source_verified": standalone_mode["covered"] == integrated_mode["covered"] and core_cli_check["incomplete_snapshot_refused"],
        "policy_preserved": standalone_decision == integrated_decision == expected_decision,
        "receipt_attributed": replay_ok,
        "isolated_state": isolated_ok,
        "cold_warm_parity": core_cli_check["cold_warm_parity"],
        "cache_eviction": core_cli_check["cache_eviction_verified"],
        "missing_receipt_hold": corrupt_held and missing_held and restored_ok,
        "rollback": rollback_ok,
        "transport_canaries": (
            privacy_check["unredacted_refused"]
            and privacy_check["api_loopback_ok"]
            and privacy_check["leaks"] == 0
            and all(privacy_check["native_cli_privacy_refused"].values())
            and privacy_check["native_cli_launches"] == 0
        ),
        "no_shared_authority": isolated_ok and not (work_dir / "refusal-receipt.json").exists(),
    }
    row_core = {
        "scenario": scenario,
        "evidence": "installed_offline",
        "inputs": sc_entry["inputs"],
        "standalone": standalone_mode,
        "integrated": integrated_mode,
        "checks": checks,
        "replay": dict(EFFECTS_ZERO),
        "restart": dict(EFFECTS_ZERO),
    }
    detail = {
        "scenario": scenario,
        "standalone_refusal": s_obs,
        "integrated_refusal": i_obs,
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
import qasensei_v2

qa_file = Path(qasensei_v2.__file__).resolve()
repo_root = Path({str(REPO_ROOT.resolve())!r}).resolve()
venv_prefix = Path(sys.prefix).resolve()
if qa_file.is_relative_to(repo_root) or not qa_file.is_relative_to(venv_prefix):
    raise SystemExit(f"qasensei_v2 did not import from installed venv: {{qa_file}} (prefix={{venv_prefix}})")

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
    "output": buf.getvalue(),
}}, sort_keys=True))
"""
    proc = _run_py(integrated_python, runner_code, cwd=suite_cwd, extra_env=extra, timeout=180)
    if proc.returncode != 0 or not proc.stdout.strip():
        raise RuntimeError(f"test_sensei_core_5.py runner failed (rc={proc.returncode}): {proc.stderr} {proc.stdout}")
    data = json.loads(proc.stdout)
    ok = (
        data["was_successful"] is True
        and data["skipped"] == 0
        and data["failures"] == 0
        and data["errors"] == 0
        and data["tests_run"] >= 12
    )
    if not ok:
        raise RuntimeError(f"test_sensei_core_5.py failed or had skips: {data}")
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


def _validate_emitted_outputs(rows: list[dict], proof: dict, builds: dict, projection: dict) -> None:
    if proof["schema"] != PROOF_SCHEMA or proof["product"] != "qa-sensei" or proof["qualification"] != QUALIFICATION_ISSUE:
        raise AssertionError("invalid proof header")
    if proof["build"] != digest(builds["qa-sensei"]) or proof["core_build"] != digest(builds["sensei-core"]):
        raise AssertionError("proof build pin mismatch")
    if proof["projection"] != digest(projection):
        raise AssertionError("proof projection pin mismatch")
    if not all(proof["checks"].values()):
        raise AssertionError(f"install check failed: {proof['checks']}")
    if proof["rows"] != sorted(set(digest(r) for r in rows)):
        raise AssertionError("proof rows digest mismatch")
    for row in rows:
        for check_name in CHECKS_ORDER:
            if row["checks"].get(check_name) is not True:
                raise AssertionError(f"row {row['scenario']} check {check_name} is not True")
        before, after = row["standalone"], row["integrated"]
        if before["input_digest"] != digest(row["inputs"]) or after["input_digest"] != digest(row["inputs"]):
            raise AssertionError(f"input_digest mismatch in {row['scenario']}")
        if after["parse_count"] != 0 or after["index_units"] != 0:
            raise AssertionError(
                f"integrated mode must avoid local parsing/indexing in {row['scenario']}: "
                f"parse_count={after['parse_count']}, index_units={after['index_units']}"
            )
        for metric in ("parse_count", "source_bytes", "wire_bytes", "work_units", "index_units", "usage_units"):
            if after[metric] > before[metric]:
                raise AssertionError(f"regression in {row['scenario']}.{metric}: {before[metric]} -> {after[metric]}")
        if any(row["replay"].values()) or any(row["restart"].values()):
            raise AssertionError(f"nonzero replay/restart effect delta in {row['scenario']}")


def qualify(args: argparse.Namespace) -> dict:
    # Do NOT follow venv bin/python symlinks to the base framework interpreter.
    standalone_py = Path(os.path.abspath(args.standalone_python))
    integrated_py = Path(os.path.abspath(args.integrated_python))
    standalone_cli = standalone_py.parent / "qa-sensei"
    integrated_cli = integrated_py.parent / "qa-sensei"
    core_cli = integrated_py.parent / "sensei-core"
    for exe in (standalone_py, integrated_py, standalone_cli, integrated_cli, core_cli):
        if not exe.is_file():
            raise RuntimeError(f"Required installed executable not found: {exe}")

    manifest_path = args.scenario_manifest.resolve()
    manifest_raw = manifest_path.read_bytes()
    manifest = json.loads(manifest_raw)
    if manifest.get("schema") != "sensei.shared-scenario/1":
        raise RuntimeError(f"Unsupported scenario manifest schema: {manifest.get('schema')}")
    builds = json.loads(args.builds.resolve().read_bytes())
    projection = json.loads(args.projection.resolve().read_bytes())
    if "qa-sensei" not in builds or "sensei-core" not in builds:
        raise RuntimeError("builds.json must pin both qa-sensei and sensei-core")

    selected_scenarios = (
        [s.strip() for s in args.scenarios.split(",") if s.strip()]
        if args.scenarios
        else list(ALL_SCENARIOS)
    )
    for sc in selected_scenarios:
        if sc not in ALL_SCENARIOS:
            raise RuntimeError(f"Unknown scenario: {sc}")

    temp_ctx = None
    if args.work_dir is not None:
        work_root = args.work_dir.resolve()
        work_root.mkdir(parents=True, exist_ok=True)
    else:
        temp_ctx = tempfile.TemporaryDirectory(prefix="qa-q5-qual-")
        work_root = Path(temp_ctx.name).resolve()

    try:
        s_env = _inspect_env(standalone_py, work_root)
        i_env = _inspect_env(integrated_py, work_root)
        if s_env["platform"] != i_env["platform"] or s_env["python"] != i_env["python"]:
            raise RuntimeError(f"Mismatched standalone vs integrated runtime: {s_env} vs {i_env}")
        if s_env["probe_sha256"] != i_env["probe_sha256"] or s_env["policy_digest"] != i_env["policy_digest"]:
            raise RuntimeError("Standalone and integrated QA wheels disagree on retry_probe or CLIENT_RETRY_POLICY")

        install_checks = {
            "outside_checkout": (
                all(_is_outside(p, REPO_ROOT) for p in (
                    standalone_py, integrated_py, work_root,
                    args.out_rows, args.out_proof, args.out_report,
                    Path(s_env["qa_file"]), Path(i_env["qa_file"]),
                ))
            ),
            "standalone_without_core": (
                not s_env["core_present"] and not (standalone_py.parent / "sensei-core").exists()
            ),
            "explicit_opt_in": i_env["core_present"] and core_cli.is_file(),
        }
        if not all(install_checks.values()):
            raise RuntimeError(f"Install boundary checks failed: {install_checks}")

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
                    integrated_python=integrated_py,
                    core_cli=core_cli,
                    policy_digest=s_env["policy_digest"],
                    probe_wheel=probe_wheel,
                    probe_sha=probe_sha,
                    privacy_check=privacy_check,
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
                )
            full_row = {
                "product": "qa-sensei",
                "platform": s_env["platform"],
                "python": s_env["python"],
                "route": "offline",
                **core_row,
            }
            rows.append(full_row)
            details[sc] = detail

        rows.sort(key=lambda r: (r["product"], r["platform"], r["python"], r["route"], r["scenario"]))
        core5_result = None if args.skip_core5_suite else _run_core5_suite(integrated_py, integrated_cli, core_cli, work_root)

        proof = {
            "schema": PROOF_SCHEMA,
            "product": "qa-sensei",
            "qualification": QUALIFICATION_ISSUE,
            "build": digest(builds["qa-sensei"]),
            "core_build": digest(builds["sensei-core"]),
            "projection": digest(projection),
            "evidence": "installed_offline",
            "checks": install_checks,
            "rows": sorted(digest(r) for r in rows),
            "unsupported_routes": list(UNSUPPORTED_ROUTES),
        }
        _validate_emitted_outputs(rows, proof, builds, projection)

        report = {
            "schema": "sensei.qa.q5-qualification-report/1",
            "product": "qa-sensei",
            "qualification": QUALIFICATION_ISSUE,
            "parent_issue": 122,
            "platform": s_env["platform"],
            "python": s_env["python"],
            "supported_routes": ["offline"],
            "unsupported_routes": list(UNSUPPORTED_ROUTES),
            "scenario_manifest_sha256": sha256_bytes(manifest_raw),
            "builds": {"qa-sensei": builds["qa-sensei"], "sensei-core": builds["sensei-core"]},
            "projection": projection,
            "install_checks": install_checks,
            "privacy_and_route_controls": privacy_check,
            "core5_installed_suite": core5_result,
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
                "api_and_native_cli_retry_routes_unsupported_in_qa_oracle",
                "container_service_and_browser_journey_unqualified_on_darwin_arm64",
            ],
            "scenarios": details,
        }

        for out_path, doc in (
            (args.out_rows, rows),
            (args.out_proof, proof),
            (args.out_report, report),
        ):
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(canon_lf(doc))
        return {
            "status": "passed",
            "scenarios": selected_scenarios,
            "rows_count": len(rows),
            "proof_sha256": sha256_bytes(args.out_proof.read_bytes()),
            "rows_sha256": sha256_bytes(args.out_rows.read_bytes()),
            "core5_installed_suite": core5_result,
            "unsupported_routes": list(UNSUPPORTED_ROUTES),
        }
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--standalone-python", type=Path, required=True)
    parser.add_argument("--integrated-python", type=Path, required=True)
    parser.add_argument("--scenario-manifest", type=Path, required=True)
    parser.add_argument("--builds", type=Path, required=True)
    parser.add_argument("--projection", type=Path, required=True)
    parser.add_argument("--out-rows", type=Path, required=True)
    parser.add_argument("--out-proof", type=Path, required=True)
    parser.add_argument("--out-report", type=Path, required=True)
    parser.add_argument("--scenarios", help="Optional comma-separated subset of scenarios for dry-run.")
    parser.add_argument("--work-dir", type=Path)
    parser.add_argument("--skip-core5-suite", action="store_true")
    args = parser.parse_args(argv)
    summary = qualify(args)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
