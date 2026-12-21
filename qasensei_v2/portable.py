"""Additive portable sensei.candidate/2.0 contract, mapping, and offline verification.

Separates:
- SourceSubject (sensei.source-subject/2.0): portable clean source identity.
- VerificationContract (sensei.verification-contract/2.0): policy/suite/oracle/fixture/roles.
- ExecutionBinding (sensei.execution-binding/2.0): workspace- and runtime-bound QA identity.

Leaves sensei.candidate/1.0, sensei.qa/1.0, and historical v1 validators untouched.
Zero peer package imports; stdlib only.
"""
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
from urllib.parse import urlsplit

from .common import (
    QAError,
    S40,
    S64,
    canon_no_lf,
    normalized_sha,
    sha256_bytes,
)
from . import evidence, provenance

SOURCE_SUBJECT_SCHEMA = "sensei.source-subject/2.0"
VERIFICATION_CONTRACT_SCHEMA = "sensei.verification-contract/2.0"
EXECUTION_BINDING_SCHEMA = "sensei.execution-binding/2.0"
CANDIDATE_V2_SCHEMA = "sensei.candidate/2.0"

PORTABLE_ROLES = ("code", "manager", "qa", "review")
_PORTABLE_ROLE_SET = frozenset(PORTABLE_ROLES)

_SOURCE_SUBJECT_KEYS = frozenset(
    {
        "schema",
        "repository_id",
        "base_commit",
        "merge_base_commit",
        "commit",
        "tree",
        "diff_sha256",
        "dirty",
        "untracked_sha256",
    }
)
_VERIFICATION_CONTRACT_KEYS = frozenset(
    {
        "schema",
        "policy_sha256",
        "suite_id",
        "oracle_sha256",
        "fixture_sha256",
        "required_roles",
    }
)
_EXECUTION_BINDING_KEYS = frozenset(
    {
        "schema",
        "component",
        "execution_id",
        "workspace_digest",
        "environment_sha256",
        "tool_version",
        "generation_profile",
    }
)
_CANDIDATE_V2_KEYS = frozenset(
    {
        "schema",
        "source_subject",
        "source_subject_sha256",
        "verification_contract",
        "verification_contract_sha256",
        "portable_identity_sha256",
        "execution_binding",
        "execution_binding_sha256",
        "v1_projection_sha256",
    }
)
_V1_CANDIDATE_KEYS = frozenset(
    {
        "schema",
        "repository",
        "base_commit",
        "commit",
        "tree",
        "diff_sha256",
        "dirty",
        "untracked_sha256",
        "fixture_sha256",
        "environment_sha256",
    }
)

_REMOTE_URI_RE = re.compile(
    r"^(?:https?|ssh|git)://(?:[A-Za-z0-9._-]+@)?[A-Za-z0-9._-]+(?::[0-9]{1,5})?(?:/[A-Za-z0-9._-]+)+$"
)
_SCP_REMOTE_RE = re.compile(r"^git@[A-Za-z0-9.-]+:[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$")
_LOGICAL_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*(?:/[A-Za-z0-9][A-Za-z0-9._-]*)+$")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:[/\\]")
_DISALLOWED_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "0.0.0.0", "::1"})


def canonical_json_bytes(obj):
    """Canonical compact UTF-8 JSON without trailing LF (shared v2 digest format)."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def _require_nonempty_str(value, field, *, code="missing_context"):
    if not isinstance(value, str) or not value or value.strip() != value:
        raise QAError(f"{field} must be a non-empty trimmed string", code=code, details={"field": field})
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise QAError(f"{field} contains control characters", code=code, details={"field": field})
    return value


def _require_oid(value, field, *, code="invalid_oid"):
    if not isinstance(value, str) or not S40.fullmatch(value):
        raise QAError(f"{field} must be a 40-hex lowercase Git OID", code=code, details={"field": field})
    return value


def _require_sha256(value, field, *, code="invalid_sha256"):
    if not isinstance(value, str) or not S64.fullmatch(value):
        raise QAError(f"{field} must be a 64-hex lowercase SHA-256 digest", code=code, details={"field": field})
    return value


def _require_exact_keys(obj, expected_keys, label, *, code="invalid_candidate_v2"):
    if not isinstance(obj, dict):
        raise QAError(f"{label} must be a JSON object", code=code)
    actual = set(obj.keys())
    missing = sorted(expected_keys - actual)
    if missing:
        raise QAError(
            f"{label} missing required fields: {missing}",
            code="missing_context",
            details={"object": label, "missing": missing},
        )
    extra = sorted(actual - expected_keys)
    if extra:
        raise QAError(
            f"{label} contains unexpected fields: {extra}",
            code=code,
            details={"object": label, "extra": extra},
        )


def _has_dot_segment(path_text):
    return any(part in ("", ".", "..") for part in path_text.split("/"))


def validate_repository_id(repository_id):
    """Accept only logical repository slugs or non-local remote URIs; refuse local paths."""
    if not isinstance(repository_id, str) or not repository_id:
        raise QAError("repository_id must be a non-empty string", code="missing_context")
    if (
        repository_id.strip() != repository_id
        or "\\" in repository_id
        or "\x00" in repository_id
        or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in repository_id)
    ):
        raise QAError(
            f"repository_id is not a valid portable identifier: {repository_id!r}",
            code="non_portable_repository_id",
        )
    lower = repository_id.lower()
    if (
        lower.startswith("file:")
        or repository_id.startswith(("/", "~", "./", "../"))
        or repository_id in (".", "..")
        or _WINDOWS_DRIVE_RE.match(repository_id)
    ):
        raise QAError(
            f"repository_id must not be a local filesystem path: {repository_id!r}",
            code="non_portable_repository_id",
        )

    if _REMOTE_URI_RE.fullmatch(repository_id):
        parsed = urlsplit(repository_id)
        host = (parsed.hostname or "").lower()
        if not host or host in _DISALLOWED_LOCAL_HOSTS:
            raise QAError(
                f"repository_id must not target a loopback/local host: {repository_id!r}",
                code="non_portable_repository_id",
            )
        if _has_dot_segment(parsed.path.lstrip("/")):
            raise QAError(
                f"repository_id path contains invalid segment: {repository_id!r}",
                code="non_portable_repository_id",
            )
        return repository_id

    if _SCP_REMOTE_RE.fullmatch(repository_id):
        host_part, path_part = repository_id.split(":", 1)
        host = host_part.split("@", 1)[1].lower()
        if not host or host in _DISALLOWED_LOCAL_HOSTS or _has_dot_segment(path_part):
            raise QAError(
                f"repository_id is not a portable remote URI: {repository_id!r}",
                code="non_portable_repository_id",
            )
        return repository_id

    if _LOGICAL_SLUG_RE.fullmatch(repository_id) and not _has_dot_segment(repository_id):
        return repository_id

    raise QAError(
        f"repository_id must be a logical repo slug or remote URI: {repository_id!r}",
        code="non_portable_repository_id",
    )


def compute_workspace_digest(workspace_identity):
    """Hash a workspace path or identity into a 64-hex digest for ExecutionBinding."""
    if not isinstance(workspace_identity, str) or not workspace_identity:
        raise QAError("workspace identity must be a non-empty string", code="missing_context")
    canonical = os.path.realpath(workspace_identity) if os.path.isabs(workspace_identity) else workspace_identity
    return sha256_bytes(canonical.encode("utf-8"))


def compute_portable_identity_sha256(source_subject_sha256, verification_contract_sha256):
    """Compute portable_identity_sha256 from source and verification contract digests."""
    _require_sha256(source_subject_sha256, "source_subject_sha256")
    _require_sha256(verification_contract_sha256, "verification_contract_sha256")
    return sha256_bytes(
        canonical_json_bytes(
            {
                "source_subject_sha256": source_subject_sha256,
                "verification_contract_sha256": verification_contract_sha256,
            }
        )
    )


def _validate_required_roles(required_roles, *, require_sorted=True):
    if not isinstance(required_roles, (list, tuple)) or not required_roles:
        raise QAError("required_roles must be a non-empty list", code="missing_context")
    for role in required_roles:
        if not isinstance(role, str) or role not in _PORTABLE_ROLE_SET:
            raise QAError(
                f"invalid role in required_roles: {role!r}",
                code="invalid_verification_contract",
            )
    if len(set(required_roles)) != len(required_roles):
        raise QAError("required_roles must not contain duplicates", code="invalid_verification_contract")
    sorted_roles = sorted(required_roles)
    if require_sorted and list(required_roles) != sorted_roles:
        raise QAError("required_roles must be sorted ascending", code="invalid_verification_contract")
    return sorted_roles


def build_source_subject(
    *,
    repository_id,
    base_commit,
    merge_base_commit,
    commit,
    tree,
    diff_sha256,
    dirty=False,
    untracked_sha256=None,
):
    """Construct and validate a closed sensei.source-subject/2.0 object."""
    if dirty is not False:
        raise QAError("SourceSubject requires dirty=false", code="dirty_source_subject")
    if untracked_sha256 is None:
        untracked_sha256 = normalized_sha([])
    subject = {
        "schema": SOURCE_SUBJECT_SCHEMA,
        "repository_id": validate_repository_id(repository_id),
        "base_commit": _require_oid(base_commit, "base_commit"),
        "merge_base_commit": _require_oid(merge_base_commit, "merge_base_commit"),
        "commit": _require_oid(commit, "commit"),
        "tree": _require_oid(tree, "tree"),
        "diff_sha256": _require_sha256(diff_sha256, "diff_sha256"),
        "dirty": False,
        "untracked_sha256": _require_sha256(untracked_sha256, "untracked_sha256"),
    }
    return validate_source_subject(subject)


def validate_source_subject(obj):
    """Validate a closed sensei.source-subject/2.0 object."""
    _require_exact_keys(obj, _SOURCE_SUBJECT_KEYS, "source_subject", code="invalid_source_subject")
    if obj["schema"] != SOURCE_SUBJECT_SCHEMA:
        raise QAError(
            f"unsupported source_subject schema: {obj['schema']!r}",
            code="invalid_source_subject",
        )
    validate_repository_id(obj["repository_id"])
    _require_oid(obj["base_commit"], "base_commit")
    _require_oid(obj["merge_base_commit"], "merge_base_commit")
    _require_oid(obj["commit"], "commit")
    _require_oid(obj["tree"], "tree")
    _require_sha256(obj["diff_sha256"], "diff_sha256")
    if obj["dirty"] is not False:
        raise QAError("source_subject.dirty must be boolean false", code="dirty_source_subject")
    _require_sha256(obj["untracked_sha256"], "untracked_sha256")
    return obj


def build_verification_contract(
    *,
    policy_sha256,
    suite_id,
    oracle_sha256,
    fixture_sha256,
    required_roles,
):
    """Construct and validate a closed sensei.verification-contract/2.0 object."""
    roles = _validate_required_roles(required_roles, require_sorted=False)
    contract = {
        "schema": VERIFICATION_CONTRACT_SCHEMA,
        "policy_sha256": _require_sha256(policy_sha256, "policy_sha256"),
        "suite_id": _require_nonempty_str(suite_id, "suite_id"),
        "oracle_sha256": _require_sha256(oracle_sha256, "oracle_sha256"),
        "fixture_sha256": _require_sha256(fixture_sha256, "fixture_sha256"),
        "required_roles": roles,
    }
    return validate_verification_contract(contract)


def validate_verification_contract(obj):
    """Validate a closed sensei.verification-contract/2.0 object."""
    _require_exact_keys(
        obj,
        _VERIFICATION_CONTRACT_KEYS,
        "verification_contract",
        code="invalid_verification_contract",
    )
    if obj["schema"] != VERIFICATION_CONTRACT_SCHEMA:
        raise QAError(
            f"unsupported verification_contract schema: {obj['schema']!r}",
            code="invalid_verification_contract",
        )
    _require_sha256(obj["policy_sha256"], "policy_sha256")
    _require_nonempty_str(obj["suite_id"], "suite_id")
    _require_sha256(obj["oracle_sha256"], "oracle_sha256")
    _require_sha256(obj["fixture_sha256"], "fixture_sha256")
    _validate_required_roles(obj["required_roles"], require_sorted=True)
    return obj


def build_execution_binding(
    *,
    component,
    execution_id,
    workspace_digest,
    environment_sha256,
    tool_version,
    generation_profile,
):
    """Construct and validate a closed sensei.execution-binding/2.0 object."""
    if not isinstance(component, str) or component not in _PORTABLE_ROLE_SET:
        raise QAError(
            f"execution_binding.component must be one of {list(PORTABLE_ROLES)}",
            code="invalid_execution_binding",
        )
    binding = {
        "schema": EXECUTION_BINDING_SCHEMA,
        "component": component,
        "execution_id": _require_nonempty_str(execution_id, "execution_id"),
        "workspace_digest": _require_sha256(workspace_digest, "workspace_digest"),
        "environment_sha256": _require_sha256(environment_sha256, "environment_sha256"),
        "tool_version": _require_nonempty_str(tool_version, "tool_version"),
        "generation_profile": _require_nonempty_str(generation_profile, "generation_profile"),
    }
    return validate_execution_binding(binding)


def validate_execution_binding(obj):
    """Validate a closed sensei.execution-binding/2.0 object."""
    _require_exact_keys(obj, _EXECUTION_BINDING_KEYS, "execution_binding", code="invalid_execution_binding")
    if obj["schema"] != EXECUTION_BINDING_SCHEMA:
        raise QAError(
            f"unsupported execution_binding schema: {obj['schema']!r}",
            code="invalid_execution_binding",
        )
    if not isinstance(obj["component"], str) or obj["component"] not in _PORTABLE_ROLE_SET:
        raise QAError(
            f"execution_binding.component must be one of {list(PORTABLE_ROLES)}",
            code="invalid_execution_binding",
        )
    _require_nonempty_str(obj["execution_id"], "execution_id")
    _require_sha256(obj["workspace_digest"], "workspace_digest")
    _require_sha256(obj["environment_sha256"], "environment_sha256")
    _require_nonempty_str(obj["tool_version"], "tool_version")
    _require_nonempty_str(obj["generation_profile"], "generation_profile")
    return obj


def build_candidate_v2(
    *,
    source_subject,
    verification_contract,
    execution_binding,
    v1_projection_sha256=None,
):
    """Build and validate a closed sensei.candidate/2.0 envelope."""
    src = validate_source_subject(source_subject)
    ver = validate_verification_contract(verification_contract)
    exe = validate_execution_binding(execution_binding)
    if v1_projection_sha256 is not None:
        _require_sha256(v1_projection_sha256, "v1_projection_sha256")

    source_sha = sha256_bytes(canonical_json_bytes(src))
    contract_sha = sha256_bytes(canonical_json_bytes(ver))
    portable_sha = compute_portable_identity_sha256(source_sha, contract_sha)
    binding_sha = sha256_bytes(canonical_json_bytes(exe))

    envelope = {
        "schema": CANDIDATE_V2_SCHEMA,
        "source_subject": src,
        "source_subject_sha256": source_sha,
        "verification_contract": ver,
        "verification_contract_sha256": contract_sha,
        "portable_identity_sha256": portable_sha,
        "execution_binding": exe,
        "execution_binding_sha256": binding_sha,
        "v1_projection_sha256": v1_projection_sha256,
    }
    return validate_candidate_v2(envelope)


def validate_candidate_v2(
    obj,
    *,
    expected_source_subject_sha256=None,
    expected_verification_contract_sha256=None,
    expected_portable_identity_sha256=None,
    expected_oracle_sha256=None,
    expected_suite_id=None,
    expected_policy_sha256=None,
    expected_fixture_sha256=None,
    expected_component=None,
    expected_v1_projection_sha256=None,
):
    """Validate structure, digests, and optional identity pins of a sensei.candidate/2.0 envelope."""
    _require_exact_keys(obj, _CANDIDATE_V2_KEYS, "candidate_v2", code="invalid_candidate_v2")
    if obj["schema"] != CANDIDATE_V2_SCHEMA:
        raise QAError(f"unsupported candidate schema: {obj['schema']!r}", code="invalid_candidate_v2")

    src = validate_source_subject(obj["source_subject"])
    ver = validate_verification_contract(obj["verification_contract"])
    exe = validate_execution_binding(obj["execution_binding"])

    v1_proj = obj["v1_projection_sha256"]
    if v1_proj is not None:
        _require_sha256(v1_proj, "v1_projection_sha256")

    source_sha = _require_sha256(obj["source_subject_sha256"], "source_subject_sha256")
    contract_sha = _require_sha256(obj["verification_contract_sha256"], "verification_contract_sha256")
    portable_sha = _require_sha256(obj["portable_identity_sha256"], "portable_identity_sha256")
    binding_sha = _require_sha256(obj["execution_binding_sha256"], "execution_binding_sha256")

    # Verify canonical JSON recomputation matches canon_no_lf invariant.
    computed_source_sha = sha256_bytes(canonical_json_bytes(src))
    if source_sha != computed_source_sha or sha256_bytes(canon_no_lf(src)) != computed_source_sha:
        raise QAError("source_subject_sha256 mismatch", code="source_subject_mismatch")

    computed_contract_sha = sha256_bytes(canonical_json_bytes(ver))
    if contract_sha != computed_contract_sha:
        raise QAError("verification_contract_sha256 mismatch", code="verification_contract_mismatch")

    computed_portable_sha = compute_portable_identity_sha256(computed_source_sha, computed_contract_sha)
    if portable_sha != computed_portable_sha:
        raise QAError("portable_identity_sha256 mismatch", code="portable_identity_mismatch")

    computed_binding_sha = sha256_bytes(canonical_json_bytes(exe))
    if binding_sha != computed_binding_sha:
        raise QAError("execution_binding_sha256 mismatch", code="execution_binding_mismatch")

    if expected_source_subject_sha256 is not None and source_sha != expected_source_subject_sha256:
        raise QAError("source_subject_sha256 does not match expected pin", code="source_subject_mismatch")
    if (
        expected_verification_contract_sha256 is not None
        and contract_sha != expected_verification_contract_sha256
    ):
        raise QAError(
            "verification_contract_sha256 does not match expected pin",
            code="verification_contract_mismatch",
        )
    if expected_portable_identity_sha256 is not None and portable_sha != expected_portable_identity_sha256:
        raise QAError("portable_identity_sha256 does not match expected pin", code="portable_identity_mismatch")
    if expected_oracle_sha256 is not None and ver["oracle_sha256"] != expected_oracle_sha256:
        raise QAError("oracle_sha256 does not match expected pin", code="oracle_mismatch")
    if expected_suite_id is not None and ver["suite_id"] != expected_suite_id:
        raise QAError("suite_id does not match expected pin", code="verification_contract_mismatch")
    if expected_policy_sha256 is not None and ver["policy_sha256"] != expected_policy_sha256:
        raise QAError("policy_sha256 does not match expected pin", code="verification_contract_mismatch")
    if expected_fixture_sha256 is not None and ver["fixture_sha256"] != expected_fixture_sha256:
        raise QAError("fixture_sha256 does not match expected pin", code="verification_contract_mismatch")
    if expected_component is not None and exe["component"] != expected_component:
        raise QAError("execution_binding.component mismatch", code="execution_binding_mismatch")
    if expected_v1_projection_sha256 is not None and v1_proj != expected_v1_projection_sha256:
        raise QAError("v1_projection_sha256 mismatch", code="v1_projection_mismatch")

    return obj


def _run_git(repo, args):
    git_bin = shutil.which("git") or "/usr/bin/git"
    env = {key: os.environ[key] for key in ("HOME", "PATH") if key in os.environ}
    env.update(
        {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_TERMINAL_PROMPT": "0",
            "LC_ALL": "C",
        }
    )
    cmd = [
        git_bin,
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "protocol.ext.allow=never",
        "-C",
        repo,
        *args,
    ]
    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
            env=env,
        )
    except Exception as exc:
        raise QAError(f"git command failed: {exc}", code="git_error") from exc
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", "replace").strip()[:200]
        raise QAError(f"git command failed: {detail}", code="git_error")
    return proc.stdout


def build_source_subject_from_git(repo_path, *, repository_id, base_commit):
    """Inspect a clean Git checkout read-only and emit sensei.source-subject/2.0.

    Refuses dirty trees, untracked files, symlinks, gitlinks, and non-commit base OIDs.
    Never stores `repo_path` in the returned SourceSubject.
    """
    validate_repository_id(repository_id)
    _require_oid(base_commit, "base_commit")
    if not isinstance(repo_path, str) or not repo_path:
        raise QAError("repo_path must be a non-empty string", code="missing_context")

    repo = os.path.realpath(repo_path)
    if not os.path.isdir(repo):
        raise QAError("repository path is not a directory", code="invalid_repository")
    top = _run_git(repo, ["rev-parse", "--show-toplevel"]).decode("utf-8").strip()
    if os.path.realpath(top) != repo:
        raise QAError("repository path is not a Git top-level", code="invalid_repository")

    obj_type = _run_git(repo, ["--no-replace-objects", "cat-file", "-t", base_commit]).strip()
    if obj_type != b"commit":
        raise QAError("base_commit must identify an existing Git commit", code="invalid_oid")

    commit = _run_git(repo, ["rev-parse", "HEAD"]).decode("utf-8").strip()
    tree = _run_git(repo, ["rev-parse", f"{commit}^{{tree}}"]).decode("utf-8").strip()
    merge_base = _run_git(repo, ["merge-base", base_commit, commit]).decode("utf-8").strip()

    if _run_git(repo, ["ls-files", "--others", "--exclude-standard", "-z"]):
        raise QAError("repository has untracked files", code="dirty_source_subject")

    index_entries = _run_git(repo, ["ls-files", "--stage", "-z"]).split(b"\x00")
    tree_entries = _run_git(repo, ["ls-tree", "-r", "-z", "HEAD"]).split(b"\x00")
    tree_map = {}
    for entry in tree_entries:
        if entry:
            meta, raw_path = entry.split(b"\t", 1)
            mode, _kind, oid = meta.split()
            tree_map[raw_path] = (mode, oid)

    seen = set()
    for entry in index_entries:
        if not entry:
            continue
        meta, raw_path = entry.split(b"\t", 1)
        mode, oid, stage = meta.split()
        if stage != b"0" or tree_map.get(raw_path) != (mode, oid):
            raise QAError("repository index differs from HEAD", code="dirty_source_subject")
        if mode not in (b"100644", b"100755"):
            mode_label = mode.decode("ascii", "replace")
            raise QAError(
                f"unsupported Git entry mode {mode_label} (symlink, gitlink, or special entry)",
                code="unsafe_checkout_entry",
            )
        rel = os.fsdecode(raw_path)
        full = os.path.join(repo, rel)
        open_flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        try:
            fd = os.open(full, open_flags)
        except OSError as exc:
            raise QAError(f"not a regular file or symlink rejected: {rel}", code="unsafe_path") from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise QAError(f"not a regular file: {rel}", code="unsafe_path")
            if bool(st.st_mode & 0o111) != (mode == b"100755"):
                raise QAError("working tree file mode differs from HEAD", code="dirty_source_subject")
            blob_hasher = hashlib.sha1(b"blob " + str(st.st_size).encode("ascii") + b"\0")
            with os.fdopen(fd, "rb") as stream:
                fd = None
                while True:
                    chunk = stream.read(65536)
                    if not chunk:
                        break
                    blob_hasher.update(chunk)
        finally:
            if fd is not None:
                os.close(fd)
        if blob_hasher.hexdigest().encode("ascii") != oid:
            raise QAError("working tree bytes differ from HEAD", code="dirty_source_subject")
        seen.add(raw_path)

    if seen != set(tree_map):
        raise QAError("tracked files differ from HEAD", code="dirty_source_subject")

    diff_bytes = _run_git(
        repo,
        ["diff", "--no-ext-diff", "--no-textconv", "--binary", base_commit, commit, "--"],
    )
    return build_source_subject(
        repository_id=repository_id,
        base_commit=base_commit,
        merge_base_commit=merge_base,
        commit=commit,
        tree=tree,
        diff_sha256=sha256_bytes(diff_bytes),
        dirty=False,
        untracked_sha256=normalized_sha([]),
    )


def map_v1_candidate_to_v2(
    v1_candidate,
    *,
    repository_id,
    merge_base_commit,
    policy_sha256,
    suite_id,
    oracle_sha256,
    execution_id,
    tool_version,
    generation_profile,
    required_roles=("qa",),
    component="qa",
    environment_sha256=None,
    workspace_digest=None,
):
    """Map an immutable sensei.candidate/1.0 object to sensei.candidate/2.0 without mutation.

    Moves the local `repository` path out of SourceSubject (hashed into ExecutionBinding.workspace_digest)
    and moves `environment_sha256` into ExecutionBinding.
    """
    _require_exact_keys(v1_candidate, _V1_CANDIDATE_KEYS, "candidate_v1", code="invalid_v1_candidate")
    if v1_candidate["schema"] != "sensei.candidate/1.0":
        raise QAError("expected sensei.candidate/1.0 input", code="invalid_v1_candidate")
    if v1_candidate["dirty"] is not False:
        raise QAError("v1 candidate must have dirty=false", code="dirty_source_subject")
    repo_path = v1_candidate["repository"]
    if not isinstance(repo_path, str) or not repo_path.startswith("/"):
        raise QAError("v1 candidate.repository must be an absolute path", code="invalid_v1_candidate")

    v1_proj_sha = sha256_bytes(canonical_json_bytes(v1_candidate))
    eff_ws_digest = (
        _require_sha256(workspace_digest, "workspace_digest")
        if workspace_digest is not None
        else compute_workspace_digest(repo_path)
    )
    eff_env_sha = (
        _require_sha256(environment_sha256, "environment_sha256")
        if environment_sha256 is not None
        else _require_sha256(v1_candidate["environment_sha256"], "environment_sha256")
    )

    source_subject = build_source_subject(
        repository_id=repository_id,
        base_commit=v1_candidate["base_commit"],
        merge_base_commit=merge_base_commit,
        commit=v1_candidate["commit"],
        tree=v1_candidate["tree"],
        diff_sha256=v1_candidate["diff_sha256"],
        dirty=False,
        untracked_sha256=v1_candidate["untracked_sha256"],
    )
    verification_contract = build_verification_contract(
        policy_sha256=policy_sha256,
        suite_id=suite_id,
        oracle_sha256=oracle_sha256,
        fixture_sha256=v1_candidate["fixture_sha256"],
        required_roles=required_roles,
    )
    execution_binding = build_execution_binding(
        component=component,
        execution_id=execution_id,
        workspace_digest=eff_ws_digest,
        environment_sha256=eff_env_sha,
        tool_version=tool_version,
        generation_profile=generation_profile,
    )
    return build_candidate_v2(
        source_subject=source_subject,
        verification_contract=verification_contract,
        execution_binding=execution_binding,
        v1_projection_sha256=v1_proj_sha,
    )


def verify_portable_qa_bundle(
    bundle_dir,
    candidate_v2,
    *,
    expected_source_subject_sha256=None,
    expected_verification_contract_sha256=None,
    expected_portable_identity_sha256=None,
    expected_oracle_sha256=None,
    expected_suite_id=None,
    expected_policy_sha256=None,
    expected_fixture_sha256=None,
    expected_component="qa",
    expected_workspace_digest=None,
    expected_execution_id=None,
    expected_v1_projection_sha256=None,
    build_receipt=None,
    trusted_policy=None,
    expected_subject=None,
    require_verified_lineage=False,
    captures_dir=None,
):
    """Verify a v2 QA bundle offline against a portable sensei.candidate/2.0 envelope.

    Never opens historical checkout paths. `expected_component` defaults to `"qa"`
    for QA bundles. Refuses mismatched oracle, suite, fixture, environment_sha256
    (when recorded in the bundle), missing context, unverified evidence (when
    required), or tampered/incomplete bundles. Offline verification cannot inspect
    the producing workspace directly unless the caller pins `expected_workspace_digest`
    and/or `expected_execution_id`; the returned summary reports `binding_pinned`.
    """
    validated = validate_candidate_v2(
        candidate_v2,
        expected_source_subject_sha256=expected_source_subject_sha256,
        expected_verification_contract_sha256=expected_verification_contract_sha256,
        expected_portable_identity_sha256=expected_portable_identity_sha256,
        expected_oracle_sha256=expected_oracle_sha256,
        expected_suite_id=expected_suite_id,
        expected_policy_sha256=expected_policy_sha256,
        expected_fixture_sha256=expected_fixture_sha256,
        expected_component=expected_component,
        expected_v1_projection_sha256=expected_v1_projection_sha256,
    )
    receipt, plan, _manifest, plan_sha = evidence.verify_v2_bundle(bundle_dir)

    contract = validated["verification_contract"]
    plan_oracle = plan.get("oracle_sha256")
    receipt_oracle = receipt.get("oracle_sha256")
    if not isinstance(plan_oracle, str) or not S64.fullmatch(plan_oracle):
        raise QAError("bundle plan missing valid oracle_sha256", code="missing_context")
    if plan_oracle != contract["oracle_sha256"] or receipt_oracle != contract["oracle_sha256"]:
        raise QAError("bundle oracle_sha256 disagrees with verification_contract", code="oracle_mismatch")

    plan_suite = plan.get("suite")
    receipt_suite = receipt.get("suite")
    if (plan_suite and plan_suite != contract["suite_id"]) or (
        receipt_suite and receipt_suite != contract["suite_id"]
    ):
        raise QAError("bundle suite disagrees with verification_contract", code="verification_contract_mismatch")

    plan_fixture_sha = plan.get("fixture_sha256")
    if plan_fixture_sha is not None and plan_fixture_sha != contract["fixture_sha256"]:
        raise QAError("bundle fixture_sha256 disagrees with verification_contract", code="verification_contract_mismatch")
    if isinstance(plan.get("fixture_digests"), dict) and plan["fixture_digests"]:
        if normalized_sha(plan["fixture_digests"]) != contract["fixture_sha256"]:
            raise QAError(
                "bundle fixture_digests digest disagrees with verification_contract",
                code="verification_contract_mismatch",
            )

    binding = validated["execution_binding"]
    if expected_workspace_digest is not None:
        _require_sha256(expected_workspace_digest, "expected_workspace_digest")
        if binding["workspace_digest"] != expected_workspace_digest:
            raise QAError(
                "execution_binding.workspace_digest does not match expected pin",
                code="execution_binding_mismatch",
            )
    if expected_execution_id is not None and binding["execution_id"] != expected_execution_id:
        raise QAError(
            "execution_binding.execution_id does not match expected pin",
            code="execution_binding_mismatch",
        )
    for label, source_obj in (("receipt", receipt), ("plan", plan)):
        recorded_env = source_obj.get("environment_sha256")
        if recorded_env is not None and recorded_env != binding["environment_sha256"]:
            raise QAError(
                f"bundle {label} environment_sha256 disagrees with execution_binding",
                code="execution_binding_mismatch",
            )

    receipt_captures = receipt.get("declared_captures")
    plan_captures = plan.get("declared_captures")
    if plan_captures is None:
        plan_captures = plan.get("captures")
    declared_captures = (
        receipt_captures
        if receipt_captures
        else (plan_captures if isinstance(plan_captures, list) else receipt_captures)
    )
    capture_status, capture_notices = evidence.inspect_captures(captures_dir, declared_captures)
    if capture_status == "tampered":
        raise QAError(
            f"captures tampered: {capture_notices}",
            code="unverified_evidence",
            details={"capture_notices": capture_notices},
        )
    has_required_captures = isinstance(declared_captures, list) and any(
        isinstance(entry, dict) and not entry.get("optional", False)
        for entry in declared_captures
    )
    if require_verified_lineage and capture_status == "absent" and has_required_captures:
        raise QAError(
            f"required captures absent: {capture_notices}",
            code="unverified_evidence",
            details={"capture_notices": capture_notices},
        )

    observed_artifact = receipt.get("artifact") if isinstance(receipt.get("artifact"), dict) else {}
    prov = provenance.evaluate_provenance(
        observed_artifact,
        build_receipt,
        trusted_policy,
        expected_subject=expected_subject,
        expected_stage=receipt.get("stage"),
        expected_operation=receipt.get("operation_id"),
    )
    if require_verified_lineage and prov["lineage_status"] != "verified":
        raise QAError(
            f"evidence lineage is not verified ({prov['lineage_status']}:{prov['lineage_reason']})",
            code="unverified_evidence",
            details={"provenance": prov},
        )

    return {
        "schema": CANDIDATE_V2_SCHEMA,
        "portable_identity_sha256": validated["portable_identity_sha256"],
        "source_subject_sha256": validated["source_subject_sha256"],
        "verification_contract_sha256": validated["verification_contract_sha256"],
        "execution_binding_sha256": validated["execution_binding_sha256"],
        "binding_pinned": (
            expected_workspace_digest is not None or expected_execution_id is not None
        ),
        "v1_projection_sha256": validated["v1_projection_sha256"],
        "plan_sha256": plan_sha,
        "verdict": receipt["verdict"],
        "cleanup_status": receipt["cleanup_status"],
        "capture_status": capture_status,
        "lineage_status": prov["lineage_status"],
        "lineage_verified": prov["lineage_verified"],
        "delivery_authorized": False,
        "publication": None,
        "fabricated_passes": 0,
    }


__all__ = [
    "CANDIDATE_V2_SCHEMA",
    "EXECUTION_BINDING_SCHEMA",
    "PORTABLE_ROLES",
    "SOURCE_SUBJECT_SCHEMA",
    "VERIFICATION_CONTRACT_SCHEMA",
    "build_candidate_v2",
    "build_execution_binding",
    "build_source_subject",
    "build_source_subject_from_git",
    "build_verification_contract",
    "canonical_json_bytes",
    "compute_portable_identity_sha256",
    "compute_workspace_digest",
    "map_v1_candidate_to_v2",
    "validate_candidate_v2",
    "validate_execution_binding",
    "validate_repository_id",
    "validate_source_subject",
    "validate_verification_contract",
    "verify_portable_qa_bundle",
]
