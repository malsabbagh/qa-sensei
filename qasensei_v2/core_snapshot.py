"""Read-only admission of an explicitly supplied knowledge snapshot."""

from contextlib import ExitStack
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess

from .common import CAP, QAError, S64, loads_strict, sha256_bytes

SCHEMA = "sensei.knowledge/1"
_MANIFEST = set("schema producer extractor scope_digest policy_digest repositories coverage redaction omissions facts digest".split())
_GRANT = set("producer extractor scope_digest policy_digest repositories paths snapshot_digest".split())
_FACT = set("id repo path blob start end kind subject target origin confidence evidence_digest".split())
_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_OID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
_COMPONENT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,127}")
_SYMBOL = re.compile(r"[A-Za-z_][A-Za-z0-9_.]{0,127}")
_OBSERVED = {"symbol", "call", "import", "test"}
_MAX_FACTS = 2048
_MAX_SOURCE_BYTES = 32 * CAP


class _Refusal(Exception):
    def __init__(self, status, reason):
        self.status = status
        self.reason = reason


@dataclass(frozen=True)
class SnapshotAdmission:
    """Local decision plus authorized facts for QA planning."""

    status: str
    reason: str
    digest: str | None = None
    policy_digest: str | None = None
    repositories: tuple = ()
    observed: tuple = ()
    omissions: int = 0
    scope_digest: str | None = None
    grant_digest: str | None = None

    def summary(self):
        result = {"status": self.status, "reason": self.reason}
        if self.digest is not None:
            result.update(snapshot_digest=self.digest, observed_fact_count=len(self.observed),
                          omissions=self.omissions)
        return result


def _require(valid, reason, status="invalid"):
    if not valid:
        raise _Refusal(status, reason)


def _fields(value, keys):
    return isinstance(value, dict) and value.keys() == keys


def _matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _bounded_int(value, minimum, maximum):
    return type(value) is int and minimum <= value <= maximum


def _relative(path):
    return isinstance(path, str) and len(path) <= 512 and all(
        _matches(_COMPONENT, part) for part in path.split("/")
    )


def _wire_digest(document):
    raw = json.dumps(document, sort_keys=True, ensure_ascii=True,
                     separators=(",", ":"), allow_nan=False).encode("ascii")
    return sha256_bytes(raw)


def _digest_without(document, key):
    return _wire_digest({name: value for name, value in document.items() if name != key})


def _pins(rows):
    _require(isinstance(rows, list) and 1 <= len(rows) <= 16, "repository_vector")
    for row in rows:
        _require(_fields(row, {"id", "commit", "tree"}) and _matches(_ID, row["id"])
                 and _matches(_OID, row["commit"]) and _matches(_OID, row["tree"])
                 and len(row["commit"]) == len(row["tree"]), "repository_vector")
    ids = [row["id"] for row in rows]
    _require(ids == sorted(set(ids)), "repository_vector")
    return dict(zip(ids, rows, strict=True))


def _trust_fields(doc):
    _require(all(_matches(_ID, doc[k]) for k in ("producer", "extractor"))
             and all(_matches(S64, doc[k]) for k in ("scope_digest", "policy_digest")),
             "trust_fields")


def _grant_paths(grant, pins):
    paths = grant["paths"]
    _require(_fields(paths, pins.keys()), "grant_paths")
    _require(all(isinstance(values, list) and len(values) <= _MAX_FACTS
                 and all(_relative(path) for path in values) and len(set(values)) == len(values)
                 for values in paths.values()), "grant_paths")
    return {repo: frozenset(values) for repo, values in paths.items()}


def _validate_fact(fact, pins, paths):
    _require(_fields(fact, _FACT), "fact_fields")
    repo, path = fact["repo"], fact["path"]
    _require(_matches(_ID, repo) and _relative(path), "fact_location")
    _require(repo in paths and path in paths[repo], "outside_grant", "denied")
    _require(_matches(_OID, fact["blob"]) and len(fact["blob"]) == len(pins[repo]["commit"])
             and _matches(S64, fact["evidence_digest"]), "fact_evidence")
    _require(_bounded_int(fact["end"], 1, 10_000_000)
             and _bounded_int(fact["start"], 1, fact["end"]), "fact_span")
    _require(_matches(_SYMBOL, fact["subject"])
             and (fact["target"] == "" or _matches(_SYMBOL, fact["target"])), "fact_symbol")
    kind = fact["kind"]
    _require(isinstance(kind, str) and kind in _OBSERVED.union({"rule", "hint"}),
             "fact_kind", "incompatible")
    labels = {"rule": ("declared", "exact"), "hint": ("generated", "advisory")}
    _require((fact["origin"], fact["confidence"]) == labels.get(kind, ("observed", "exact")),
             "fact_origin")
    _require(_matches(S64, fact["id"]) and fact["id"] == _digest_without(fact, "id"), "fact_digest")


def _git(root, *args):
    # Restrict Git to local object reads, including in partial clones. Ignore
    # inherited overrides that can redirect the checkout or enable tracing.
    env = {key: os.environ[key] for key in ("PATH",) if key in os.environ}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_OPTIONAL_LOCKS="0",
               GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="", GIT_TERMINAL_PROMPT="0", LC_ALL="C")
    process = subprocess.run(
        ["git", "--no-replace-objects", "-C", root, *args], env=env, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10, check=False,
    )
    _require(process.returncode == 0, "source_unavailable", "incomplete")
    return process.stdout


def _check_pin(root, pin):
    top = os.fsdecode(_git(root, "rev-parse", "--show-toplevel").removesuffix(b"\n"))
    _require(Path(top) == root, "source_root_mismatch", "stale")
    actual = _git(root, "rev-parse", "--verify", "HEAD").strip()
    tree = _git(root, "rev-parse", "--verify", "HEAD^{tree}").strip()
    _require((actual, tree) == (pin["commit"].encode(), pin["tree"].encode()),
             "source_pin_mismatch", "stale")


def _read_source(root, path, remaining):
    # Open each component relative to a checked directory descriptor. A link
    # swapped into an allowed path cannot cause reads outside that checkout.
    with ExitStack() as stack:
        directory_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
        parent = os.open(root, directory_flags)
        stack.callback(os.close, parent)
        *parents, filename = path.split("/")
        for component in parents:
            parent = os.open(component, directory_flags, dir_fd=parent)
            stack.callback(os.close, parent)
        fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        stack.callback(os.close, fd)
        mode = os.fstat(fd).st_mode
        _require(stat.S_ISREG(mode), "source_type")
        stream = stack.enter_context(os.fdopen(fd, "rb", closefd=False))
        limit = min(CAP, remaining)
        data = stream.read(limit + 1)
        _require(len(data) <= limit, "source_read_limit", "incomplete")
        return data, b"100755" if mode & stat.S_IXUSR else b"100644"


def _check_sources(roots, pins, facts):
    _require(isinstance(roots, dict), "source_roots")
    _require(roots.keys() <= pins.keys(), "outside_grant", "denied")
    _require(roots.keys() == pins.keys(), "missing_repository", "incomplete")
    flags = ("O_NOFOLLOW", "O_DIRECTORY", "O_NONBLOCK")
    _require(all(getattr(os, flag, 0) for flag in flags) and os.open in getattr(os, "supports_dir_fd", ()),
             "source_platform_unsupported", "incompatible")
    files_by_repo = {repo: {} for repo in pins}
    for fact in facts:
        files_by_repo[fact["repo"]].setdefault(fact["path"], []).append(fact)

    checked = {}
    remaining = _MAX_SOURCE_BYTES
    for repo, pin in pins.items():
        root = Path(roots[repo]).resolve(strict=True)
        _require(root not in checked.values(), "ambiguous_source_roots", "stale")
        checked[repo] = root
        _check_pin(root, pin)
        paths = list(files_by_repo[repo])
        for start in range(0, len(paths), 64):
            batch = paths[start:start + 64]
            entries = {}
            tree = _git(root, "ls-tree", "-z", pin["tree"], "--", *batch)
            for record in tree.split(b"\x00")[:-1]:
                header, _, name = record.partition(b"\t")
                entries[name] = header.split(b" ")
            for path in batch:
                entry = entries.get(path.encode("ascii"), [])
                _require(len(entry) == 3 and entry[0] in (b"100644", b"100755")
                         and entry[1] == b"blob", "source_tree_entry", "stale")
                expected_mode, _, blob = entry
                raw, mode = _read_source(root, path, remaining)
                remaining -= len(raw)
                algorithm = "sha1" if len(blob) == 40 else "sha256"
                prefix = f"blob {len(raw)}\0".encode("ascii")
                actual_blob = hashlib.new(algorithm, prefix + raw).hexdigest().encode("ascii")
                _require(mode == expected_mode and actual_blob == blob, "source_bytes_changed", "stale")
                _require(b"\x00" not in raw, "source_type")
                raw.decode("utf-8")
                lines = raw.count(b"\n") + int(bool(raw) and not raw.endswith(b"\n"))
                evidence_digest = sha256_bytes(raw)
                for fact in files_by_repo[repo][path]:
                    _require(fact["blob"].encode() == blob and fact["evidence_digest"] == evidence_digest
                             and fact["end"] <= lines, "fact_evidence_mismatch", "stale")
    for repo, root in checked.items():
        _check_pin(root, pins[repo])


def admit_snapshot(raw: bytes, *, grant: dict, roots: dict) -> SnapshotAdmission:
    """Validate authorization and wire data before opening any repository."""
    try:
        _require(isinstance(raw, bytes) and len(raw) <= CAP, "snapshot_bytes")
        doc = loads_strict(raw)
        _require(isinstance(doc, dict), "snapshot_fields")
        _require(doc.get("schema") == SCHEMA, "snapshot_schema", "incompatible")
        _require(doc.keys() <= _MANIFEST, "snapshot_fields", "incompatible")
        _require(doc.keys() == _MANIFEST, "snapshot_fields")
        _require(_fields(grant, _GRANT), "grant_fields")
        _trust_fields(grant)
        _trust_fields(doc)
        expected_pins = _pins(grant["repositories"])
        pins = _pins(doc["repositories"])
        paths = _grant_paths(grant, expected_pins)
        _require(all(doc[k] == grant[k] for k in ("producer", "extractor", "scope_digest", "policy_digest")),
                 "grant_mismatch", "denied")
        _require(pins.keys() == expected_pins.keys(), "repository_scope", "denied")
        _require(pins == expected_pins, "repository_pin_mismatch", "stale")
        _require(_matches(S64, doc["digest"]) and _matches(S64, grant["snapshot_digest"]), "snapshot_digest")
        _require(doc["digest"] == _digest_without(doc, "digest"), "snapshot_digest")
        _require(doc["digest"] == grant["snapshot_digest"], "snapshot_pin_mismatch", "stale")

        facts = doc["facts"]
        _require(isinstance(facts, list) and len(facts) <= _MAX_FACTS, "fact_count")
        omissions, coverage = doc["omissions"], doc["coverage"]
        _require(doc["redaction"] == "passed", "redaction_required", "denied")
        _require(_bounded_int(omissions, 0, 1_000_000)
                 and ((coverage == "complete" and facts and omissions == 0)
                      or (coverage == "incomplete" and omissions > 0)), "coverage")
        for fact in facts:
            _validate_fact(fact, pins, paths)
        ids = [fact["id"] for fact in facts]
        _require(ids == sorted(set(ids)), "fact_order")
        _check_sources(roots, pins, facts)
        return SnapshotAdmission(
            "verified" if coverage == "complete" else "incomplete",
            "admitted" if coverage == "complete" else "declared_omissions",
            doc["digest"], doc["policy_digest"],
            tuple((row["id"], row["commit"], row["tree"]) for row in pins.values()),
            tuple(fact for fact in facts if fact["kind"] in _OBSERVED), omissions,
            doc["scope_digest"], _wire_digest(grant),
        )
    except _Refusal as exc:
        return SnapshotAdmission(exc.status, exc.reason)
    except (OSError, subprocess.SubprocessError):
        return SnapshotAdmission("incomplete", "source_unavailable")
    except (QAError, ValueError, TypeError, RecursionError):
        return SnapshotAdmission("invalid", "malformed_input")


def verify_snapshot(raw: bytes, *, grant: dict, roots: dict) -> dict:
    """Return a redacted result with no file, peer or source names."""
    return admit_snapshot(raw, grant=grant, roots=roots).summary()
