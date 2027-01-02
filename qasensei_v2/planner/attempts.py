"""Local planner attempt authority. Manifests and stage artifacts are projections."""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from functools import wraps
import os
from pathlib import Path
import stat
from uuid import uuid4

from ..common import (
    CAP, QAError, S64, canon, check_path_no_symlink, loads_strict, normalized_sha,
)
from .record_io import (
    checked_directory,
    pinned_directory,
    read_planner_record,
    read_record_in_dir,
    write_atomic,
    write_exclusive,
    writer_lock,
)

ATTEMPT_SCHEMA = "sensei.qa.planner-attempt/1.0"
RUN_SCHEMA = "sensei.qa.planner-run/1.0"
ATTEMPT_CAP = CAP + 16_384
RUN_FILE = "planner-run.json"


def reconciliation_required(stage_id, reason, *, attempt_id=None):
    return QAError(
        "Planner reconciliation required; no new model call was made for the "
        "unresolved stage. Inspect the original run before authorizing another attempt.",
        code="planner_reconciliation_required",
        details={"stage_id": stage_id, "attempt_id": attempt_id, "reason": reason},
    )


def _sync_run_ancestry(path, root):
    if os.name == "nt":
        # record_io flushes the file and performs a write-through publication.
        return
    if not root.name or not path.is_relative_to(root) or ".." in path.parts:
        raise QAError("Invalid planner sync path.", code="unsafe_path")
    # Pin the chain from the run's parent down. A rename during the
    # bottom-up sync must never redirect a later fsync to a different run.
    with ExitStack() as stack:
        directory = None
        current = root.parent
        chain = []
        writer = _admission.get()
        for part in (None, root.name, *path.relative_to(root).parts):
            if part is not None:
                current = current / part
            directory = os.open(current if part is None else part,
                                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            stack.callback(os.close, directory)
            identity = os.fstat(directory)
            if current == root and writer is not None and _owner_digest(root, identity) != writer.owner:
                raise reconciliation_required(None, "original_run_directory_unavailable")
            chain.append((current, directory, identity))
        for current, _, identity in chain:
            if not os.path.samestat(checked_directory(current), identity):
                raise QAError("Planner directory changed during sync.", code="unsafe_path")
        for current, fd, identity in reversed(chain):
            if not os.path.samestat(checked_directory(current), identity):
                raise QAError("Planner directory changed during sync.", code="unsafe_path")
            if current == root and writer is not None and _owner_digest(root, os.fstat(fd)) != writer.owner:
                raise reconciliation_required(None, "original_run_directory_unavailable")
            os.fsync(fd)
        for current, _, identity in chain:
            if not os.path.samestat(checked_directory(current), identity):
                raise QAError("Planner directory changed during sync.", code="unsafe_path")


@dataclass(frozen=True)
class _Admission:
    root: Path
    owner: str
    stages: os.stat_result | None


# Pin the writer for this invocation, including nested planner calls. A marker
# found later at the same pathname cannot grant a different writer permission.
_admission = ContextVar("planner_writer_admission", default=None)
_pending_admitted = ContextVar("planner_pending_admitted", default=None)


@contextmanager
def _writer(root, owner):
    expected_admitted = _pending_admitted.get()

    def admit(locked):
        # Verify the opened directory against the exact pre-resolve stat
        # before even creating its lock file.
        if ((expected_admitted is not None and not os.path.samestat(expected_admitted, locked))
                or _owner_digest(root, locked) != owner):
            raise reconciliation_required(None, "original_run_directory_unavailable")

    with writer_lock(root, admit=admit):
        try:
            stages = (root / "stages").lstat()
        except FileNotFoundError:
            stages = None  # A run interrupted before its first intent is recoverable.
        token = _admission.set(_Admission(root, owner, stages))
        try:
            yield
        finally:
            _admission.reset(token)


def _owner_digest(root, file_id=None):
    if file_id is None:
        file_id = checked_directory(root)
    return normalized_sha({"path": str(root), "device": file_id.st_dev, "inode": file_id.st_ino})


def read_run(root, operation_id):
    writer = _admission.get()
    if writer is not None and root == writer.root and writer.stages is not None:
        # Do not reinterpret a vanished journal as a first, pre-send resume.
        try:
            current = (root / "stages").lstat()
        except FileNotFoundError as exc:
            raise reconciliation_required(None, "resume_directory_disappeared") from exc
        if not os.path.samestat(writer.stages, current):
            raise reconciliation_required(None, "resume_directory_disappeared")
    path = root / RUN_FILE
    if not os.path.lexists(path):
        return None
    record = loads_strict(read_planner_record(path, root=root))
    if (not isinstance(record, dict) or set(record) != {"schema", "operation_id", "owner_sha256", "mode"}
            or record["schema"] != RUN_SCHEMA or record["operation_id"] != operation_id
            or record["mode"] not in ("native_writer", "projection")
            or not isinstance(record["owner_sha256"], str) or not S64.fullmatch(record["owner_sha256"])):
        raise reconciliation_required(None, "run_operation_mismatch")
    return record


def is_native_run(root, operation_id):
    record = read_run(root, operation_id)
    return record is not None and record["mode"] == "native_writer"


def planner_writer(fn):
    """Fence writers across intent admission, execution and projection."""
    @wraps(fn)
    def wrapped(**kwargs):
        out_dir = kwargs.get("out_dir")
        if out_dir is None:
            return fn(**kwargs)
        root = Path(out_dir)
        stage_dir = kwargs.get("stage_dir")
        separate_source = stage_dir is not None and Path(stage_dir).resolve() != root.resolve()
        if stage_dir is not None and not kwargs.get("resume"):
            raise QAError("stage_dir is only used with resume.", code="invalid_arguments")
        if kwargs.get("resume") and not separate_source and not root.is_dir():
            raise reconciliation_required(None, "missing_original_run_directory")
        operation_id = kwargs["operation_id"]
        if not isinstance(operation_id, str) or not operation_id.strip():
            raise QAError("operation_id must be nonempty.", code="invalid_arguments")
        if len(canon({"operation_id": operation_id})) > CAP - 256:
            raise QAError("Planner operation identity exceeds the envelope limit.", code="invalid_arguments")
        try:
            root.mkdir(mode=0o700, parents=bool(kwargs.get("resume")), exist_ok=False)
            new_root = True
        except FileExistsError:
            new_root = False
            if not kwargs.get("resume"):
                raise QAError("Planner output directory already exists.", code="output_exists") from None
        # Capture the leaf before resolving any parent aliases. The lock must
        # land in this same directory, even when the path still looks valid.
        try:
            admitted = checked_directory(root)
            root = root.absolute()
            root = root.parent.resolve() / root.name
            owner = _owner_digest(root, admitted)
        except (FileNotFoundError, NotADirectoryError) as exc:
            raise reconciliation_required(None, "original_run_directory_unavailable") from exc
        admitted_token = _pending_admitted.set(admitted)
        try:
            with _writer(root, owner):
                _pending_admitted.reset(admitted_token)
                admitted_token = None
                record = read_run(root, operation_id)
                if record and (record["owner_sha256"] != owner
                               or (record["mode"] == "projection" and not separate_source)):
                    raise reconciliation_required(None, "planner_copy_is_not_original_writer")
                if new_root:
                    run = {"schema": RUN_SCHEMA, "operation_id": operation_id, "owner_sha256": owner,
                           "mode": "projection" if separate_source else "native_writer"}
                    write_exclusive(str(root / RUN_FILE), canon(run), root=root)
                    _sync_run_ancestry(root, root)
                kwargs["out_dir"] = root
                return fn(**kwargs)
        finally:
            if admitted_token is not None:
                _pending_admitted.reset(admitted_token)
    return wrapped


def _attempt_dir(root, stage_id):
    check_path_no_symlink(str(root), f"stages/{stage_id}/attempts")
    return root / "stages" / stage_id / "attempts"


def latest_attempt(root, stage_id):
    rel_dir = Path("stages") / stage_id / "attempts"
    # Validate lexical path components first; pinned_directory then holds every
    # directory in the chain open/pinned across enumeration, lstat, and read.
    _attempt_dir(root, stage_id)
    try:
        ctx = pinned_directory(root, rel_dir)
        with ctx as (directory, dir_fd):
            if directory is None:
                return None, None
            with os.scandir(dir_fd if dir_fd is not None else directory) as entries:
                names = sorted(
                    entry.name for entry in entries if not entry.name.startswith(".tmp-")
                )
            for number, name in enumerate(names, 1):
                info = os.lstat(name, dir_fd=dir_fd) if dir_fd is not None else (directory / name).lstat()
                # A publication interrupted between link and unlink can leave a
                # second name. Never trust or remove it on behalf of another writer.
                if name != f"{number:08}.json" or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise reconciliation_required(stage_id, "invalid_attempt_history")
            if not names:
                return None, None  # No exclusive intent was published, so no send could occur.
            name = names[-1]
            path = directory / name
            try:
                raw = read_record_in_dir(directory, dir_fd, name, limit=ATTEMPT_CAP)
            except (OSError, QAError) as exc:
                raise reconciliation_required(stage_id, "invalid_attempt_record") from exc
    except QAError as exc:
        if exc.code == "unsafe_path" and exc.args and exc.args[0] == "Invalid planner record path.":
            raise reconciliation_required(stage_id, "invalid_attempt_history") from exc
        raise
    try:
        record = loads_strict(raw)
        if not isinstance(record, dict):
            raise ValueError
        fields = {"schema", "binding", "attempt_id", "prior_projection", "status",
                  "artifact", "manifest", "replay_source", "record_sha256"}
        body = {k: v for k, v in record.items() if k != "record_sha256"}
        binding = record["binding"]
        prior = record["prior_projection"]
        if (
            set(record) - {"dispatch", "usage_record"} != fields or record["schema"] != ATTEMPT_SCHEMA
            or ("dispatch" in record and not _valid_dispatch(record["dispatch"]))
            or (("usage_record" in record) != ("dispatch" in record and record["status"] == "completed"))
            or ("usage_record" in record and not _valid_dispatch_outcome(record))
            or record["record_sha256"] != normalized_sha(body)
            or binding["stage_id"] != stage_id
            or not isinstance(record["attempt_id"], str) or not record["attempt_id"]
            or not isinstance(prior, dict) or set(prior) - {"artifact", "manifest", "flat"}
            or not all(isinstance(v, str) and S64.fullmatch(v) for v in prior.values())
            or record["status"] not in ("dispatch_intent", "completed")
            or (record["status"] == "dispatch_intent"
                and any(record[key] is not None for key in ("artifact", "manifest", "replay_source")))
        ):
            raise ValueError
    except (OSError, QAError, ValueError, TypeError, KeyError) as exc:
        raise reconciliation_required(stage_id, "invalid_attempt_record") from exc
    return path, record


def _artifact_identity(artifact):
    return {key: artifact[key] for key in ("operation_id", "attempt_id", "artifact_digest")}


def outcome_matches_attempt(record, artifact):
    if record["replay_source"] is not None:
        return record["replay_source"] == _artifact_identity(artifact)
    return (artifact["operation_id"] == record["binding"]["operation_id"]
            and artifact["attempt_id"] == record["attempt_id"])


def _valid_dispatch(value):
    return (isinstance(value, dict) and value.keys() == {"request_sha256", "route_sha256", "grant_sha256"}
            and all(isinstance(pin, str) and S64.fullmatch(pin) for pin in value.values()))


def _valid_dispatch_outcome(record):
    from .usage_receipts import usage_record

    stored = record["usage_record"]
    artifact = record["artifact"]
    route = artifact["route"]
    if not isinstance(stored, dict) or not isinstance(stored.get("units"), dict):
        return False
    outcome = stored.get("outcome")
    if (outcome not in ("acknowledged", "not_sent", "rejected")
            or route["calls"] != int(outcome != "not_sent")
            or record["dispatch"]["route_sha256"] != route["execution"]["profile_sha256"]):
        return False
    units = stored["units"]
    expected = usage_record(
        subject=artifact["subject"], operation=artifact["operation_id"], stage=artifact["stage"],
        attempt=artifact["attempt_id"], request=artifact["request_id"],
        route={"provider": route["provider"], "model": route["requested_model"]},
        usage={**units, "unit_basis": "estimated" if stored["unit_basis"] == "estimated" else "measured",
               "input_tokens": units.get("input"), "output_tokens": units.get("output"),
               "cached_input_tokens": units.get("cached_input"), "reasoning_tokens": units.get("reasoning")},
        outcome=outcome,
    )
    return stored == expected


class StageAttempt:
    """One writer's attempt, committed before its first provider dispatch."""

    def __init__(self, root, binding, *, latest_path=None, prior_projection=None, replay_source=None):
        self.root = root
        self.intent = {
            "schema": ATTEMPT_SCHEMA,
            "binding": binding,
            "attempt_id": f"att-{binding['stage_id']}-{uuid4().hex}",
            "prior_projection": prior_projection or {},
            "replay_source": _artifact_identity(replay_source) if replay_source is not None else None,
            "status": "dispatch_intent",
            "artifact": None,
            "manifest": None,
        }
        self.started = False
        self.completed = False
        self.usage_record = None
        self._require_original_run()
        directory = _attempt_dir(self.root, binding["stage_id"])
        number = int(latest_path.stem) + 1 if latest_path else 1
        self.path = directory / f"{number:08}.json"

    @property
    def attempt_id(self):
        return self.intent["attempt_id"]

    @staticmethod
    def _serialized(body):
        return canon({**body, "record_sha256": normalized_sha(body)})

    def _require_original_run(self):
        sid = self.intent["binding"]["stage_id"]
        writer = _admission.get()
        try:
            matches = (writer is not None and self.root == writer.root
                       and _owner_digest(self.root) == writer.owner)
            if matches:
                marker = read_run(self.root, self.intent["binding"]["operation_id"])
                matches = (marker is not None and marker["mode"] == "native_writer"
                           and marker["owner_sha256"] == writer.owner)
        except QAError as exc:
            if exc.code not in {"symlink_rejected", "unsafe_path"}:
                raise
            hold = reconciliation_required(sid, "original_run_directory_unavailable", attempt_id=self.attempt_id)
            hold.details["path_error"] = exc.code
            raise hold from exc
        except (FileNotFoundError, NotADirectoryError):
            matches = False
        if not matches:
            raise reconciliation_required(sid, "original_run_directory_unavailable",
                                          attempt_id=self.attempt_id)

    def _write(self, body, *, replace):
        data = self._serialized(body)
        if len(data) > ATTEMPT_CAP:
            raise reconciliation_required(body["binding"]["stage_id"], "attempt_record_too_large",
                                          attempt_id=self.attempt_id)
        self._require_original_run()
        try:
            writer = write_atomic if replace else write_exclusive
            writer(str(self.path), data, root=self.root)
            _sync_run_ancestry(self.path.parent, self.root)
            from ..runtime_observer import record_runtime_event

            record_runtime_event(
                "external_write",
                boundary="qasensei_v2.planner.attempts.StageAttempt._write",
                operation_id=body["binding"].get("operation_id"),
                stage=body["binding"].get("stage_id"),
                target_path=self.path,
                details={"status": body.get("status"), "attempt_id": self.attempt_id},
            )
        except QAError as exc:
            if exc.code != "output_exists" or body["status"] != "dispatch_intent":
                raise
            # A matching intent still cannot prove that no request was sent.
            raise reconciliation_required(body["binding"]["stage_id"], "intent_write_conflict",
                                          attempt_id=self.attempt_id) from exc
        except FileNotFoundError as exc:
            raise reconciliation_required(body["binding"]["stage_id"], "original_run_directory_unavailable",
                                          attempt_id=self.attempt_id) from exc

    def bind_dispatch(self, dispatch):
        if self.started or "dispatch" in self.intent or not _valid_dispatch(dispatch):
            raise reconciliation_required(self.intent["binding"]["stage_id"], "grant_already_consumed",
                                          attempt_id=self.attempt_id)
        self.intent["dispatch"] = dispatch
        self.before_send()

    def before_send(self):
        if not self.started:
            self._write(self.intent, replace=False)
            self.started = True
        self._require_original_run()

    def complete(self, artifact, manifest):
        self._require_original_run()
        if not outcome_matches_attempt(self.intent, artifact):
            raise reconciliation_required(self.intent["binding"]["stage_id"],
                                          "returned_outcome_binding_mismatch",
                                          attempt_id=self.attempt_id)
        completed = {**self.intent, "status": "completed", "artifact": artifact, "manifest": manifest}
        if "dispatch" in self.intent:
            if self.usage_record is None:
                raise reconciliation_required(self.intent["binding"]["stage_id"], "missing_dispatch_outcome",
                                              attempt_id=self.attempt_id)
            completed["usage_record"] = self.usage_record
            if not _valid_dispatch_outcome(completed):
                raise reconciliation_required(self.intent["binding"]["stage_id"], "invalid_dispatch_outcome",
                                              attempt_id=self.attempt_id)
        try:
            existing = read_planner_record(self.path, root=self.root, limit=ATTEMPT_CAP)
        except FileNotFoundError:
            # Local no-send outcomes (including explicit prior reuse) can be
            # committed without ever manufacturing a dispatch intent.
            if (self.started or self.completed
                    or (self.intent["replay_source"] is None and artifact["route"]["calls"])):
                raise reconciliation_required(self.intent["binding"]["stage_id"], "dispatch_intent_missing",
                                              attempt_id=self.attempt_id) from None
            self._write(completed, replace=False)
            self.completed = True
            return
        except (OSError, QAError) as exc:
            raise reconciliation_required(self.intent["binding"]["stage_id"], "invalid_attempt_record",
                                          attempt_id=self.attempt_id) from exc
        if existing == self._serialized(completed):
            _sync_run_ancestry(self.path.parent, self.root)
            self.completed = True
        elif existing == self._serialized(self.intent) and self.intent["replay_source"] is None:
            self._write(completed, replace=True)
            self.completed = True
        else:
            raise reconciliation_required(self.intent["binding"]["stage_id"], "attempt_completion_conflict",
                                          attempt_id=self.attempt_id)
