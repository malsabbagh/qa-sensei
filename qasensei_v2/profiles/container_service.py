"""QA-Sensei v2 `container-service/1` lifecycle, containment, and C-store profile."""
from copy import deepcopy
import http.client
import importlib.util
import json
import os
from pathlib import Path
import platform as _platform
import re
import shutil
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
from typing import Protocol, runtime_checkable
import urllib.error
import urllib.parse
import urllib.request
import uuid

from ..common import (
    MAX_CHECKS,
    QAError,
    S64,
    canon,
    canon_no_lf,
    counts_of,
    fp,
    loads_strict,
    normalized_sha,
    now_iso,
    read_regular,
    sanitize_bytes,
    sha256_bytes,
    valid_loopback_origin,
    write_atomic,
    write_exclusive,
)
from ..contracts import validate_v2
from ..lifecycle import (
    HANDLE_SCHEMA,
    LifecycleController,
    LifecycleError,
    verify_handle_contract,
    verify_replacement_transition,
)

PROFILE_ID = "container-service/1"
JOURNAL_SCHEMA = "sensei.qa.container-journal/1.0"
FIRST_QUALIFICATION_PLATFORM = "linux/amd64"

OWNER_LABEL_RUN_ID = "sensei.qa.run_id"
OWNER_LABEL_NONCE = "sensei.qa.owner_nonce"
OWNER_LABEL_ROLE = "sensei.qa.role"

DEFAULT_USER = "65534:65534"
DEFAULT_MEMORY = "512m"
DEFAULT_CPUS = "1"
DEFAULT_PIDS_LIMIT = "128"
DEFAULT_TMPFS = "/tmp:rw,noexec,nosuid,size=64m"
DEFAULT_APP_PORT = 8080
DEFAULT_DATASTORE_PORT = 8081

DEFAULT_BUDGETS = {
    "load_seconds": 60,
    "start_seconds": 30,
    "readiness_seconds": 30,
    "assertions_seconds": 60,
    "replacement_seconds": 60,
    "teardown_seconds": 30,
    "total_seconds": 300,
}

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_DIGEST_REF_RE = re.compile(r"^(?:.+@)?sha256:([0-9a-f]{64})$")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def http_error_302(self, req, fp, code, msg, headers):
        # Let the default HTTP error handler return the original response.
        return None

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())

PROFILE_SCHEMA_DEF = {
    "type": "object",
    "properties": {
        "profile_id": {"const": PROFILE_ID},
        "image_digest": {"type": "string", "maxLength": 64, "pattern": "^[0-9a-f]{64}$"},
        "platform": {"type": "string", "minLength": 1},
        "run_id": {"type": "string", "minLength": 1},
        "owner_nonce": {"type": "string", "minLength": 1},
        "journal_path": {"type": "string", "minLength": 1},
        "budgets": {
            "type": "object",
            "properties": {
                k: {"type": "integer", "minimum": 1} for k in DEFAULT_BUDGETS
            },
            "required": list(DEFAULT_BUDGETS),
            "additionalProperties": False,
        },
        "container_hardening": {
            "type": "object",
            "properties": {
                "user": {"type": "string", "minLength": 1},
                "cap_drop": {"type": "string", "minLength": 1},
                "no_new_privileges": {"type": "boolean"},
                "read_only": {"type": "boolean"},
                "tmpfs": {"type": "string", "minLength": 1},
                "cpus": {"type": "string", "minLength": 1},
                "memory": {"type": "string", "minLength": 1},
                "pids_limit": {"type": "string", "minLength": 1},
            },
            "required": [
                "user",
                "cap_drop",
                "no_new_privileges",
                "read_only",
                "tmpfs",
                "cpus",
                "memory",
                "pids_limit",
            ],
            "additionalProperties": False,
        },
    },
    "required": [
        "profile_id",
        "image_digest",
        "platform",
        "run_id",
        "owner_nonce",
        "journal_path",
        "budgets",
        "container_hardening",
    ],
    "additionalProperties": False,
}


def default_hardening():
    return {
        "user": DEFAULT_USER,
        "cap_drop": "ALL",
        "no_new_privileges": True,
        "read_only": True,
        "tmpfs": DEFAULT_TMPFS,
        "cpus": DEFAULT_CPUS,
        "memory": DEFAULT_MEMORY,
        "pids_limit": DEFAULT_PIDS_LIMIT,
    }


def detect_host_platform():
    sys_name = _platform.system().lower()
    machine = _platform.machine().lower()
    arch_map = {"x86_64": "amd64", "amd64": "amd64", "arm64": "arm64", "aarch64": "arm64"}
    return f"{sys_name}/{arch_map.get(machine, machine)}"


def _is_local_docker_host(host):
    return (
        isinstance(host, str)
        and host.startswith("unix:///")
        and len(host) > len("unix:///")
        and host == host.strip()
        and "\x00" not in host
    )


def _inspect_docker_context(docker_bin, *, env, timeout):
    docker_host = env.get("DOCKER_HOST")
    if docker_host and not _is_local_docker_host(docker_host):
        raise LifecycleError("Docker requires a local Unix socket", code="remote_daemon_refused")
    try:
        # With no context name, Docker inspects its effective local CLI configuration.
        proc = subprocess.run(
            [docker_bin, "context", "inspect", "--format", '[{{json .Name}},{{json .Endpoints.docker.Host}}]'],
            env=env, capture_output=True, text=True, timeout=timeout, check=False,
        )
    except FileNotFoundError as exc:
        raise LifecycleError("docker CLI not found", code="missing_engine") from exc
    except subprocess.TimeoutExpired as exc:
        raise LifecycleError("docker context inspection timed out", code="docker_timeout") from exc
    except (OSError, UnicodeError) as exc:
        raise LifecycleError("could not inspect the Docker context", code="docker_context_unavailable") from exc
    if proc.returncode != 0:
        raise LifecycleError("could not inspect the Docker context", code="docker_context_unavailable")
    try:
        binding = loads_strict(proc.stdout)
    except QAError as exc:
        raise LifecycleError("invalid Docker context response", code="docker_context_unavailable") from exc
    if not isinstance(binding, list) or len(binding) != 2 or not isinstance(binding[0], str) or not binding[0]:
        raise LifecycleError("invalid Docker context response", code="docker_context_unavailable")
    name, host = binding
    if not _is_local_docker_host(host):
        raise LifecycleError("Docker requires a local Unix socket", code="remote_daemon_refused")
    return name, host


def _build_profile_descriptor(*, inspect_context):
    missing = []
    docker_bin = shutil.which("docker")
    if docker_bin is None:
        missing.append("docker_cli_missing")
    docker_host = os.environ.get("DOCKER_HOST")
    if docker_host and not _is_local_docker_host(docker_host):
        missing.append("remote_docker_host_disallowed")
    elif docker_bin is not None and inspect_context:
        try:
            _inspect_docker_context(docker_bin, env=os.environ.copy(), timeout=2.0)
        except LifecycleError as exc:
            if exc.code == "remote_daemon_refused":
                missing.append("remote_docker_host_disallowed")
            else:
                missing.append("docker_context_unavailable")
    available = not missing
    host_plat = detect_host_platform()
    if host_plat != FIRST_QUALIFICATION_PLATFORM:
        missing.append(f"unqualified_platform:{host_plat}")
    descriptor = {
        "id": PROFILE_ID,
        "version": "1.0.0",
        "installed": True,
        "qualified": not missing,
        "available": available,
        "supported_operations": ["plan", "run", "replay", "export", "verify"],
        "missing_prerequisites": missing,
        "effects": [
            "container_lifecycle",
            "private_internal_network",
            "loopback_http",
            "persistent_volume",
            "journal_write",
            "bundle_write",
        ],
        "limits": {
            **DEFAULT_BUDGETS,
            "max_checks": MAX_CHECKS,
            "first_qualification_platform": FIRST_QUALIFICATION_PLATFORM,
            "memory": DEFAULT_MEMORY,
            "cpus": DEFAULT_CPUS,
            "pids_limit": int(DEFAULT_PIDS_LIMIT),
        },
        "platforms": [FIRST_QUALIFICATION_PLATFORM],
    }
    return validate_v2("profile-descriptor", descriptor)


def build_profile_descriptor():
    """Probe the effective Docker context without contacting its daemon."""
    return _build_profile_descriptor(inspect_context=True)


PROFILE_DESCRIPTOR = _build_profile_descriptor(inspect_context=False)


class AmbiguousCreateError(LifecycleError):
    """Raised when a create call may have succeeded remotely without an unambiguous reply."""


class BudgetExceededError(LifecycleError):
    """Raised when an operation exceeds its monotonic phase or total deadline."""


class InterruptionError(LifecycleError):
    """Raised by injected or external interruption during a lifecycle transition."""


def _runner_sha256():
    return sha256_bytes(Path(__file__).read_bytes())


def _extract_digest_hex(image_ref):
    if not isinstance(image_ref, str) or not image_ref:
        return None
    if _HEX64_RE.fullmatch(image_ref):
        return image_ref
    match = _DIGEST_REF_RE.fullmatch(image_ref)
    if match:
        return match.group(1)
    return None


def _require_digest_pinned(image_ref, field="image_ref"):
    digest = _extract_digest_hex(image_ref)
    if digest is None:
        raise LifecycleError(
            f"{field} must be digest-pinned (tag-only references rejected): {image_ref!r}",
            code="tag_only_rejected",
        )
    return digest


def _remaining(deadline_monotonic, phase_budget, *, phase, clock=time.monotonic):
    rem = float(deadline_monotonic) - float(clock())
    if rem <= 0:
        raise BudgetExceededError(
            f"monotonic deadline exceeded before {phase}",
            code="budget_exhausted",
            details={"phase": phase, "remaining_seconds": rem},
        )
    return min(rem, float(phase_budget))


def _check_loopback_url(url):
    parsed = urllib.parse.urlsplit(url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    if not valid_loopback_origin(origin):
        raise LifecycleError(
            f"non-loopback HTTP target refused: {origin!r}",
            code="non_loopback_exposure",
        )
    return origin


def _http_call(url, *, method="GET", payload=None, timeout=10.0):
    _check_loopback_url(url)
    data = None
    headers = {}
    if payload is not None:
        data = canon_no_lf(payload)
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with _NO_PROXY_OPENER.open(req, timeout=max(0.1, float(timeout))) as resp:
            raw = resp.read(65536)
            parsed_json = None
            try:
                parsed_json = loads_strict(raw)
            except QAError:
                parsed_json = None
            return {"status": resp.status, "body": raw, "json": parsed_json}
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read(65536)
        finally:
            exc.close()
        parsed_json = None
        try:
            parsed_json = loads_strict(raw)
        except QAError:
            parsed_json = None
        return {"status": exc.code, "body": raw, "json": parsed_json}
    except (urllib.error.URLError, http.client.HTTPException, OSError) as exc:
        return {"status": 503, "body": b"", "json": {"ok": False, "error": str(exc)}}


@runtime_checkable
class ContainerEngine(Protocol):
    """Engine abstraction implemented by DockerEngine, LocalSocketEngine, and FakeContainerEngine."""

    def preflight(self, *, platform, budget_seconds):
        ...

    def load_image(self, archive_path, expected_sha256, *, platform, budget_seconds):
        ...

    def create_network(self, name, labels, *, internal=True, budget_seconds):
        ...

    def create_volume(self, name, labels, *, budget_seconds):
        ...

    def create_container(
        self,
        name,
        role,
        image_ref,
        *,
        network,
        env,
        labels,
        mounts,
        publish_loopback_port,
        hardening,
        budget_seconds,
    ):
        ...

    def start_container(self, container_id, *, budget_seconds):
        ...

    def inspect_container(self, container_id, *, budget_seconds):
        ...

    def stop_container(self, container_id, *, budget_seconds):
        ...

    def remove_container(self, container_id, *, budget_seconds):
        ...

    def remove_volume(self, volume_id, *, budget_seconds):
        ...

    def remove_network(self, network_id, *, budget_seconds):
        ...

    def discover_by_labels(self, labels, *, budget_seconds):
        ...

    def probe_http(self, url, *, method="GET", payload=None, budget_seconds=10.0):
        ...

    def probe_outbound(self, container_id, *, budget_seconds):
        ...

    def probe_datastore_note(self, ds_container_id, note_id, *, budget_seconds):
        ...


class _LoopbackTcpProxy:
    """Pure-stdlib 127.0.0.1:0 TCP forwarder to a container on an --internal Docker network."""

    def __init__(self, target_ip, target_port):
        self.target_ip = str(target_ip)
        self.target_port = int(target_port)

        class _RelayHandler(socketserver.BaseRequestHandler):
            def handle(handler_self):
                try:
                    upstream = socket.create_connection((self.target_ip, self.target_port), timeout=5.0)
                except OSError:
                    return
                downstream = handler_self.request

                def _pump(src, dst):
                    try:
                        while True:
                            chunk = src.recv(65536)
                            if not chunk:
                                break
                            dst.sendall(chunk)
                    except OSError:
                        pass
                    finally:
                        try:
                            dst.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass

                t1 = threading.Thread(target=_pump, args=(downstream, upstream), daemon=True)
                t2 = threading.Thread(target=_pump, args=(upstream, downstream), daemon=True)
                t1.start()
                t2.start()
                t1.join()
                t2.join()
                try:
                    upstream.close()
                except OSError:
                    pass

        class _ThreadedLoopback(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self._server = _ThreadedLoopback(("127.0.0.1", 0), _RelayHandler)
        self.local_port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def close(self):
        try:
            self._server.shutdown()
            self._server.server_close()
        except OSError:
            pass
        if self._thread.is_alive():
            self._thread.join(timeout=2.0)


class DockerEngine:
    """Local-only Docker CLI wrapper enforcing containment, --pull=never, and no global prune."""

    def __init__(self, *, docker_bin="docker"):
        self.docker_bin = docker_bin
        self._daemon_binding = None
        self._daemon_binding_lock = threading.Lock()
        self._app_ports = {}
        self._loopback_proxies = {}

    def _bind_daemon(self, binding):
        with self._daemon_binding_lock:
            if self._daemon_binding is not None and self._daemon_binding != binding:
                raise LifecycleError("Docker context or endpoint changed", code="docker_context_changed")
            self._daemon_binding = binding

    def _run(self, args, *, timeout=30.0, allow_fail=False, allow_ambiguous=False):
        """Run a local Docker CLI command.

        Callers of create-like operations (create_network, create_volume,
        create_container) MUST pass allow_ambiguous=True so timeouts preserve
        durable-journal discovery recovery via AmbiguousCreateError.
        """
        timeout = max(1.0, float(timeout))
        deadline = time.monotonic() + timeout
        env = os.environ.copy()
        name, host = _inspect_docker_context(self.docker_bin, env=env, timeout=timeout)
        self._bind_daemon(normalized_sha([name, host]))
        # An explicit socket and a single environment snapshot keep context changes
        # between inspection and invocation from changing the daemon for a command.
        env.pop("DOCKER_CONTEXT", None)
        env.pop("DOCKER_HOST", None)
        cmd = [self.docker_bin, "--host", host, *args]
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise LifecycleError("docker context inspection exhausted the command budget", code="docker_timeout")
        try:
            proc = subprocess.run(
                cmd,
                env=env,
                capture_output=True,
                text=True,
                timeout=remaining,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            err_cls = AmbiguousCreateError if allow_ambiguous else LifecycleError
            raise err_cls(
                f"docker command timed out: {' '.join(args[:3])}",
                code="docker_timeout",
            ) from exc
        except FileNotFoundError as exc:
            raise LifecycleError("docker CLI not found", code="missing_engine") from exc
        if proc.returncode != 0 and not allow_fail:
            raise LifecycleError(
                f"docker command failed ({proc.returncode}): {proc.stderr.strip()[:400]}",
                code="docker_error",
            )
        return proc

    def preflight(self, *, platform, budget_seconds):
        try:
            proc = self._run(["info", "--format", "{{json .}}"], timeout=budget_seconds, allow_fail=True)
        except LifecycleError as exc:
            if exc.code != "missing_engine":
                raise
            return {"available": False, "engine": "docker", "platform": platform, "isolation_supported": False, "reason": "docker_cli_missing"}
        if proc.returncode != 0:
            return {"available": False, "engine": "docker", "platform": platform, "isolation_supported": False, "reason": proc.stderr.strip()[:200] or "docker_daemon_unreachable"}
        info = loads_strict(proc.stdout)
        os_name = str(info.get("OSType") or "").lower()
        arch = str(info.get("Architecture") or "").lower()
        arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(arch, arch)
        actual_platform = f"{os_name}/{arch}"
        isolation_ok = os_name == "linux" and bool(info.get("BridgeNfIptables", True) or info.get("SecurityOptions"))
        return {
            "available": True,
            "engine": "docker",
            "platform": actual_platform,
            "isolation_supported": isolation_ok,
            "reason": None if isolation_ok else "unsupported_isolation",
            "docker_context_sha256": self._daemon_binding,
        }

    def load_image(self, archive_path, expected_sha256, *, platform, budget_seconds):
        archive_sha, _size = fp(archive_path)
        if expected_sha256 and archive_sha != expected_sha256:
            raise LifecycleError(
                "container archive sha256 mismatch",
                code="archive_digest_mismatch",
                details={"expected": expected_sha256, "observed": archive_sha},
            )
        proc = self._run(["load", "-i", str(archive_path)], timeout=budget_seconds)
        image_ref = None
        for line in proc.stdout.splitlines():
            if line.startswith("Loaded image ID:"):
                image_ref = line[len("Loaded image ID:"):].strip()
            elif line.startswith("Loaded image:"):
                image_ref = line[len("Loaded image:"):].strip()
        if not image_ref:
            raise LifecycleError("docker load did not report an image", code="image_load_failed")
        insp = self._run(["image", "inspect", image_ref], timeout=budget_seconds)
        data = loads_strict(insp.stdout)[0]
        runtime_id = str(data.get("Id") or "")
        cfg_hex = _extract_digest_hex(runtime_id)
        repo_digests = data.get("RepoDigests") or []
        index_digest = repo_digests[0].split("@", 1)[1] if repo_digests and "@" in repo_digests[0] else None
        img_plat = f"{data.get('Os', '')}/{data.get('Architecture', '')}"
        if not repo_digests and not cfg_hex:
            raise LifecycleError("loaded image lacks digest identity", code="tag_only_rejected")
        return {
            "image_ref": repo_digests[0] if repo_digests else runtime_id,
            "archive_sha256": archive_sha,
            "index_digest": index_digest,
            "manifest_digest": index_digest,
            "config_digest": runtime_id,
            "runtime_image_id": runtime_id,
            "platform": img_plat,
            "tag_only": not bool(repo_digests or cfg_hex),
        }

    def create_network(self, name, labels, *, internal=True, budget_seconds):
        args = ["network", "create"]
        if internal:
            args.append("--internal")
        for key, val in sorted(labels.items()):
            args.extend(["--label", f"{key}={val}"])
        args.append(name)
        proc = self._run(args, timeout=budget_seconds, allow_ambiguous=True)
        return {"id": proc.stdout.strip(), "name": name, "internal": bool(internal), "labels": dict(labels)}

    def create_volume(self, name, labels, *, budget_seconds):
        args = ["volume", "create"]
        for key, val in sorted(labels.items()):
            args.extend(["--label", f"{key}={val}"])
        args.append(name)
        proc = self._run(args, timeout=budget_seconds, allow_ambiguous=True)
        return {"id": proc.stdout.strip(), "name": name, "labels": dict(labels)}

    def create_container(
        self,
        name,
        role,
        image_ref,
        *,
        network,
        env,
        labels,
        mounts,
        publish_loopback_port,
        hardening,
        budget_seconds,
    ):
        _require_digest_pinned(image_ref)
        args = [
            "create",
            "--pull=never",
            "--name",
            name,
            "--network",
            network,
            "--user",
            hardening["user"],
            "--cap-drop",
            hardening["cap_drop"],
            "--cpus",
            hardening["cpus"],
            "--memory",
            hardening["memory"],
            "--pids-limit",
            hardening["pids_limit"],
        ]
        if hardening.get("no_new_privileges"):
            args.extend(["--security-opt", "no-new-privileges"])
        if hardening.get("read_only"):
            args.append("--read-only")
        if hardening.get("tmpfs"):
            args.extend(["--tmpfs", hardening["tmpfs"]])
        if publish_loopback_port is not None:
            args.extend(["-p", f"127.0.0.1::{int(publish_loopback_port)}"])
        for key, val in sorted(labels.items()):
            args.extend(["--label", f"{key}={val}"])
        for key, val in sorted(env.items()):
            args.extend(["-e", f"{key}={val}"])
        for mount in mounts or []:
            args.extend(["-v", f"{mount['volume']}:{mount['target']}"])
        args.append(image_ref)
        proc = self._run(args, timeout=budget_seconds, allow_ambiguous=True)
        cid = proc.stdout.strip()
        if publish_loopback_port is not None and cid:
            self._app_ports[cid] = int(publish_loopback_port)
        return {"id": cid, "name": name, "role": role, "image_ref": image_ref}

    def start_container(self, container_id, *, budget_seconds):
        self._run(["start", container_id], timeout=budget_seconds)
        target_port = self._app_ports.get(container_id)
        if target_port is not None:
            insp = self._run(["inspect", container_id], timeout=budget_seconds, allow_fail=True)
            if insp.returncode == 0:
                data = loads_strict(insp.stdout)[0]
                net_settings = data.get("NetworkSettings") or {}
                has_published = any(bool(b) for b in (net_settings.get("Ports") or {}).values())
                if not has_published:
                    target_ip = None
                    for net_cfg in (net_settings.get("Networks") or {}).values():
                        ip = (net_cfg or {}).get("IPAddress") or ""
                        if ip:
                            target_ip = ip
                            break
                    if target_ip:
                        old_proxy = self._loopback_proxies.pop(container_id, None)
                        if old_proxy is not None:
                            old_proxy.close()
                        self._loopback_proxies[container_id] = _LoopbackTcpProxy(target_ip, target_port)

    def inspect_container(self, container_id, *, budget_seconds):
        proc = self._run(["inspect", container_id], timeout=budget_seconds)
        data = loads_strict(proc.stdout)[0]
        state = data.get("State") or {}
        config = data.get("Config") or {}
        host_cfg = data.get("HostConfig") or {}
        net_settings = data.get("NetworkSettings") or {}
        ports = {}
        for cport, bindings in (net_settings.get("Ports") or {}).items():
            if bindings:
                ports[cport] = [{"host_ip": b.get("HostIp", ""), "host_port": b.get("HostPort", "")} for b in bindings]
        if not ports and container_id in self._loopback_proxies:
            proxy = self._loopback_proxies[container_id]
            ports[f"{proxy.target_port}/tcp"] = [{"host_ip": "127.0.0.1", "host_port": str(proxy.local_port)}]
        img_proc = self._run(["image", "inspect", data.get("Image", "")], timeout=budget_seconds, allow_fail=True)
        img_platform = ""
        if img_proc.returncode == 0:
            idata = loads_strict(img_proc.stdout)[0]
            img_platform = f"{idata.get('Os', '')}/{idata.get('Architecture', '')}"
        attached_nets = net_settings.get("Networks") or {}
        if not attached_nets:
            network_internal = False
        else:
            network_internal = True
            for net_name, net_cfg in attached_nets.items():
                net_ref = (net_cfg or {}).get("NetworkID") or net_name
                nproc = self._run(["network", "inspect", net_ref], timeout=budget_seconds, allow_fail=True)
                if nproc.returncode != 0:
                    network_internal = False
                    break
                ndata = loads_strict(nproc.stdout)[0]
                if not bool(ndata.get("Internal")):
                    network_internal = False
                    break
        return {
            "id": data.get("Id", ""),
            "name": str(data.get("Name") or "").lstrip("/"),
            "state": state.get("Status", "unknown"),
            "running": bool(state.get("Running")),
            "exit_code": state.get("ExitCode"),
            "started_at": state.get("StartedAt", ""),
            "image_id": data.get("Image", ""),
            "image_digest": _extract_digest_hex(data.get("Image", "")),
            "platform": img_platform,
            "labels": dict(config.get("Labels") or {}),
            "ports": ports,
            "mounts": [{"volume": m.get("Name", ""), "target": m.get("Destination", "")} for m in (data.get("Mounts") or [])],
            "network_internal": network_internal,
            "hardening": {
                "user": config.get("User"),
                "read_only": bool(host_cfg.get("ReadonlyRootfs")),
                "cap_drop": list(host_cfg.get("CapDrop") or []),
                "security_opt": list(host_cfg.get("SecurityOpt") or []),
            },
        }

    def stop_container(self, container_id, *, budget_seconds):
        proxy = self._loopback_proxies.pop(container_id, None)
        if proxy is not None:
            proxy.close()
        self._run(["stop", "-t", "5", container_id], timeout=budget_seconds, allow_fail=True)

    def remove_container(self, container_id, *, budget_seconds):
        proxy = self._loopback_proxies.pop(container_id, None)
        if proxy is not None:
            proxy.close()
        self._app_ports.pop(container_id, None)
        self._run(["rm", "-f", container_id], timeout=budget_seconds)

    def remove_volume(self, volume_id, *, budget_seconds):
        self._run(["volume", "rm", volume_id], timeout=budget_seconds)

    def remove_network(self, network_id, *, budget_seconds):
        self._run(["network", "rm", network_id], timeout=budget_seconds)

    def discover_by_labels(self, labels, *, budget_seconds):
        filters = []
        for key, val in sorted(labels.items()):
            filters.extend(["--filter", f"label={key}={val}"])
        containers = []
        cproc = self._run(["ps", "-a", "--no-trunc", "--format", "{{.ID}}", *filters], timeout=budget_seconds, allow_fail=True)
        for cid in cproc.stdout.splitlines():
            cid = cid.strip()
            if cid:
                info = self.inspect_container(cid, budget_seconds=budget_seconds)
                containers.append({"id": info["id"], "name": info["name"], "labels": info["labels"]})
        volumes = []
        vproc = self._run(["volume", "ls", "--format", "{{.Name}}", *filters], timeout=budget_seconds, allow_fail=True)
        for vname in vproc.stdout.splitlines():
            vname = vname.strip()
            if vname:
                insp = self._run(["volume", "inspect", vname], timeout=budget_seconds, allow_fail=True)
                vlabels = loads_strict(insp.stdout)[0].get("Labels") or {} if insp.returncode == 0 else {}
                volumes.append({"id": vname, "name": vname, "labels": dict(vlabels)})
        networks = []
        nproc = self._run(["network", "ls", "--no-trunc", "--format", "{{.ID}}", *filters], timeout=budget_seconds, allow_fail=True)
        for nid in nproc.stdout.splitlines():
            nid = nid.strip()
            if nid:
                insp = self._run(["network", "inspect", nid], timeout=budget_seconds, allow_fail=True)
                ndata = loads_strict(insp.stdout)[0] if insp.returncode == 0 else {}
                networks.append({"id": nid, "name": ndata.get("Name", nid), "labels": dict(ndata.get("Labels") or {})})
        return {"containers": containers, "volumes": volumes, "networks": networks}

    def probe_http(self, url, *, method="GET", payload=None, budget_seconds=10.0):
        return _http_call(url, method=method, payload=payload, timeout=budget_seconds)

    def probe_outbound(self, container_id, *, budget_seconds):
        script = (
            "import socket, sys; s=socket.socket(); s.settimeout(1.5); "
            "r=s.connect_ex(('1.1.1.1', 443)); s.close(); "
            "print('QA_OUTBOUND_BLOCKED' if r != 0 else 'QA_OUTBOUND_REACHABLE'); "
            "sys.exit(0 if r != 0 else 42)"
        )
        proc = self._run(["exec", container_id, "python3", "-c", script], timeout=budget_seconds, allow_fail=True)
        lines = proc.stdout.splitlines()
        if proc.returncode == 0 and "QA_OUTBOUND_BLOCKED" in lines:
            return {"blocked": True, "detail": "outbound_blocked"}
        if proc.returncode == 42 or "QA_OUTBOUND_REACHABLE" in lines:
            return {"blocked": False, "detail": "outbound_reachable"}
        return {"blocked": False, "detail": "outbound_probe_failed"}

    def probe_datastore_note(self, ds_container_id, note_id, *, budget_seconds):
        quoted = urllib.parse.quote(str(note_id), safe="")
        script = (
            "import json, urllib.error, urllib.request\n"
            f"url='http://127.0.0.1:{DEFAULT_DATASTORE_PORT}/notes/{quoted}'\n"
            "try:\n"
            "    r=urllib.request.urlopen(url, timeout=5)\n"
            "    raw=r.read()\n"
            "    code=r.status\n"
            "except urllib.error.HTTPError as e:\n"
            "    raw=e.read()\n"
            "    code=e.code\n"
            "print(json.dumps({'status': code, 'json': json.loads(raw.decode('utf-8')) if raw else None}))\n"
        )
        proc = self._run(["exec", ds_container_id, "python3", "-c", script], timeout=budget_seconds, allow_fail=True)
        if proc.returncode != 0 or not proc.stdout.strip():
            raise LifecycleError(
                f"datastore exec probe failed: {proc.stderr.strip()[:200] or 'exec_error'}",
                code="datastore_probe_failed",
            )
        parsed = loads_strict(proc.stdout)
        return {"status": int(parsed["status"]), "body": b"", "json": parsed.get("json")}

    def probe_datastore_health(self, ds_container_id, *, budget_seconds):
        script = (
            "import json, urllib.request\n"
            f"url='http://127.0.0.1:{DEFAULT_DATASTORE_PORT}/health'\n"
            "try:\n"
            "    r=urllib.request.urlopen(url, timeout=3)\n"
            "    raw=r.read()\n"
            "    code=r.status\n"
            "except Exception as e:\n"
            "    print(json.dumps({'status': 503, 'json': {'ok': False, 'error': str(e)}}))\n"
            "else:\n"
            "    print(json.dumps({'status': code, 'json': json.loads(raw.decode('utf-8')) if raw else None}))\n"
        )
        proc = self._run(["exec", ds_container_id, "python3", "-c", script], timeout=budget_seconds, allow_fail=True)
        if proc.returncode != 0 or not proc.stdout.strip():
            return {"status": 503, "body": b"", "json": {"ok": False, "stderr": proc.stderr.strip()[:200]}}
        parsed = loads_strict(proc.stdout)
        return {"status": int(parsed["status"]), "body": b"", "json": parsed.get("json")}


def _load_fixture_module(name, fixture_dir=None):
    base = (
        Path(fixture_dir)
        if fixture_dir is not None
        else Path(__file__).resolve().parents[2] / "fixtures" / "notes-service-v2"
    )
    fixture_path = base / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"qasensei_notes_fixture_{name}", fixture_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class LocalSocketEngine:
    """Real HTTP local-socket engine running notes-service-v2 servers on 127.0.0.1:0 (no Docker)."""

    def __init__(self, *, mode="B", volatile_datastore=False, platform=FIRST_QUALIFICATION_PLATFORM, fixture_dir=None):
        self.mode = mode
        self.volatile_datastore = bool(volatile_datastore)
        self.platform = platform
        self._app_mod = _load_fixture_module("app", fixture_dir=fixture_dir)
        self._ds_mod = _load_fixture_module("datastore", fixture_dir=fixture_dir)
        self._networks = {}
        self._volumes = {}
        self._containers = {}
        self._servers = {}
        self._threads = {}
        self._lock = threading.Lock()
        self._tmp_root = Path(tempfile.mkdtemp(prefix="qasensei-localsock-"))

    def preflight(self, *, platform, budget_seconds):
        return {
            "available": True,
            "engine": "local_socket",
            "platform": self.platform,
            "isolation_supported": True,
            "reason": None,
        }

    def load_image(self, archive_path, expected_sha256, *, platform, budget_seconds):
        digest = expected_sha256 or sha256_bytes(b"local-socket-fixture")
        return {
            "image_ref": f"sha256:{digest}",
            "archive_sha256": digest,
            "index_digest": f"sha256:{digest}",
            "manifest_digest": f"sha256:{digest}",
            "config_digest": f"sha256:{digest}",
            "runtime_image_id": f"sha256:{digest}",
            "platform": self.platform,
            "tag_only": False,
        }

    def create_network(self, name, labels, *, internal=True, budget_seconds):
        nid = f"net-{uuid.uuid4().hex[:12]}"
        rec = {"id": nid, "name": name, "internal": bool(internal), "labels": dict(labels)}
        with self._lock:
            self._networks[nid] = rec
        return dict(rec)

    def create_volume(self, name, labels, *, budget_seconds):
        vid = f"vol-{uuid.uuid4().hex[:12]}"
        vdir = self._tmp_root / vid
        vdir.mkdir(parents=True, exist_ok=True)
        rec = {"id": vid, "name": name, "labels": dict(labels), "path": str(vdir)}
        with self._lock:
            self._volumes[vid] = rec
        return {"id": vid, "name": name, "labels": dict(labels)}

    def create_container(
        self,
        name,
        role,
        image_ref,
        *,
        network,
        env,
        labels,
        mounts,
        publish_loopback_port,
        hardening,
        budget_seconds,
    ):
        digest = _require_digest_pinned(image_ref)
        cid = f"ctr-{role}-{uuid.uuid4().hex[:12]}"
        rec = {
            "id": cid,
            "name": name,
            "role": role,
            "image_id": f"sha256:{digest}",
            "image_digest": digest,
            "network": network,
            "env": dict(env),
            "labels": dict(labels),
            "mounts": list(mounts or []),
            "publish_loopback_port": publish_loopback_port,
            "hardening": dict(hardening),
            "running": False,
            "state": "created",
            "exit_code": None,
            "started_at": "",
            "ports": {},
            "platform": self.platform,
            "network_internal": bool(self._networks.get(network, {}).get("internal", True)),
        }
        with self._lock:
            self._containers[cid] = rec
        return {"id": cid, "name": name, "role": role, "image_ref": image_ref}

    def start_container(self, container_id, *, budget_seconds):
        with self._lock:
            rec = self._containers[container_id]
        role = rec["role"]
        if role == "datastore":
            vol_id = rec["mounts"][0]["volume"] if rec["mounts"] else None
            data_dir = self._volumes[vol_id]["path"] if vol_id in self._volumes else None
            server = self._ds_mod.create_datastore_server(
                host="127.0.0.1",
                port=0,
                data_dir=data_dir,
                volatile=self.volatile_datastore,
                instance_id=container_id,
                volume_id=vol_id,
            )
            port = server.server_address[1]
            rec["internal_url"] = f"http://127.0.0.1:{port}"
            rec["datastore_start_identity"] = server.note_store.start_identity
            rec["ports"] = {}  # Datastore has NO published host port in container contract.
        else:
            mode = rec["env"].get("NOTES_MODE", self.mode)
            ds_url = rec["env"].get("NOTES_DATASTORE_URL")
            server = self._app_mod.create_app_server(
                host="127.0.0.1",
                port=0,
                datastore_url=ds_url,
                mode=mode,
                app_instance_id=container_id,
            )
            port = server.server_address[1]
            rec["ports"] = {
                f"{DEFAULT_APP_PORT}/tcp": [{"host_ip": "127.0.0.1", "host_port": str(port)}]
            }
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        with self._lock:
            self._servers[container_id] = server
            self._threads[container_id] = thread
            rec["running"] = True
            rec["state"] = "running"
            rec["exit_code"] = 0
            rec["started_at"] = now_iso()

    def inspect_container(self, container_id, *, budget_seconds):
        with self._lock:
            if container_id not in self._containers:
                raise LifecycleError(f"container not found: {container_id}", code="not_found")
            rec = deepcopy(self._containers[container_id])
        return rec

    def stop_container(self, container_id, *, budget_seconds):
        with self._lock:
            server = self._servers.pop(container_id, None)
            thread = self._threads.pop(container_id, None)
            rec = self._containers.get(container_id)
        if server is not None:
            server.shutdown()
            server.server_close()
        if thread is not None:
            thread.join(timeout=5.0)
        if rec is not None:
            rec["running"] = False
            rec["state"] = "exited"

    def remove_container(self, container_id, *, budget_seconds):
        self.stop_container(container_id, budget_seconds=budget_seconds)
        with self._lock:
            self._containers.pop(container_id, None)

    def remove_volume(self, volume_id, *, budget_seconds):
        with self._lock:
            rec = self._volumes.pop(volume_id, None)
        if rec and rec.get("path"):
            shutil.rmtree(rec["path"], ignore_errors=True)

    def remove_network(self, network_id, *, budget_seconds):
        with self._lock:
            self._networks.pop(network_id, None)

    def discover_by_labels(self, labels, *, budget_seconds):
        def _matches(item_labels):
            return all(item_labels.get(k) == v for k, v in labels.items())

        with self._lock:
            containers = [
                {"id": c["id"], "name": c["name"], "labels": dict(c["labels"])}
                for c in self._containers.values()
                if _matches(c["labels"])
            ]
            volumes = [
                {"id": v["id"], "name": v["name"], "labels": dict(v["labels"])}
                for v in self._volumes.values()
                if _matches(v["labels"])
            ]
            networks = [
                {"id": n["id"], "name": n["name"], "labels": dict(n["labels"])}
                for n in self._networks.values()
                if _matches(n["labels"])
            ]
        return {"containers": containers, "volumes": volumes, "networks": networks}

    def probe_http(self, url, *, method="GET", payload=None, budget_seconds=10.0):
        return _http_call(url, method=method, payload=payload, timeout=budget_seconds)

    def probe_outbound(self, container_id, *, budget_seconds):
        return {"blocked": True, "detail": "local_socket_isolated"}

    def probe_datastore_note(self, ds_container_id, note_id, *, budget_seconds):
        with self._lock:
            rec = self._containers.get(ds_container_id)
            ds_url = rec.get("internal_url") if rec else None
        if not ds_url:
            raise LifecycleError("datastore internal_url unavailable", code="datastore_probe_unavailable")
        quoted = urllib.parse.quote(str(note_id), safe="")
        return self.probe_http(f"{ds_url}/notes/{quoted}", budget_seconds=budget_seconds)


class FakeContainerEngine:
    """Deterministic in-memory engine double with fault, interruption, and sentinel injection."""

    def __init__(
        self,
        *,
        mode="B",
        platform=FIRST_QUALIFICATION_PLATFORM,
        faults=None,
        interrupt_at=None,
    ):
        self.mode = mode
        self.platform = platform
        self.faults = set(faults or ())
        self.interrupt_at = interrupt_at
        self._seq = 0
        self._port_seq = 18080
        self._networks = {}
        self._volumes = {}
        self._containers = {}
        self._volume_notes = {}
        self._app_notes = {}
        self._port_to_container = {}
        self._ambiguous_fired = set()
        self._interrupted_once = set()
        self._last_app_id_by_run = {}
        self.create_calls = []
        self.removed_ids = []
        self.prune_called = False

    def _next_id(self, prefix):
        self._seq += 1
        return f"{prefix}-{self._seq:04d}"

    def seed_sentinel(self, *, run_id="unrelated-run", owner_nonce="unrelated-nonce"):
        labels = {OWNER_LABEL_RUN_ID: run_id, OWNER_LABEL_NONCE: owner_nonce, OWNER_LABEL_ROLE: "sentinel"}
        nid = "net-sentinel"
        vid = "vol-sentinel"
        cid = "ctr-sentinel"
        self._networks[nid] = {"id": nid, "name": "sentinel-net", "internal": True, "labels": dict(labels)}
        self._volumes[vid] = {"id": vid, "name": "sentinel-vol", "labels": dict(labels)}
        self._containers[cid] = {
            "id": cid,
            "name": "sentinel-app",
            "role": "sentinel",
            "labels": dict(labels),
            "running": True,
            "state": "running",
        }
        return {"network_id": nid, "volume_id": vid, "container_id": cid}

    def preflight(self, *, platform, budget_seconds):
        if "missing_engine" in self.faults:
            return {"available": False, "engine": "fake", "platform": self.platform, "isolation_supported": False, "reason": "docker_cli_missing"}
        if "unsupported_isolation" in self.faults:
            return {"available": True, "engine": "fake", "platform": self.platform, "isolation_supported": False, "reason": "unsupported_isolation"}
        return {"available": True, "engine": "fake", "platform": self.platform, "isolation_supported": True, "reason": None}

    def load_image(self, archive_path, expected_sha256, *, platform, budget_seconds):
        if "tag_substitution" in self.faults:
            return {
                "image_ref": "notes-app:latest",
                "archive_sha256": expected_sha256,
                "index_digest": None,
                "manifest_digest": None,
                "config_digest": None,
                "runtime_image_id": "notes-app:latest",
                "platform": self.platform,
                "tag_only": True,
            }
        digest = expected_sha256 or sha256_bytes(b"fake-image")
        plat = "linux/arm64" if "platform_mismatch" in self.faults else self.platform
        return {
            "image_ref": f"sha256:{digest}",
            "archive_sha256": digest,
            "index_digest": f"sha256:{digest}",
            "manifest_digest": f"sha256:{digest}",
            "config_digest": f"sha256:{digest}",
            "runtime_image_id": f"sha256:{digest}",
            "platform": plat,
            "tag_only": False,
        }

    def _maybe_interrupt(self, point):
        if self.interrupt_at == point and point not in self._interrupted_once:
            self._interrupted_once.add(point)
            raise InterruptionError(f"injected interruption at {point}", code="interrupted")

    def create_network(self, name, labels, *, internal=True, budget_seconds):
        self.create_calls.append(("network", name))
        nid = self._next_id("net")
        rec = {"id": nid, "name": name, "internal": bool(internal), "labels": dict(labels)}
        self._networks[nid] = rec
        if "ambiguous_create_reply" in self.faults and "network" not in self._ambiguous_fired:
            self._ambiguous_fired.add("network")
            raise AmbiguousCreateError("ambiguous network create reply", code="ambiguous_create")
        return dict(rec)

    def create_volume(self, name, labels, *, budget_seconds):
        self.create_calls.append(("volume", name))
        vid = self._next_id("vol")
        rec = {"id": vid, "name": name, "labels": dict(labels)}
        self._volumes[vid] = rec
        self._volume_notes[vid] = {}
        return dict(rec)

    def create_container(
        self,
        name,
        role,
        image_ref,
        *,
        network,
        env,
        labels,
        mounts,
        publish_loopback_port,
        hardening,
        budget_seconds,
    ):
        self.create_calls.append(("container", role, name))
        digest = _require_digest_pinned(image_ref)
        if "tag_substitution" in self.faults:
            raise LifecycleError("tag substitution detected", code="tag_only_rejected")
        run_id = labels.get(OWNER_LABEL_RUN_ID)
        is_replace = role == "app" and run_id in self._last_app_id_by_run
        same_app_id = None
        if role == "app" and "same_app_replacement" in self.faults and is_replace:
            same_app_id = self._last_app_id_by_run[run_id]
        if role == "app" and self.interrupt_at == "during_replace" and "during_replace" not in self._interrupted_once:
            # Simulate replacement app created right before process crash.
            cid = self._next_id("ctr-app")
            rec = {
                "id": cid,
                "name": name,
                "role": role,
                "image_id": f"sha256:{digest}",
                "image_digest": digest,
                "network": network,
                "env": dict(env),
                "labels": dict(labels),
                "mounts": list(mounts or []),
                "hardening": dict(hardening),
                "running": False,
                "state": "created",
                "exit_code": None,
                "started_at": "",
                "ports": {},
                "platform": self.platform,
                "network_internal": True,
            }
            self._containers[cid] = rec
            self._app_notes[cid] = {}
            self._interrupted_once.add("during_replace")
            raise InterruptionError("injected interruption during replace", code="interrupted")

        cid = same_app_id or self._next_id(f"ctr-{role}")
        obs_digest = ("f" * 64) if ("wrong_running_image" in self.faults and role == "app") else digest
        obs_platform = "linux/arm64" if "platform_mismatch" in self.faults else self.platform
        rec = {
            "id": cid,
            "name": name,
            "role": role,
            "image_id": f"sha256:{obs_digest}",
            "image_digest": obs_digest,
            "network": network,
            "env": dict(env),
            "labels": dict(labels),
            "mounts": list(mounts or []),
            "publish_loopback_port": publish_loopback_port,
            "hardening": dict(hardening),
            "running": False,
            "state": "created",
            "exit_code": None,
            "started_at": "",
            "ports": {},
            "platform": obs_platform,
            "network_internal": bool(self._networks.get(network, {}).get("internal", True)),
        }
        if role == "datastore":
            ds_start = f"dsstart-{uuid.uuid4().hex[:12]}"
            rec["datastore_start_identity"] = ds_start
            rec["volume_id"] = mounts[0]["volume"] if mounts else ""
        self._containers[cid] = rec
        self._app_notes[cid] = {}
        if role == "app" and run_id:
            self._last_app_id_by_run[run_id] = cid
        if role == "app" and not is_replace:
            self._maybe_interrupt("before_create_ack")
        if "ambiguous_create_reply" in self.faults and role == "app" and "app" not in self._ambiguous_fired:
            self._ambiguous_fired.add("app")
            raise AmbiguousCreateError("ambiguous app create reply", code="ambiguous_create")
        return {"id": cid, "name": name, "role": role, "image_ref": image_ref}

    def start_container(self, container_id, *, budget_seconds):
        rec = self._containers[container_id]
        if "startup_crash" in self.faults and rec["role"] == "app":
            rec["running"] = False
            rec["state"] = "exited"
            rec["exit_code"] = 1
            return
        self._port_seq += 1
        host_port = self._port_seq
        rec["running"] = True
        rec["state"] = "running"
        rec["exit_code"] = 0
        rec["started_at"] = now_iso()
        if rec["role"] == "app":
            host_ip = "0.0.0.0" if "non_loopback_exposure" in self.faults else "127.0.0.1"
            rec["ports"] = {f"{DEFAULT_APP_PORT}/tcp": [{"host_ip": host_ip, "host_port": str(host_port)}]}
            self._port_to_container[str(host_port)] = container_id
            self._maybe_interrupt("after_start")
        else:
            rec["ports"] = {}
            rec["internal_url"] = f"http://127.0.0.1:{host_port}"
            self._port_to_container[str(host_port)] = container_id

    def inspect_container(self, container_id, *, budget_seconds):
        if container_id not in self._containers:
            raise LifecycleError(f"container not found: {container_id}", code="not_found")
        rec = deepcopy(self._containers[container_id])
        if rec["role"] == "datastore":
            if "changed_datastore_replacement" in self.faults and rec.get("_inspected_once"):
                rec["datastore_start_identity"] = "dsstart-mutated"
            if "changed_volume_replacement" in self.faults and rec.get("_inspected_once"):
                rec["volume_id"] = "vol-mutated"
            self._containers[container_id]["_inspected_once"] = True
        return rec

    def stop_container(self, container_id, *, budget_seconds):
        rec = self._containers.get(container_id)
        if rec is not None:
            rec["running"] = False
            rec["state"] = "exited"

    def remove_container(self, container_id, *, budget_seconds):
        if self.interrupt_at == "during_teardown" and "during_teardown" not in self._interrupted_once:
            self._interrupted_once.add("during_teardown")
            raise InterruptionError("injected interruption during teardown", code="interrupted")
        if "cleanup_refusal" in self.faults:
            raise LifecycleError(f"engine refused to remove container {container_id}", code="cleanup_refused")
        self._containers.pop(container_id, None)
        self._app_notes.pop(container_id, None)
        self.removed_ids.append(container_id)

    def remove_volume(self, volume_id, *, budget_seconds):
        if "cleanup_refusal" in self.faults:
            raise LifecycleError(f"engine refused to remove volume {volume_id}", code="cleanup_refused")
        self._volumes.pop(volume_id, None)
        self._volume_notes.pop(volume_id, None)
        self.removed_ids.append(volume_id)

    def remove_network(self, network_id, *, budget_seconds):
        if "cleanup_refusal" in self.faults:
            raise LifecycleError(f"engine refused to remove network {network_id}", code="cleanup_refused")
        self._networks.pop(network_id, None)
        self.removed_ids.append(network_id)

    def discover_by_labels(self, labels, *, budget_seconds):
        def _matches(item_labels):
            return all(item_labels.get(k) == v for k, v in labels.items())

        return {
            "containers": [
                {"id": c["id"], "name": c["name"], "labels": dict(c["labels"])}
                for c in self._containers.values()
                if _matches(c["labels"])
            ],
            "volumes": [
                {"id": v["id"], "name": v["name"], "labels": dict(v["labels"])}
                for v in self._volumes.values()
                if _matches(v["labels"])
            ],
            "networks": [
                {"id": n["id"], "name": n["name"], "labels": dict(n["labels"])}
                for n in self._networks.values()
                if _matches(n["labels"])
            ],
        }

    def probe_http(self, url, *, method="GET", payload=None, budget_seconds=10.0):
        _check_loopback_url(url)
        parsed = urllib.parse.urlsplit(url)
        port = str(parsed.port)
        cid = self._port_to_container.get(port)
        if cid is None or cid not in self._containers:
            return {"status": 503, "body": b"", "json": {"error": "connection_refused"}}
        rec = self._containers[cid]
        if not rec["running"]:
            return {"status": 503, "body": b"", "json": {"error": "not_running"}}
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)
        mode = rec["env"].get("NOTES_MODE", self.mode)

        if rec["role"] == "datastore":
            vol_id = rec["volume_id"]
            store = self._volume_notes.setdefault(vol_id, {})
            if path == "/health":
                if "unreachable_datastore" in self.faults:
                    return {"status": 503, "body": b"", "json": {"ok": False}}
                return {
                    "status": 200,
                    "body": b"",
                    "json": {
                        "ok": True,
                        "mode": "durable",
                        "instance_id": cid,
                        "start_identity": rec["datastore_start_identity"],
                        "volume_id": vol_id,
                    },
                }
            if method == "POST" and path == "/notes":
                nid = str(payload.get("id") or uuid.uuid4().hex[:12])
                text = payload.get("text") if payload.get("text") is not None else payload.get("body", "")
                store[nid] = {"id": nid, "title": str(payload.get("title") or ""), "text": text, "body": text}
                return {"status": 201, "body": b"", "json": {**store[nid], "saved": True}}
            if method == "GET" and path.startswith("/notes/"):
                nid = urllib.parse.unquote(path[len("/notes/"):])
                note = store.get(nid)
                if note is None:
                    return {"status": 404, "body": b"", "json": {"found": False, "same_id": False, "text": None}}
                return {"status": 200, "body": b"", "json": {"found": True, "same_id": True, **note}}
            return {"status": 404, "body": b"", "json": {"error": "not_found"}}

        # App container
        if path == "/health":
            if "readiness_timeout" in self.faults:
                return {"status": 503, "body": b"", "json": {"ok": False}}
            ds_ok = "unreachable_datastore" not in self.faults
            ok = ds_ok if mode in ("A", "B") else True
            return {
                "status": 200 if ok else 503,
                "body": b"",
                "json": {
                    "ok": ok,
                    "mode": mode,
                    "app_instance_id": cid,
                    "datastore_reachable": ds_ok,
                },
            }

        ds_id = rec["env"].get("NOTES_DATASTORE_ID")
        ds_rec = self._containers.get(ds_id) if ds_id else None
        vol_id = ds_rec["volume_id"] if ds_rec else None
        if method == "POST" and path == "/api/notes":
            nid = str(payload.get("id") or uuid.uuid4().hex[:12])
            text = payload.get("text") if payload.get("text") is not None else payload.get("body", "")
            note = {"id": nid, "title": str(payload.get("title") or ""), "text": text, "body": text}
            if mode in ("A", "B") and vol_id is not None:
                self._volume_notes.setdefault(vol_id, {})[nid] = note
            else:
                self._app_notes.setdefault(cid, {})[nid] = note
            return {"status": 201, "body": b"", "json": {**note, "status": "Saved", "saved": True, "mode": mode}}

        if method == "GET" and path.startswith("/api/notes/"):
            nid = urllib.parse.unquote(path[len("/api/notes/"):])
            fresh = query.get("fresh", ["0"])[0] == "1"
            if mode in ("A", "B") and vol_id is not None:
                note = self._volume_notes.get(vol_id, {}).get(nid)
            elif mode == "O" and fresh:
                note = None
            else:
                note = self._app_notes.get(cid, {}).get(nid)
            if note is None:
                return {"status": 404, "body": b"", "json": {"found": False, "same_id": False, "text": None}}
            return {"status": 200, "body": b"", "json": {"found": True, "same_id": True, **note}}

        return {"status": 404, "body": b"", "json": {"error": "not_found"}}

    def probe_outbound(self, container_id, *, budget_seconds):
        blocked = "outbound_traffic_leak" not in self.faults
        return {"blocked": blocked, "detail": "outbound_blocked" if blocked else "outbound_reachable"}

    def probe_datastore_note(self, ds_container_id, note_id, *, budget_seconds):
        rec = self._containers.get(ds_container_id)
        ds_url = rec.get("internal_url") if rec else None
        if not ds_url:
            raise LifecycleError("datastore internal_url unavailable", code="datastore_probe_unavailable")
        quoted = urllib.parse.quote(str(note_id), safe="")
        return self.probe_http(f"{ds_url}/notes/{quoted}", budget_seconds=budget_seconds)


def _extract_loopback_origin(inspect_data, app_port=DEFAULT_APP_PORT):
    ports = inspect_data.get("ports") or {}
    if not ports:
        raise LifecycleError("app container has no published loopback port", code="missing_loopback_port")
    key = f"{app_port}/tcp"
    bindings = ports.get(key) or next(iter(ports.values()), [])
    if not bindings:
        raise LifecycleError("app container port binding is empty", code="missing_loopback_port")
    for b in bindings:
        ip = b.get("host_ip", "")
        if ip != "127.0.0.1":
            raise LifecycleError(
                f"non-loopback host binding refused: {ip!r}",
                code="non_loopback_exposure",
            )
    origin = f"http://127.0.0.1:{bindings[0]['host_port']}"
    if not valid_loopback_origin(origin):
        raise LifecycleError(f"invalid loopback origin: {origin!r}", code="invalid_origin")
    return origin


class ContainerLifecycleController:
    """LifecycleController implementation for `container-service/1` with durable journal & reconcile."""

    def __init__(self, engine, *, journal_path=None, budgets=None, clock=time.monotonic):
        self.engine = engine
        self.budgets = {**DEFAULT_BUDGETS, **(budgets or {})}
        self._clock = clock
        self._journal_path = str(journal_path) if journal_path else None
        self._journal = None
        self._hardening = default_hardening()
        self._last_image_info = None

    @property
    def journal_path(self):
        return self._journal_path

    def _init_journal(self, payload):
        if self._journal_path is None:
            jdir = tempfile.mkdtemp(prefix="qasensei-journal-")
            self._journal_path = os.path.join(jdir, "journal.json")
        write_exclusive(self._journal_path, canon(payload), mode=0o600)
        self._journal = payload

    def _save_journal(self):
        self._journal["updated_at"] = now_iso()
        write_atomic(self._journal_path, canon(self._journal), mode=0o600)

    def _record_intent(self, intent):
        self._journal["pending_intent"] = intent
        self._save_journal()

    def _clear_intent(self):
        self._journal["pending_intent"] = None
        self._save_journal()

    def _labels(self, run_id, owner_nonce, role):
        return {
            OWNER_LABEL_RUN_ID: run_id,
            OWNER_LABEL_NONCE: owner_nonce,
            OWNER_LABEL_ROLE: role,
        }

    def _discover_exact_owned(self, run_id, owner_nonce, *, budget_seconds):
        found = self.engine.discover_by_labels(
            {OWNER_LABEL_RUN_ID: run_id, OWNER_LABEL_NONCE: owner_nonce},
            budget_seconds=budget_seconds,
        )

        def _exact(items):
            return [
                item
                for item in items
                if (item.get("labels") or {}).get(OWNER_LABEL_RUN_ID) == run_id
                and (item.get("labels") or {}).get(OWNER_LABEL_NONCE) == owner_nonce
            ]

        return {
            "containers": _exact(found.get("containers") or []),
            "volumes": _exact(found.get("volumes") or []),
            "networks": _exact(found.get("networks") or []),
        }

    def _create_with_discovery(self, kind, name, labels, create_fn, *, run_id, owner_nonce, budget_seconds):
        self._record_intent({"kind": kind, "name": name, "labels": labels, "at": now_iso()})
        try:
            created = create_fn()
        except AmbiguousCreateError as exc:
            self._journal["ambiguous_creates"].append({"kind": kind, "name": name, "error": str(exc), "at": now_iso()})
            self._save_journal()
            owned = self._discover_exact_owned(run_id, owner_nonce, budget_seconds=budget_seconds)
            bucket = {"network": "networks", "volume": "volumes", "container": "containers"}[kind]
            matches = [item for item in owned[bucket] if item.get("name") == name]
            if len(matches) != 1:
                raise LifecycleError(
                    f"ambiguous {kind} create could not resolve single owned resource ({len(matches)} matches)",
                    code="ambiguous_create_unresolved",
                ) from exc
            created = {"id": matches[0]["id"], "name": matches[0]["name"]}
        self._clear_intent()
        return created

    def _wait_ready(self, url, *, deadline_monotonic, phase_budget):
        phase_end = min(float(deadline_monotonic), float(self._clock()) + float(phase_budget))
        last = None
        while True:
            rem = phase_end - float(self._clock())
            if rem <= 0:
                raise LifecycleError(
                    f"readiness timed out for {url}",
                    code="readiness_timeout",
                    details={"last": last},
                )
            resp = self.engine.probe_http(url, method="GET", budget_seconds=min(rem, 5.0))
            last = resp
            if resp["status"] == 200 and isinstance(resp.get("json"), dict) and resp["json"].get("ok"):
                return resp["json"]
            time.sleep(min(0.05, max(0.001, rem)))

    def _verify_app_containment(self, app_inspect, *, expected_image_digest, expected_platform, budget_seconds):
        if not app_inspect.get("running"):
            raise LifecycleError(
                f"app container crashed or is not running (exit={app_inspect.get('exit_code')})",
                code="startup_crash",
            )
        if app_inspect.get("image_digest") != expected_image_digest:
            raise LifecycleError(
                "running app image digest does not match expected digest",
                code="wrong_running_image",
            )
        if app_inspect.get("platform") != expected_platform:
            raise LifecycleError(
                f"app platform mismatch: expected {expected_platform}, got {app_inspect.get('platform')}",
                code="platform_mismatch",
            )
        origin = _extract_loopback_origin(app_inspect)
        outbound = self.engine.probe_outbound(app_inspect["id"], budget_seconds=budget_seconds)
        if not outbound.get("blocked"):
            raise LifecycleError(
                "container outbound traffic is not blocked by internal network",
                code="outbound_traffic_leak",
            )
        return origin, outbound

    def start_service(
        self,
        *,
        run_id,
        operation_id,
        subject_digest,
        scope,
        image_digest,
        platform,
        deadline_monotonic,
        fixture_config=None,
    ):
        cfg = dict(fixture_config or {})
        if not S64.fullmatch(str(image_digest)):
            raise LifecycleError("image_digest must be a 64-hex sha256", code="tag_only_rejected")
        if "image_ref" in cfg:
            _require_digest_pinned(cfg["image_ref"], field="fixture_config.image_ref")

        owner_nonce = cfg.get("owner_nonce") or uuid.uuid4().hex[:16]
        mode = cfg.get("mode", "B")
        archive_path = cfg.get("archive_path")
        ds_archive_path = cfg.get("datastore_archive_path")
        ds_image_digest = cfg.get("datastore_image_digest")

        self._init_journal(
            {
                "schema": JOURNAL_SCHEMA,
                "run_id": run_id,
                "owner_nonce": owner_nonce,
                "operation_id": operation_id,
                "subject_digest": subject_digest,
                "image_digest": image_digest,
                "platform": platform,
                "scope": scope,
                "mode": mode,
                "state": "starting",
                "resources": {
                    "network": None,
                    "volume": None,
                    "datastore": None,
                    "app": None,
                    "app_history": [],
                },
                "pending_intent": None,
                "ambiguous_creates": [],
                "unresolved_effects": [],
                "reconciliations": [],
                "handles": [],
                "updated_at": now_iso(),
            }
        )

        # 1. Preflight
        pref = self.engine.preflight(
            platform=platform,
            budget_seconds=_remaining(deadline_monotonic, self.budgets["load_seconds"], phase="preflight", clock=self._clock),
        )
        if not pref.get("available"):
            self._journal["state"] = "preflight_failed"
            self._save_journal()
            raise LifecycleError(f"container engine unavailable: {pref.get('reason')}", code="missing_engine")
        if not pref.get("isolation_supported"):
            self._journal["state"] = "preflight_failed"
            self._save_journal()
            raise LifecycleError(f"container isolation unsupported: {pref.get('reason')}", code="unsupported_isolation")

        # 2. Load/verify image
        binding = pref.get("docker_context_sha256")
        if binding is not None:
            self._journal["docker_context_sha256"] = binding
            self._save_journal()
        img = self.engine.load_image(
            archive_path,
            image_digest,
            platform=platform,
            budget_seconds=_remaining(deadline_monotonic, self.budgets["load_seconds"], phase="load_image", clock=self._clock),
        )
        if img.get("tag_only"):
            raise LifecycleError("tag-only image selection rejected", code="tag_only_rejected")
        if img.get("platform") != platform:
            raise LifecycleError(
                f"image platform mismatch: expected {platform}, got {img.get('platform')}",
                code="platform_mismatch",
            )
        self._last_image_info = dict(img)
        image_ref = img["image_ref"]
        ds_image_ref = image_ref
        if ds_archive_path:
            ds_img = self.engine.load_image(
                ds_archive_path,
                ds_image_digest,
                platform=platform,
                budget_seconds=_remaining(deadline_monotonic, self.budgets["load_seconds"], phase="load_datastore_image", clock=self._clock),
            )
            if ds_img.get("tag_only"):
                raise LifecycleError("tag-only datastore image selection rejected", code="tag_only_rejected")
            if ds_img.get("platform") != platform:
                raise LifecycleError(
                    f"datastore image platform mismatch: expected {platform}, got {ds_img.get('platform')}",
                    code="platform_mismatch",
                )
            ds_image_ref = ds_img["image_ref"]

        # 3. Private internal network
        short_nonce = owner_nonce[:8]
        net_labels = self._labels(run_id, owner_nonce, "network")
        net_name = f"qa-net-{short_nonce}"
        net = self._create_with_discovery(
            "network",
            net_name,
            net_labels,
            lambda: self.engine.create_network(
                net_name,
                net_labels,
                internal=True,
                budget_seconds=_remaining(deadline_monotonic, self.budgets["start_seconds"], phase="create_network", clock=self._clock),
            ),
            run_id=run_id,
            owner_nonce=owner_nonce,
            budget_seconds=_remaining(deadline_monotonic, self.budgets["start_seconds"], phase="discover_network", clock=self._clock),
        )
        self._journal["resources"]["network"] = net
        self._save_journal()

        # 4. Persistent volume
        vol_labels = self._labels(run_id, owner_nonce, "volume")
        vol_name = f"qa-vol-{short_nonce}"
        vol = self._create_with_discovery(
            "volume",
            vol_name,
            vol_labels,
            lambda: self.engine.create_volume(
                vol_name,
                vol_labels,
                budget_seconds=_remaining(deadline_monotonic, self.budgets["start_seconds"], phase="create_volume", clock=self._clock),
            ),
            run_id=run_id,
            owner_nonce=owner_nonce,
            budget_seconds=_remaining(deadline_monotonic, self.budgets["start_seconds"], phase="discover_volume", clock=self._clock),
        )
        self._journal["resources"]["volume"] = vol
        self._save_journal()

        # 5. Datastore container (never publishes host port)
        ds_labels = self._labels(run_id, owner_nonce, "datastore")
        ds_name = f"qa-ds-{short_nonce}"
        ds = self._create_with_discovery(
            "container",
            ds_name,
            ds_labels,
            lambda: self.engine.create_container(
                ds_name,
                "datastore",
                ds_image_ref,
                network=net["id"],
                env={"NOTES_DATA_DIR": "/data", "NOTES_VOLUME_ID": vol["id"]},
                labels=ds_labels,
                mounts=[{"volume": vol["id"], "target": "/data"}],
                publish_loopback_port=None,
                hardening=self._hardening,
                budget_seconds=_remaining(deadline_monotonic, self.budgets["start_seconds"], phase="create_datastore", clock=self._clock),
            ),
            run_id=run_id,
            owner_nonce=owner_nonce,
            budget_seconds=_remaining(deadline_monotonic, self.budgets["start_seconds"], phase="discover_datastore", clock=self._clock),
        )
        self._journal["resources"]["datastore"] = ds
        self._save_journal()

        self.engine.start_container(
            ds["id"],
            budget_seconds=_remaining(deadline_monotonic, self.budgets["start_seconds"], phase="start_datastore", clock=self._clock),
        )
        ds_inspect = self.engine.inspect_container(
            ds["id"],
            budget_seconds=_remaining(deadline_monotonic, self.budgets["readiness_seconds"], phase="inspect_datastore", clock=self._clock),
        )
        if ds_inspect.get("ports"):
            raise LifecycleError("datastore must not publish host ports", code="datastore_exposed")
        ds_url = ds_inspect.get("internal_url") or f"http://{ds_name}:{DEFAULT_DATASTORE_PORT}"
        ds_health = {}
        if ds_inspect.get("internal_url"):
            ds_health = self._wait_ready(
                f"{ds_url}/health",
                deadline_monotonic=deadline_monotonic,
                phase_budget=self.budgets["readiness_seconds"],
            )
        elif callable(getattr(self.engine, "probe_datastore_health", None)):
            phase_end = min(float(deadline_monotonic), float(self._clock()) + float(self.budgets["readiness_seconds"]))
            last_resp = None
            while True:
                rem = phase_end - float(self._clock())
                if rem <= 0:
                    raise LifecycleError(
                        "datastore readiness timed out",
                        code="readiness_timeout",
                        details={"last": last_resp},
                    )
                resp = self.engine.probe_datastore_health(ds["id"], budget_seconds=min(rem, 5.0))
                last_resp = resp
                if resp["status"] == 200 and isinstance(resp.get("json"), dict) and resp["json"].get("ok"):
                    ds_health = resp["json"]
                    break
                time.sleep(min(0.1, max(0.01, rem)))
        ds_start_identity = (
            ds_health.get("start_identity")
            or ds_inspect.get("datastore_start_identity")
            or ds_inspect.get("started_at")
            or f"dsstart-{ds['id']}"
        )
        self._journal["resources"]["datastore"]["start_identity"] = ds_start_identity
        self._journal["resources"]["datastore"]["internal_url"] = ds_url
        self._save_journal()

        # 6. App container (loopback-only ephemeral publish)
        app_labels = self._labels(run_id, owner_nonce, "app")
        app_name = f"qa-app-{short_nonce}-g1"
        app_env = {
            "NOTES_MODE": mode,
            "NOTES_DATASTORE_URL": ds_url,
            "NOTES_DATASTORE_ID": ds["id"],
        }
        app = self._create_with_discovery(
            "container",
            app_name,
            app_labels,
            lambda: self.engine.create_container(
                app_name,
                "app",
                image_ref,
                network=net["id"],
                env=app_env,
                labels=app_labels,
                mounts=[],
                publish_loopback_port=DEFAULT_APP_PORT,
                hardening=self._hardening,
                budget_seconds=_remaining(deadline_monotonic, self.budgets["start_seconds"], phase="create_app", clock=self._clock),
            ),
            run_id=run_id,
            owner_nonce=owner_nonce,
            budget_seconds=_remaining(deadline_monotonic, self.budgets["start_seconds"], phase="discover_app", clock=self._clock),
        )
        self._journal["resources"]["app"] = app
        self._save_journal()

        self.engine.start_container(
            app["id"],
            budget_seconds=_remaining(deadline_monotonic, self.budgets["start_seconds"], phase="start_app", clock=self._clock),
        )
        app_inspect = self.engine.inspect_container(
            app["id"],
            budget_seconds=_remaining(deadline_monotonic, self.budgets["readiness_seconds"], phase="inspect_app", clock=self._clock),
        )
        expected_runtime_digest = _extract_digest_hex(img.get("runtime_image_id") or "") or image_digest
        origin, outbound = self._verify_app_containment(
            app_inspect,
            expected_image_digest=expected_runtime_digest,
            expected_platform=platform,
            budget_seconds=_remaining(deadline_monotonic, self.budgets["readiness_seconds"], phase="probe_outbound", clock=self._clock),
        )
        app_health = self._wait_ready(
            f"{origin}/health",
            deadline_monotonic=deadline_monotonic,
            phase_budget=self.budgets["readiness_seconds"],
        )

        readiness_proof = normalized_sha(
            {
                "app_id": app_inspect["id"],
                "datastore_id": ds_inspect["id"],
                "datastore_start_identity": ds_start_identity,
                "volume_id": vol["id"],
                "origin": origin,
                "outbound": outbound,
                "app_health": app_health,
            }
        )
        handle = {
            "schema": HANDLE_SCHEMA,
            "run_id": run_id,
            "operation_id": operation_id,
            "subject_digest": subject_digest,
            "generation": 1,
            "origin": origin,
            "app_instance_id": app_inspect["id"],
            "datastore_instance_id": ds_inspect["id"],
            "datastore_start_identity": ds_start_identity,
            "volume_id": vol["id"],
            "image_digest": image_digest,
            "platform": platform,
            "scope": scope,
            "readiness_proof_sha256": readiness_proof,
            "created_at": now_iso(),
            "deadline_monotonic": float(deadline_monotonic),
            "status": "active",
        }
        verify_handle_contract(handle)
        self._journal["handles"].append(deepcopy(handle))
        self._journal["state"] = "active"
        self._save_journal()
        return handle

    def replace_service(self, handle, *, deadline_monotonic):
        verify_handle_contract(handle, require_active=True)
        before_snapshot = deepcopy(handle)
        next_gen = before_snapshot["generation"] + 1
        run_id = self._journal["run_id"]
        owner_nonce = self._journal["owner_nonce"]
        net = self._journal["resources"]["network"]
        vol = self._journal["resources"]["volume"]
        ds = self._journal["resources"]["datastore"]
        old_app = self._journal["resources"]["app"]
        mode = self._journal["mode"]
        image_ref = self._last_image_info["image_ref"] if self._last_image_info else f"sha256:{before_snapshot['image_digest']}"

        self._record_intent({"kind": "replace_app", "old_app_id": old_app["id"], "generation": next_gen, "at": now_iso()})
        # Invalidate old handle immediately before mutating app container.
        handle["status"] = "invalidated"
        before_snapshot["status"] = "invalidated"
        self._journal["handles"].append(deepcopy(before_snapshot))
        self._journal["state"] = "replacing"
        self._save_journal()

        # Stop and remove ONLY the app container; datastore & volume stay untouched.
        old_removed = False
        new_app = None
        try:
            self.engine.stop_container(
                old_app["id"],
                budget_seconds=_remaining(deadline_monotonic, self.budgets["replacement_seconds"], phase="stop_old_app", clock=self._clock),
            )
            self.engine.remove_container(
                old_app["id"],
                budget_seconds=_remaining(deadline_monotonic, self.budgets["replacement_seconds"], phase="remove_old_app", clock=self._clock),
            )
            old_removed = True
            self._journal["resources"]["app_history"].append(old_app)
            self._journal["resources"]["app"] = None
            self._save_journal()

            app_labels = self._labels(run_id, owner_nonce, "app")
            app_name = f"qa-app-{owner_nonce[:8]}-g{next_gen}"
            app_env = {
                "NOTES_MODE": mode,
                "NOTES_DATASTORE_URL": ds.get("internal_url", f"http://{ds['name']}:{DEFAULT_DATASTORE_PORT}"),
                "NOTES_DATASTORE_ID": ds["id"],
            }
            new_app = self._create_with_discovery(
                "container",
                app_name,
                app_labels,
                lambda: self.engine.create_container(
                    app_name,
                    "app",
                    image_ref,
                    network=net["id"],
                    env=app_env,
                    labels=app_labels,
                    mounts=[],
                    publish_loopback_port=DEFAULT_APP_PORT,
                    hardening=self._hardening,
                    budget_seconds=_remaining(deadline_monotonic, self.budgets["replacement_seconds"], phase="create_new_app", clock=self._clock),
                ),
                run_id=run_id,
                owner_nonce=owner_nonce,
                budget_seconds=_remaining(deadline_monotonic, self.budgets["replacement_seconds"], phase="discover_new_app", clock=self._clock),
            )
            self._journal["resources"]["app"] = new_app
            self._save_journal()

            self.engine.start_container(
                new_app["id"],
                budget_seconds=_remaining(deadline_monotonic, self.budgets["replacement_seconds"], phase="start_new_app", clock=self._clock),
            )
            app_inspect = self.engine.inspect_container(
                new_app["id"],
                budget_seconds=_remaining(deadline_monotonic, self.budgets["readiness_seconds"], phase="inspect_new_app", clock=self._clock),
            )
            ds_inspect = self.engine.inspect_container(
                ds["id"],
                budget_seconds=_remaining(deadline_monotonic, self.budgets["readiness_seconds"], phase="inspect_datastore_after_replace", clock=self._clock),
            )
            expected_runtime_digest = (
                _extract_digest_hex((self._last_image_info or {}).get("runtime_image_id") or "")
                or before_snapshot["image_digest"]
            )
            origin, outbound = self._verify_app_containment(
                app_inspect,
                expected_image_digest=expected_runtime_digest,
                expected_platform=before_snapshot["platform"],
                budget_seconds=_remaining(deadline_monotonic, self.budgets["readiness_seconds"], phase="probe_outbound_after_replace", clock=self._clock),
            )
            app_health = self._wait_ready(
                f"{origin}/health",
                deadline_monotonic=deadline_monotonic,
                phase_budget=self.budgets["readiness_seconds"],
            )

            ds_start_identity = ds_inspect.get("datastore_start_identity") or ds.get("start_identity") or ds_inspect.get("started_at", "")
            volume_id = ds_inspect.get("volume_id") or vol["id"]

            readiness_proof = normalized_sha(
                {
                    "app_id": app_inspect["id"],
                    "datastore_id": ds_inspect["id"],
                    "datastore_start_identity": ds_start_identity,
                    "volume_id": volume_id,
                    "origin": origin,
                    "outbound": outbound,
                    "app_health": app_health,
                    "generation": next_gen,
                }
            )
            after_handle = {
                "schema": HANDLE_SCHEMA,
                "run_id": before_snapshot["run_id"],
                "operation_id": before_snapshot["operation_id"],
                "subject_digest": before_snapshot["subject_digest"],
                "generation": next_gen,
                "origin": origin,
                "app_instance_id": app_inspect["id"],
                "datastore_instance_id": ds_inspect["id"],
                "datastore_start_identity": ds_start_identity,
                "volume_id": volume_id,
                "image_digest": before_snapshot["image_digest"],
                "platform": before_snapshot["platform"],
                "scope": before_snapshot["scope"],
                "readiness_proof_sha256": readiness_proof,
                "created_at": now_iso(),
                "deadline_monotonic": float(deadline_monotonic),
                "status": "active",
            }
            verify_replacement_transition(before_snapshot, after_handle)
        except Exception as exc:
            if old_removed and new_app is None:
                self._journal["resources"]["app"] = None
            self._journal["state"] = "replace_failed_reconcile_required"
            intent = self._journal.get("pending_intent") or {"kind": "replace_app"}
            intent["status"] = "failed_reconcile_required"
            intent["error"] = str(exc)
            intent["old_removed"] = old_removed
            self._journal["pending_intent"] = intent
            self._save_journal()
            raise
        self._journal["handles"].append(deepcopy(after_handle))
        self._journal["state"] = "active"
        self._clear_intent()
        return after_handle

    def run_c_store(self, handle, *, note_text="c-store-synthetic-note", deadline_monotonic=None):
        verify_handle_contract(handle, require_active=True)
        deadline = float(deadline_monotonic if deadline_monotonic is not None else handle["deadline_monotonic"])
        origin = handle["origin"]
        note_id = f"cstore-{uuid.uuid4().hex[:12]}"

        # 1. Establish absence
        absent_resp = self.engine.probe_http(
            f"{origin}/api/notes/{note_id}",
            budget_seconds=_remaining(deadline, self.budgets["assertions_seconds"], phase="c_store_absence", clock=self._clock),
        )
        absence_verified = absent_resp["status"] == 404 and (absent_resp.get("json") or {}).get("found") is False

        # 2. Write synthetic note once
        write_resp = self.engine.probe_http(
            f"{origin}/api/notes",
            method="POST",
            payload={"id": note_id, "title": "C-store", "text": note_text},
            budget_seconds=_remaining(deadline, self.budgets["assertions_seconds"], phase="c_store_write", clock=self._clock),
        )
        written_once = write_resp["status"] in (200, 201) and (write_resp.get("json") or {}).get("id") == note_id

        # 3. Initial read on same client
        read1 = self.engine.probe_http(
            f"{origin}/api/notes/{note_id}",
            budget_seconds=_remaining(deadline, self.budgets["assertions_seconds"], phase="c_store_read1", clock=self._clock),
        )
        r1j = read1.get("json") or {}
        initial_matches = read1["status"] == 200 and r1j.get("found") is True and r1j.get("text") == note_text

        # 4. Dispose volatile client/adapter and reconnect independently to the datastore
        # Never fall back to the app origin, which could read volatile app memory.
        ds = (self._journal or {}).get("resources", {}).get("datastore") or {}
        ds_id = ds.get("id")
        ds_url = ds.get("internal_url")
        probe_budget = _remaining(deadline, self.budgets["assertions_seconds"], phase="c_store_reconnect", clock=self._clock)
        probe_fn = getattr(self.engine, "probe_datastore_note", None)
        if callable(probe_fn) and ds_id:
            read2 = probe_fn(ds_id, note_id, budget_seconds=probe_budget)
        elif ds_url and ds_url.startswith("http://127.0.0.1:"):
            read2 = self.engine.probe_http(
                f"{ds_url}/notes/{note_id}",
                budget_seconds=probe_budget,
            )
        else:
            raise LifecycleError(
                "direct datastore reconnect probe unavailable (refusing volatile app fallback)",
                code="datastore_probe_unavailable",
            )
        r2j = read2.get("json") or {}
        found_after = read2["status"] == 200 and r2j.get("found") is True
        same_id = bool(found_after and r2j.get("id") == note_id)
        text_after = r2j.get("text") if found_after else None
        return {
            "absence_verified": absence_verified,
            "written_once": written_once,
            "initial_read_matches": initial_matches,
            "found_after_reconnect": found_after,
            "same_id": same_id,
            "text": text_after,
            "reconnect_verified": bool(absence_verified and written_once and initial_matches and found_after and same_id and text_after == note_text),
        }

    def teardown(self, handle, *, deadline_monotonic):
        if self._journal is None:
            return {"cleanup_status": "clean", "unresolved_obligations": [], "removed": [], "remaining": []}
        run_id = self._journal["run_id"]
        owner_nonce = self._journal["owner_nonce"]
        res = self._journal["resources"]
        self._journal["state"] = "tearing_down"
        self._save_journal()

        removed = []
        unresolved = []
        # Reverse dependency order: app -> datastore -> volume -> network
        steps = []
        if res.get("app"):
            steps.append(("container", res["app"]["id"]))
        if res.get("datastore"):
            steps.append(("container", res["datastore"]["id"]))
        if res.get("volume"):
            steps.append(("volume", res["volume"]["id"]))
        if res.get("network"):
            steps.append(("network", res["network"]["id"]))

        for kind, rid in steps:
            try:
                budget = _remaining(deadline_monotonic, self.budgets["teardown_seconds"], phase=f"teardown_{kind}", clock=self._clock)
                if kind == "container":
                    self.engine.stop_container(rid, budget_seconds=budget)
                    self.engine.remove_container(rid, budget_seconds=budget)
                elif kind == "volume":
                    self.engine.remove_volume(rid, budget_seconds=budget)
                elif kind == "network":
                    self.engine.remove_network(rid, budget_seconds=budget)
                removed.append({"kind": kind, "id": rid})
            except InterruptionError:
                self._journal["unresolved_effects"].append({"kind": kind, "id": rid, "reason": "interrupted"})
                self._save_journal()
                raise
            except Exception as exc:
                obligation = {
                    "kind": kind,
                    "count": 1,
                    "status": "unresolved",
                    "recovery_ref": f"journal:{self._journal_path}#{kind}:{rid}",
                }
                validate_v2("unresolved-obligation", obligation)
                unresolved.append(obligation)
                self._journal["unresolved_effects"].append({"kind": kind, "id": rid, "error": str(exc)})

        try:
            verify_budget = _remaining(deadline_monotonic, self.budgets["teardown_seconds"], phase="teardown_verify", clock=self._clock)
            remaining_owned = self._discover_exact_owned(
                run_id,
                owner_nonce,
                budget_seconds=verify_budget,
            )
        except InterruptionError:
            self._journal["unresolved_effects"].append({"kind": "discovery", "id": run_id, "reason": "interrupted"})
            self._save_journal()
            raise
        except Exception as exc:
            remaining_owned = {"containers": [], "volumes": [], "networks": []}
            obligation = {
                "kind": "discovery",
                "count": 1,
                "status": "unresolved",
                "recovery_ref": f"journal:{self._journal_path}#reconcile",
            }
            validate_v2("unresolved-obligation", obligation)
            unresolved.append(obligation)
            self._journal["unresolved_effects"].append({"kind": "discovery", "id": run_id, "error": str(exc)})

        # Recover any leftover exact-owned resources not yet tracked in recorded steps.
        if (
            self._journal.get("state") == "replace_failed_reconcile_required"
            and (remaining_owned["containers"] or remaining_owned["volumes"] or remaining_owned["networks"])
        ):
            for kind, bucket in (("container", "containers"), ("volume", "volumes"), ("network", "networks")):
                for item in remaining_owned[bucket]:
                    rid = item["id"]
                    try:
                        budget = _remaining(deadline_monotonic, self.budgets["teardown_seconds"], phase=f"teardown_recover_{kind}", clock=self._clock)
                        if kind == "container":
                            self.engine.stop_container(rid, budget_seconds=budget)
                            self.engine.remove_container(rid, budget_seconds=budget)
                        elif kind == "volume":
                            self.engine.remove_volume(rid, budget_seconds=budget)
                        elif kind == "network":
                            self.engine.remove_network(rid, budget_seconds=budget)
                        removed.append({"kind": kind, "id": rid})
                    except Exception as exc:
                        self._journal["unresolved_effects"].append({"kind": kind, "id": rid, "error": str(exc)})
            try:
                verify_budget = _remaining(deadline_monotonic, self.budgets["teardown_seconds"], phase="teardown_recover_verify", clock=self._clock)
                remaining_owned = self._discover_exact_owned(run_id, owner_nonce, budget_seconds=verify_budget)
            except Exception as exc:
                self._journal["unresolved_effects"].append({"kind": "discovery", "id": run_id, "error": str(exc)})

        leftover_count = (
            len(remaining_owned["containers"])
            + len(remaining_owned["volumes"])
            + len(remaining_owned["networks"])
        )
        if leftover_count > 0 and not unresolved:
            obligation = {
                "kind": "container_leftover",
                "count": leftover_count,
                "status": "unresolved",
                "recovery_ref": f"journal:{self._journal_path}#reconcile",
            }
            validate_v2("unresolved-obligation", obligation)
            unresolved.append(obligation)

        cleanup_status = "unresolved" if unresolved else "clean"
        if isinstance(handle, dict) and cleanup_status == "clean":
            handle["status"] = "released"
        self._journal["state"] = "torn_down" if cleanup_status == "clean" else "cleanup_unresolved"
        self._save_journal()
        return {
            "cleanup_status": cleanup_status,
            "unresolved_obligations": unresolved,
            "removed": removed,
            "remaining": remaining_owned,
        }

    def reconcile(self, journal_path):
        """New-process safe reconciliation: remove ONLY resources proven owned by exact run_id + owner_nonce."""
        data = loads_strict(read_regular(str(journal_path)))
        if data.get("schema") != JOURNAL_SCHEMA:
            raise LifecycleError("invalid container journal schema", code="invalid_journal")
        binding = data.get("docker_context_sha256")
        if "docker_context_sha256" in data:
            if not isinstance(binding, str) or not _HEX64_RE.fullmatch(binding):
                raise LifecycleError("invalid Docker context binding in journal", code="invalid_journal")
            if not isinstance(self.engine, DockerEngine):
                raise LifecycleError("Docker engine required to reconcile a Docker context binding", code="invalid_engine")
        run_id = data["run_id"]
        owner_nonce = data["owner_nonce"]
        deadline_monotonic = float(self._clock()) + float(self.budgets["teardown_seconds"])

        def discover_owned(phase):
            if binding is not None:
                self.engine._bind_daemon(binding)
            budget = _remaining(
                deadline_monotonic, self.budgets["teardown_seconds"], phase=phase, clock=self._clock,
            )
            return self._discover_exact_owned(run_id, owner_nonce, budget_seconds=budget)

        removed = []
        unresolved = []

        def record_discovery_failure(exc):
            obligation = {
                "kind": "discovery",
                "count": 1,
                "status": "unresolved",
                "recovery_ref": f"journal:{journal_path}#reconcile",
            }
            validate_v2("unresolved-obligation", obligation)
            unresolved.append(obligation)
            effect = {"kind": "discovery", "id": run_id, "error": str(exc)}
            if isinstance(exc, LifecycleError):
                effect["code"] = exc.code
            data.setdefault("unresolved_effects", []).append(effect)

        owned = {"containers": [], "volumes": [], "networks": []}
        try:
            owned = discover_owned("reconcile_discover")
        except Exception as exc:
            record_discovery_failure(exc)

        # Reverse order: containers -> volumes -> networks
        for kind, bucket in (("container", "containers"), ("volume", "volumes"), ("network", "networks")):
            for item in owned[bucket]:
                rid = item["id"]
                try:
                    budget = _remaining(deadline_monotonic, self.budgets["teardown_seconds"], phase=f"reconcile_{kind}", clock=self._clock)
                    if kind == "container":
                        self.engine.stop_container(rid, budget_seconds=budget)
                        self.engine.remove_container(rid, budget_seconds=budget)
                    elif kind == "volume":
                        self.engine.remove_volume(rid, budget_seconds=budget)
                    elif kind == "network":
                        self.engine.remove_network(rid, budget_seconds=budget)
                    removed.append({"kind": kind, "id": rid})
                except Exception as exc:
                    obligation = {
                        "kind": kind,
                        "count": 1,
                        "status": "unresolved",
                        "recovery_ref": f"journal:{journal_path}#{kind}:{rid}",
                    }
                    validate_v2("unresolved-obligation", obligation)
                    unresolved.append(obligation)
                    data.setdefault("unresolved_effects", []).append({"kind": kind, "id": rid, "error": str(exc)})

        remaining = {"containers": [], "volumes": [], "networks": []}
        try:
            remaining = discover_owned("reconcile_verify")
        except Exception as exc:
            record_discovery_failure(exc)

        leftover_count = (
            len(remaining["containers"]) + len(remaining["volumes"]) + len(remaining["networks"])
        )
        cleanup_status = "unresolved" if (unresolved or leftover_count > 0) else "clean"
        record = {
            "reconciled_at": now_iso(),
            "run_id": run_id,
            "owner_nonce": owner_nonce,
            "removed": removed,
            "remaining": remaining,
            "cleanup_status": cleanup_status,
            "unresolved_obligations": unresolved,
        }
        data.setdefault("reconciliations", []).append(record)
        data["state"] = "reconciled_clean" if cleanup_status == "clean" else "reconcile_unresolved"
        data["updated_at"] = now_iso()
        write_atomic(str(journal_path), canon(data), mode=0o600)
        return record


def _write_evidence(evidence_dir, raw_bytes, suffix):
    sanitized = sanitize_bytes(raw_bytes)
    digest = sha256_bytes(sanitized)
    target = evidence_dir / f"{digest}.{suffix}"
    if not target.exists():
        write_atomic(str(target), sanitized, mode=0o600)
    return {"path": f"evidence/{digest}.{suffix}", "sha256": digest, "size": len(sanitized)}


def _compute_verdict(checks, cleanup_status):
    if not checks:
        return "incomplete"
    if any(c["status"] == "failed" and c["required"] for c in checks):
        return "failed"
    if any(c["status"] != "passed" and c["required"] for c in checks):
        return "incomplete"
    if cleanup_status == "unresolved":
        return "incomplete"
    if any(c["status"] == "not_run" for c in checks):
        return "incomplete"
    return "passed"


def run_container_service_plan(plan, bundle_dir, captures_dir=None, *, engine=None, journal_path=None):
    """Execute a v2 plan against `container-service/1` and return the standard runner payload."""
    if not isinstance(plan, dict):
        raise QAError("plan must be an object", code="invalid_plan")
    checks = plan.get("checks")
    if not isinstance(checks, list) or not (1 <= len(checks) <= MAX_CHECKS):
        raise QAError(f"plan must contain 1..{MAX_CHECKS} checks", code="invalid_plan")

    runtime_profile = plan.get("runtime_profile") if isinstance(plan.get("runtime_profile"), dict) else {}
    subject = plan.get("subject") if isinstance(plan.get("subject"), dict) else {}
    artifact = subject.get("artifact") if isinstance(subject.get("artifact"), dict) else {}
    mode = runtime_profile.get("mode") or subject.get("label") or "B"
    platform = artifact.get("platform") or FIRST_QUALIFICATION_PLATFORM
    image_digest = artifact.get("expected_sha256")
    if not image_digest:
        raise LifecycleError(
            "container-service/1 requires artifact.expected_sha256 (digest-pinned image)",
            code="missing_image_digest",
        )
    budgets = {**DEFAULT_BUDGETS, **(runtime_profile.get("budgets") or {})}

    if engine is None:
        if runtime_profile.get("engine") == "local_socket":
            engine = LocalSocketEngine(
                mode=mode,
                platform=platform,
                fixture_dir=runtime_profile.get("fixture_dir"),
            )
        else:
            engine = DockerEngine()

    bundle_path = Path(bundle_dir)
    evidence_dir = bundle_path / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)

    run_t0 = time.monotonic()
    run_started_at = now_iso()
    deadline = run_t0 + float(budgets["total_seconds"])
    controller = ContainerLifecycleController(engine, journal_path=journal_path, budgets=budgets)

    handle = None
    start_error = None
    try:
        handle = controller.start_service(
            run_id=str(plan.get("run_key") or uuid.uuid4().hex[:16]),
            operation_id=str(plan.get("operation_id") or "op-container"),
            subject_digest=str(plan.get("subject_digest") or image_digest),
            scope=str(plan.get("scope") or "story"),
            image_digest=image_digest,
            platform=platform,
            deadline_monotonic=deadline,
            fixture_config={"mode": mode, "archive_path": runtime_profile.get("archive_path")},
        )
    except Exception as exc:
        start_error = exc

    check_receipts = []
    evidence_by_path = {}
    for check in checks:
        check_id = check["id"]
        expected = deepcopy(check.get("expected") or {})
        setup = check.get("setup") if isinstance(check.get("setup"), dict) else {}
        check_t0 = time.monotonic()
        started_at = now_iso()
        status = "passed"
        reported_status = "passed"
        exit_code = 0
        reason = None
        observed = {}
        effects = []

        if start_error is not None:
            status = "blocked"
            reported_status = "blocked"
            exit_code = None
            reason = getattr(start_error, "code", "service_start_failed")
        else:
            kind = setup.get("container_check") or check_id
            obs_override_reason = None
            if kind in ("C-store", "CHK-store-reconnect") or "store" in kind.lower():
                res = controller.run_c_store(handle, note_text=str(expected.get("body", expected.get("text", "c-store-note"))), deadline_monotonic=deadline)
                if "found_after_reconnect" in expected:
                    observed = {
                        "body": res["text"],
                        "found_after_reconnect": res["found_after_reconnect"],
                        "reconnect_verified": res["reconnect_verified"],
                    }
                else:
                    observed = {
                        "found": res["found_after_reconnect"],
                        "same_id": res["same_id"],
                        "text": res["text"],
                    }
                    if not res.get("reconnect_verified") and expected.get("found") is True:
                        obs_override_reason = "incomplete_c_store_observation"
            elif kind in ("C-restart", "CHK-restart-survive") or "restart" in kind.lower():
                note_id = f"crestart-{uuid.uuid4().hex[:12]}"
                text = str(expected.get("text", expected.get("body", "persistent-note-body")))
                write_r = engine.probe_http(
                    f"{handle['origin']}/api/notes",
                    method="POST",
                    payload={"id": note_id, "title": "C-restart", "text": text},
                    budget_seconds=_remaining(deadline, budgets["assertions_seconds"], phase="c_restart_write"),
                )
                write_ok = (
                    write_r["status"] in (200, 201)
                    and (write_r.get("json") or {}).get("id") == note_id
                )
                if not write_ok:
                    status = "failed"
                    reported_status = "passed"
                    exit_code = 0
                    reason = "missing_required_observation"
                    observed = {}
                else:
                    handle = controller.replace_service(handle, deadline_monotonic=deadline)
                    after = engine.probe_http(
                        f"{handle['origin']}/api/notes/{note_id}",
                        budget_seconds=_remaining(deadline, budgets["assertions_seconds"], phase="c_restart_read"),
                    )
                    aj = after.get("json") or {}
                    observed = {
                        "found": bool(after["status"] == 200 and aj.get("found") is True),
                        "same_id": bool(after["status"] == 200 and aj.get("same_id") is True),
                        "text": aj.get("text") if after["status"] == 200 else None,
                    }
            else:
                note_id = f"csave-{uuid.uuid4().hex[:12]}"
                text = str(expected.get("text", expected.get("body_after_reload", "saved-note-body")))
                write_r = engine.probe_http(
                    f"{handle['origin']}/api/notes",
                    method="POST",
                    payload={"id": note_id, "title": "C-save", "text": text},
                    budget_seconds=_remaining(deadline, budgets["assertions_seconds"], phase="c_save_write"),
                )
                read_r = engine.probe_http(
                    f"{handle['origin']}/api/notes/{note_id}",
                    budget_seconds=_remaining(deadline, budgets["assertions_seconds"], phase="c_save_read"),
                )
                rj = read_r.get("json") or {}
                if "body_after_reload" in expected:
                    observed = {
                        "body_after_reload": rj.get("text") if read_r["status"] == 200 else None,
                        "confirmation_text": (write_r.get("json") or {}).get("status"),
                        "stable_id": bool(read_r["status"] == 200 and rj.get("same_id") is True),
                    }
                    if write_r["status"] not in (200, 201):
                        obs_override_reason = "missing_required_observation"
                else:
                    observed = {
                        "found": bool(read_r["status"] == 200 and rj.get("found") is True),
                        "same_id": bool(read_r["status"] == 200 and rj.get("same_id") is True),
                        "text": rj.get("text") if read_r["status"] == 200 else None,
                    }

            if status == "passed":
                from . import validate_required_observations

                obs_ok, obs_status, obs_reason = validate_required_observations(check, expected, observed)
                if not obs_ok:
                    status = obs_status
                    reported_status = "passed" if obs_status == "failed" else reported_status
                    exit_code = 0 if obs_status == "failed" else exit_code
                    reason = obs_reason
                elif obs_override_reason is not None:
                    status = "failed"
                    reported_status = "passed"
                    exit_code = 0
                    reason = obs_override_reason

        stdout_file = _write_evidence(
            evidence_dir,
            canon({"check_id": check_id, "status": reported_status, "observed": observed, "reason": reason}),
            "stdout.log",
        )
        stderr_file = _write_evidence(evidence_dir, f"{reason}\n".encode("utf-8") if reason else b"", "stderr.log")
        evidence_by_path[stdout_file["path"]] = stdout_file
        evidence_by_path[stderr_file["path"]] = stderr_file

        receipt = validate_v2(
            "check-receipt-v2",
            {
                "id": check_id,
                "check_spec_sha256": normalized_sha(check),
                "criterion_ids": list(check.get("criterion_ids") or []),
                "required": bool(check.get("required", True)),
                "started_at": started_at,
                "ended_at": now_iso(),
                "exit_code": exit_code,
                "timeout": False,
                "output_capped": False,
                "expected": expected,
                "observed": observed,
                "effects": effects,
                "reported_status": reported_status,
                "status": status,
                "reason": reason,
                "stdout": stdout_file,
                "stderr": stderr_file,
            },
        )
        receipt_with_meta = dict(receipt)
        receipt_with_meta["profile_id"] = PROFILE_ID
        receipt_with_meta["elapsed_seconds"] = max(0.0, time.monotonic() - check_t0)
        check_receipts.append(receipt_with_meta)

    teardown_res = controller.teardown(handle, deadline_monotonic=time.monotonic() + float(budgets["teardown_seconds"]))
    cleanup_status = teardown_res["cleanup_status"]
    unresolved_obligations = teardown_res["unresolved_obligations"]

    img_info = controller._last_image_info or {}
    observed_sha = _extract_digest_hex(img_info.get("runtime_image_id") or "") if img_info else None
    observed_artifact = validate_v2(
        "observed-artifact",
        {
            "kind": artifact.get("kind") or "container_image",
            "os_arch": img_info.get("platform") or platform,
            "algorithm": "sha256",
            "digest_scope": artifact.get("digest_scope") or "oci_image",
            "observed_artifact_sha256": observed_sha,
            "reason": None if observed_sha else getattr(start_error, "code", "image_not_observed"),
            "image_details": {
                "archive_sha256": img_info.get("archive_sha256"),
                "index_digest": img_info.get("index_digest"),
                "manifest_digest": img_info.get("manifest_digest"),
                "config_digest": img_info.get("config_digest"),
                "runtime_image_id": img_info.get("runtime_image_id"),
            }
            if img_info
            else None,
        },
    )

    counts = validate_v2("counts", counts_of(check_receipts))
    execution_status = "not_run" if all(c["status"] == "not_run" for c in check_receipts) else "completed"
    verdict = _compute_verdict(check_receipts, cleanup_status)

    return {
        "checks": check_receipts,
        "observed_artifact": observed_artifact,
        "cleanup_status": cleanup_status,
        "unresolved_obligations": unresolved_obligations,
        "captures": [],
        "counts": counts,
        "verdict": verdict,
        "execution_status": execution_status,
        "runner_sha256": _runner_sha256(),
        "started_at": run_started_at,
        "ended_at": now_iso(),
        "elapsed_seconds": max(0.0, time.monotonic() - run_t0),
        "candidate_unchanged": True if subject.get("source_qualified") else None,
        "evidence_files": [evidence_by_path[p] for p in sorted(evidence_by_path)],
        "journal_path": controller.journal_path,
    }


__all__ = [
    "AmbiguousCreateError",
    "BudgetExceededError",
    "ContainerEngine",
    "ContainerLifecycleController",
    "DEFAULT_BUDGETS",
    "DockerEngine",
    "FIRST_QUALIFICATION_PLATFORM",
    "FakeContainerEngine",
    "InterruptionError",
    "JOURNAL_SCHEMA",
    "LocalSocketEngine",
    "OWNER_LABEL_NONCE",
    "OWNER_LABEL_ROLE",
    "OWNER_LABEL_RUN_ID",
    "PROFILE_DESCRIPTOR",
    "PROFILE_ID",
    "PROFILE_SCHEMA_DEF",
    "build_profile_descriptor",
    "default_hardening",
    "run_container_service_plan",
]
