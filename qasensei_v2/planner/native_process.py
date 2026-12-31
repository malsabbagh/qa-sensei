"""Shared bounded process and usage primitives for native planner protocols."""
from __future__ import annotations

from collections.abc import Mapping
from hashlib import file_digest
import os
from pathlib import Path
import re
import selectors
import signal
import subprocess
import time

from ..common import QAError


def configured_version(options, provider):
    """Read the version of the operator's qualified executable profile."""
    version = options.get("version")
    if not isinstance(version, str) or not re.fullmatch(r"[0-9][A-Za-z0-9.+_-]{0,127}", version):
        raise QAError(f"configure the expected CLI version in provider_options.{provider}.version",
                      code="invalid_routing_config")
    return version


def fingerprint_executable(program):
    try:
        with Path(program).open("rb") as source:
            return file_digest(source, "sha256").hexdigest()
    except OSError as exc:
        raise QAError("the native planner executable is unavailable", code="unavailable_route") from exc


def run_bounded(
    argv: list[str], *, cwd: Path, env: Mapping[str, str], payload: bytes,
    deadline: float, cap: int, include_stderr: bool = False, before_launch=None,
) -> tuple[bytes, int, str | None]:
    """Read at most cap+1 bytes; own the child group, pipes and wall clock."""
    if deadline <= time.monotonic():
        return b"", -1, "interrupted_cli_output"
    if before_launch is not None:
        before_launch()
    try:
        proc = subprocess.Popen(
            argv, cwd=cwd, env=env, stdin=subprocess.PIPE if payload else subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT if include_stderr else subprocess.DEVNULL,
            start_new_session=True, bufsize=0,
        )
    except OSError as exc:
        code = "native_launch_not_started" if before_launch is not None else "unavailable_route"
        raise QAError("the admitted planning CLI could not start", code=code) from exc
    read = bytearray()
    pending = memoryview(payload)
    try:
        with selectors.DefaultSelector() as selector:
            if proc.stdout is None:
                raise AssertionError("stdout pipe not created")
            os.set_blocking(proc.stdout.fileno(), False)
            selector.register(proc.stdout, selectors.EVENT_READ)
            if proc.stdin is not None:
                os.set_blocking(proc.stdin.fileno(), False)
                selector.register(proc.stdin, selectors.EVENT_WRITE)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return bytes(read), -1, "interrupted_cli_output"
                for key, event in selector.select(timeout=remaining):
                    if event & selectors.EVENT_READ:
                        try:
                            part = os.read(key.fd, min(65536, cap + 1 - len(read)))
                        except BlockingIOError:
                            continue
                        if not part:
                            selector.unregister(key.fileobj)
                            continue
                        read.extend(part)
                        if len(read) > cap:
                            return bytes(read), -1, "response_byte_limit"
                    elif event & selectors.EVENT_WRITE:
                        try:
                            written = os.write(key.fd, pending[:65536])
                        except BlockingIOError:
                            continue
                        except BrokenPipeError:
                            written = 0
                        pending = pending[written:]
                        if not pending or not written:
                            selector.unregister(key.fileobj)
                            if proc.stdin is not None:
                                proc.stdin.close()
            try:
                status = proc.wait(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                return bytes(read), -1, "interrupted_cli_output"
            return bytes(read), status, "cli_input_not_delivered" if pending else None
    finally:
        # Only the fresh process group created above belongs to this runner.
        try:
            if proc.returncode is None:
                os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        finally:
            if proc.stdin is not None:
                proc.stdin.close()
            if proc.stdout is not None:
                proc.stdout.close()
            try:
                proc.wait(timeout=1)
            except (OSError, subprocess.TimeoutExpired):
                pass



def reported_usage(tokens=None):
    raw = tokens or {}
    p, c = raw.get("input_tokens"), raw.get("output_tokens")
    known = type(p) is int and type(c) is int and p >= 0 and c >= 0
    return {"input_tokens": p if known else None, "output_tokens": c if known else None,
            "total_tokens": p + c if known else None, "cost_usd": None, "known": known}
