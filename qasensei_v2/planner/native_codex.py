"""Pinned, stateless Codex planner transport, separate from the HTTP providers.

The operator supplies an existing dedicated ChatGPT account profile. No
credentials are copied and neither API keys nor caller workspace context are
inherited. Reuse the fixed invocation/event protocol of ManagerSensei #166.
"""
from __future__ import annotations

from hashlib import file_digest
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import subprocess
from tempfile import TemporaryDirectory
import time

from ..common import QAError, loads_strict, normalized_sha


VERSION = "0.163.0"
MODELS = frozenset({"gpt-6.2-sol", "gpt-6.3-astra"})
EFFORTS = frozenset({"low", "medium", "high", "xhigh", "max"})


def _fingerprint(program):
    try:
        with Path(program).open("rb") as source:
            return file_digest(source, "sha256").hexdigest()
    except OSError as exc:
        raise QAError("the Codex executable is unavailable", code="unavailable_route") from exc


def resolve_profile(model, options, reasoning, env):
    if os.name != "posix" or model not in MODELS:
        raise QAError("Codex planner requires POSIX and an admitted exact GPT model",
                      code="unavailable_route")
    if set(options) - {"executable", "version", "account_home", "reasoning_effort"}:
        raise QAError("unsupported native Codex profile option", code="invalid_routing_config")
    effort = reasoning if reasoning is not None else options.get("reasoning_effort")
    if ("reasoning_effort" in options or reasoning is not None) and (
        not isinstance(effort, str) or effort not in EFFORTS
        or options.get("reasoning_effort", effort) != effort
    ):
        raise QAError("unsupported or conflicting Codex reasoning effort", code="unsupported_reasoning")
    if options.get("version", VERSION) != VERSION:
        raise QAError("requested Codex version is not admitted by this profile", code="unavailable_route")
    path = options.get("executable")
    if path is None:
        path = shutil.which("codex", path=env.get("PATH", os.defpath))
    if not isinstance(path, str) or not Path(path).is_absolute():
        raise QAError("configure an absolute Codex executable path", code="unavailable_route")
    try:
        program = Path(path).resolve(strict=True)
        if not program.is_file() or not os.access(program, os.X_OK):
            raise OSError
    except (OSError, ValueError) as exc:
        raise QAError("the configured Codex executable is unavailable", code="unavailable_route") from exc
    home = options.get("account_home", env.get("CODEX_HOME"))
    if home is not None and (not isinstance(home, str) or not Path(home).is_absolute()):
        raise QAError("configure an absolute path for the existing dedicated Codex account home",
                      code="invalid_routing_config")
    return {"executable": str(program), "account_home": str(Path(home).resolve()) if home else None,
            "executable_sha256": _fingerprint(program), "version": VERSION, "effort": effort}


def public_profile(profile):
    return {"adapter": "codex-exec-jsonl/1", "executable_sha256": profile["executable_sha256"],
            "expected_version": profile["version"], "account_configured": profile["account_home"] is not None,
            "reasoning_effort": profile["effort"]}


def profile_binding(profile):
    return {**public_profile(profile), "local_profile_sha256": normalized_sha(
        [profile["executable"], profile["account_home"]],
    )}


def _home(profile):
    home = Path(profile["account_home"]) if profile["account_home"] else None
    if home is None or not home.is_dir():
        raise QAError("Codex requires an existing dedicated ChatGPT account home",
                      code="missing_credentials")
    if any(os.path.lexists(home / n) for n in ("AGENTS.md", "AGENTS.override.md", "skills")):
        raise QAError("Codex account home has personal instructions or skills; use a dedicated profile",
                      code="unavailable_route")
    return home


def _environment(cwd, home):
    return {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(cwd),
            "CODEX_HOME": str(home), "TMPDIR": str(cwd), "TERM": "dumb", "CI": "1",
            "NO_COLOR": "1"}


def _run(
    argv: list[str], *, cwd: Path, env: Mapping[str, str], payload: bytes,
    deadline: float, cap: int, include_stderr: bool = False,
) -> tuple[bytes, int, str | None]:
    """Read at most cap+1 bytes; own the child group, pipes and wall clock."""
    if deadline <= time.monotonic():
        return b"", -1, "interrupted_cli_output"
    try:
        proc = subprocess.Popen(
            argv, cwd=cwd, env=env, stdin=subprocess.PIPE if payload else subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT if include_stderr else subprocess.DEVNULL,
            start_new_session=True, bufsize=0,
        )
    except OSError as exc:
        raise QAError("the admitted planning CLI could not start", code="unavailable_route") from exc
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
                            selector.unregister(key.fd)
                            if proc.stdin is not None:
                                proc.stdin.close()
            try:
                status = proc.wait(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                return bytes(read), -1, "interrupted_cli_output"
            return bytes(read), status, "cli_input_not_delivered" if pending else None
    finally:
        # This group is created by Popen above, never inherited from Manager.
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        finally:
            if proc.stdin is not None:
                proc.stdin.close()
            if proc.stdout is not None:
                proc.stdout.close()
            proc.wait()




def _raw_usage(tokens=None):
    raw = tokens or {}
    p, c = raw.get("input_tokens"), raw.get("output_tokens")
    known = type(p) is int and type(c) is int and p >= 0 and c >= 0
    return {"input_tokens": p if known else None, "output_tokens": c if known else None,
            "total_tokens": p + c if known else None, "cost_usd": None, "known": known}


def parse_reply(raw):
    """Accept one linked terminal turn with exactly one completed assistant text."""
    state = "new"
    answer = None
    usage = None
    observed = "unknown"
    for line in raw.splitlines():
        event = loads_strict(line)
        if not isinstance(event, dict):
            raise QAError("invalid Codex JSONL event", code="invalid_provider_response")
        kind = event.get("type")
        if kind == "thread.started" and state == "new" and isinstance(event.get("thread_id"), str):
            state = "thread"
        elif kind == "turn.started" and state == "thread":
            state = "turn"
        elif kind in {"item.started", "item.updated", "item.completed"} and state == "turn":
            item = event.get("item")
            if not isinstance(item, dict) or item.get("type") not in ("reasoning", "agent_message"):
                raise QAError("Codex emitted a non-planning event", code="invalid_provider_response")
            if kind == "item.completed" and item["type"] == "agent_message":
                if answer is not None or not isinstance(item.get("text"), str):
                    raise QAError("ambiguous Codex assistant output", code="invalid_provider_response")
                answer = item["text"]
        elif kind == "turn.completed" and state == "turn":
            state = "complete"
            if isinstance(event.get("usage"), dict):
                usage = event["usage"]
            if isinstance(event.get("model"), str) and event["model"]:
                observed = event["model"]
        else:
            raise QAError("incomplete or conflicting Codex turn lifecycle", code="invalid_provider_response")
    if not raw.endswith(b"\n") or state != "complete" or not answer or not answer.strip():
        raise QAError("Codex did not complete a textual turn", code="invalid_provider_response")
    return answer, observed, {**_raw_usage(usage), "finish_reason": "stop"}


def preflight(profile, timeout):
    home = _home(profile)
    if _fingerprint(profile["executable"]) != profile["executable_sha256"]:
        raise QAError("the admitted Codex executable has changed", code="unavailable_route")
    deadline = time.monotonic() + min(timeout, 15)
    with TemporaryDirectory(prefix="qa-codex-probe-") as tmp:
        cwd = Path(tmp).resolve()
        env = _environment(cwd, home)
        cmd = [profile["executable"]]
        raw, status, failure = _run([*cmd, "--version"], cwd=cwd, env=env, payload=b"",
                                    deadline=deadline, cap=8192)
        if status != 0 or failure or not re.fullmatch(rb"codex-cli 0\.163\.0\s*", raw):
            raise QAError("the Codex executable did not prove the admitted version", code="unavailable_route")
        raw, status, failure = _run([*cmd, "login", "status"], cwd=cwd, env=env, payload=b"",
                                    deadline=deadline, cap=8192, include_stderr=True)
        if status != 0 or failure or b"Logged in using ChatGPT" not in raw.splitlines():
            raise QAError("the dedicated Codex home has no verified ChatGPT login",
                          code="missing_credentials")


def native_call(route, messages):
    profile = route["_native_codex"]
    home = _home(profile)
    if _fingerprint(profile["executable"]) != profile["executable_sha256"]:
        raise QAError("the admitted Codex executable has changed", code="unavailable_route")
    deadline = time.monotonic() + route["timeout_seconds"]
    with TemporaryDirectory(prefix="qa-codex-turn-") as tmp:
        cwd = Path(tmp).resolve()
        argv = [profile["executable"], "exec", "--json", "--ephemeral", "--ignore-user-config",
                "--ignore-rules", "--skip-git-repo-check", "--sandbox", "read-only",
                "--color", "never", "-C", str(cwd), "--model", route["model"],
                "-c", 'model_provider="openai"', "-c", 'forced_login_method="chatgpt"',
                "-c", 'approval_policy="never"', "-c", 'web_search="disabled"',
                "-c", "project_doc_max_bytes=0", "-c", "mcp_servers={}",
                "--enable", "skip_host_skill_discovery", "--disable", "apps", "--disable", "plugins",
                "--disable", "hooks", "--disable", "memories", "--disable", "multi_agent",
                "--disable", "shell_tool"]
        if profile["effort"] is not None:
            argv += ["-c", f'model_reasoning_effort="{profile["effort"]}"']
        packet = (messages[0]["content"] + "\n\n"
                  + "Use only this input and no tools. Return exactly one JSON object.\n"
                  + messages[1]["content"] + "\n").encode("utf-8")
        raw, status, failure = _run([*argv, "-"], cwd=cwd, env=_environment(cwd, home),
                                    payload=packet, deadline=deadline,
                                    cap=route["budget"]["effective"]["max_response_bytes"])
    if failure == "response_byte_limit":
        raise QAError("Codex output exceeded the admitted response size", code="response_too_large")
    if failure or status != 0:
        raise QAError("Codex turn did not complete successfully", code="unavailable_route")
    output, observed, usage = parse_reply(raw)
    if observed != "unknown" and observed != route["model"]:
        return "", observed, {**usage, "finish_reason": "incomplete"}
    return output, observed, usage
