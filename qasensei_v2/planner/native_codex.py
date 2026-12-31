"""Pinned, stateless Codex planner transport, separate from the HTTP providers.

The operator supplies an existing dedicated ChatGPT account profile. No
credentials are copied and neither API keys nor caller workspace context are
inherited. Reuse the fixed invocation/event protocol of ManagerSensei #166.
"""
from __future__ import annotations

import os
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import time

from ..common import QAError, loads_strict
from .native_process import configured_version, fingerprint_executable, reported_usage, run_bounded


EFFORTS = frozenset({"low", "medium", "high", "xhigh", "max"})


def resolve_profile(options, reasoning, env):
    if os.name != "posix":
        raise QAError("Codex planner requires POSIX",
                      code="unavailable_route")
    if set(options) - {"executable", "version", "account_home", "reasoning_effort"}:
        raise QAError("unsupported native Codex profile option", code="invalid_routing_config")
    effort = reasoning if reasoning is not None else options.get("reasoning_effort")
    if ("reasoning_effort" in options or reasoning is not None) and (
        not isinstance(effort, str) or effort not in EFFORTS
        or options.get("reasoning_effort", effort) != effort
    ):
        raise QAError("unsupported or conflicting Codex reasoning effort", code="unsupported_reasoning")
    version = configured_version(options, "codex")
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
            "executable_sha256": fingerprint_executable(program), "version": version, "effort": effort}


def public_profile(profile):
    return {"adapter": "codex-exec-jsonl/1", "executable_sha256": profile["executable_sha256"],
            "expected_version": profile["version"], "account_configured": profile["account_home"] is not None,
            "reasoning_effort": profile["effort"]}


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
    env = {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(cwd),
           "CODEX_HOME": str(home), "TMPDIR": str(cwd), "TERM": "dumb", "CI": "1",
           "NO_COLOR": "1"}
    forbidden_prefixes = ("SENSEI_", "OPENAI_", "GEMINI_", "OPENROUTER_", "CODEX_API_")
    assert not any(
        key.startswith(forbidden_prefixes) or key.upper().endswith(("_API_KEY", "_TOKEN", "_SECRET"))
        for key in env
    ), "native Codex environment must not contain API or Sensei credentials"
    return env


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
        if not isinstance(kind, str):
            raise QAError("Codex event type is not a string", code="invalid_provider_response")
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
    return answer, observed, {**reported_usage(usage), "finish_reason": "stop"}


def preflight(profile, timeout):
    home = _home(profile)
    if fingerprint_executable(profile["executable"]) != profile["executable_sha256"]:
        raise QAError("the admitted Codex executable has changed", code="unavailable_route")
    deadline = time.monotonic() + min(timeout, 15)
    with TemporaryDirectory(prefix="qa-codex-probe-") as tmp:
        cwd = Path(tmp).resolve()
        env = _environment(cwd, home)
        cmd = [profile["executable"]]
        raw, status, failure = run_bounded([*cmd, "--version"], cwd=cwd, env=env, payload=b"",
                                    deadline=deadline, cap=8192)
        expected = b"codex-cli " + profile["version"].encode("ascii")
        if status != 0 or failure or raw.rstrip() != expected:
            raise QAError("the Codex executable did not prove the admitted version", code="unavailable_route")
        raw, status, failure = run_bounded([*cmd, "login", "status"], cwd=cwd, env=env, payload=b"",
                                    deadline=deadline, cap=8192, include_stderr=True)
        if status != 0 or failure or b"Logged in using ChatGPT" not in raw.splitlines():
            raise QAError("the dedicated Codex home has no verified ChatGPT login",
                          code="missing_credentials")


def stdin_payload(messages):
    return (messages[0]["content"] + "\n\n"
                  + "Use only this input and no tools. Return exactly one JSON object.\n"
                  + messages[1]["content"] + "\n").encode("utf-8")


def native_call(route, messages, *, before_launch=None):
    profile = route["_native_codex"]
    home = _home(profile)
    if fingerprint_executable(profile["executable"]) != profile["executable_sha256"]:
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
        raw, status, failure = run_bounded([*argv, "-"], cwd=cwd, env=_environment(cwd, home),
                                    payload=stdin_payload(messages), deadline=deadline,
                                    cap=route["budget"]["effective"]["max_response_bytes"],
                                    **({"before_launch": before_launch} if before_launch else {}))
    if failure == "response_byte_limit":
        raise QAError("Codex output exceeded the admitted response size", code="response_too_large")
    if failure or status != 0:
        raise QAError("Codex turn did not complete successfully", code="unavailable_route")
    output, observed, usage = parse_reply(raw)
    if observed != "unknown" and observed != route["model"]:
        return "", observed, {**usage, "finish_reason": "incomplete"}
    return output, observed, usage
