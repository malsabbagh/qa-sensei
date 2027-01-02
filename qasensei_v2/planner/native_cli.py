"""Native planner CLI admission and wire codecs. No HTTP/provider fallback."""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import stat
from tempfile import TemporaryDirectory
import time

from ..common import QAError, canon, loads_strict
from ..outbound_privacy import PrivacyRefusal, current_privacy
from . import native_codex
from .native_process import configured_version, fingerprint_executable, reported_usage, run_bounded


def resolve_profile(provider, options, reasoning, env):
    if provider == "codex":
        return {"provider": provider, **native_codex.resolve_profile(options, reasoning, env)}
    if set(options) - {"executable", "version"}:
        raise QAError(f"unsupported {provider} native profile option", code="invalid_routing_config")
    if reasoning is not None:
        raise QAError(f"no explicit reasoning option has been admitted for {provider}",
                      code="unsupported_reasoning")
    if os.name != "posix":
        raise QAError(f"{provider} requires POSIX", code="unavailable_route")
    binary = "gemini" if provider == "gemini-cli" else "muse"
    expected_version = configured_version(options, provider)
    program = options.get("executable")
    if program is None:
        program = shutil.which(binary, path=env.get("PATH", os.defpath))
    if not isinstance(program, str) or not Path(program).is_absolute():
        raise QAError(f"configure an absolute {binary} CLI executable", code="unavailable_route")
    try:
        executable = Path(program).resolve(strict=True)
        if not executable.is_file() or not os.access(executable, os.X_OK):
            raise OSError
    except (OSError, ValueError) as exc:
        raise QAError(f"the configured {binary} CLI is unavailable", code="unavailable_route") from exc
    return {"provider": provider, "executable": str(executable), "account_home": None,
            "executable_sha256": fingerprint_executable(executable), "version": expected_version,
            "effort": None}


def public_profile(profile):
    provider = profile["provider"]
    if provider == "codex":
        return native_codex.public_profile(profile)
    return {"adapter": "gemini-headless-json/1" if provider == "gemini-cli" else "muse-exec-jsonl/1",
            "expected_version": profile["version"], "executable_sha256": profile["executable_sha256"],
            "runtime_status": "offline_contract" if provider == "gemini-cli" else "native_context_qualification_required"}


def profile_binding(profile):
    from ..common import normalized_sha

    return {**public_profile(profile), "local_profile_sha256": normalized_sha(
        [profile["executable"], profile["account_home"]],
    )}


def _env(cwd, key=None):
    result = {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(cwd),
              "GEMINI_CLI_HOME": str(cwd), "XDG_CONFIG_HOME": str(cwd / "config"),
              "XDG_CACHE_HOME": str(cwd / "cache"), "TMPDIR": str(cwd),
              "CI": "1", "TERM": "dumb", "NO_COLOR": "1"}
    if key is not None:
        result["GEMINI_API_KEY"] = key
    return result


def _assert_binary(profile):
    if fingerprint_executable(profile["executable"]) != profile["executable_sha256"]:
        raise QAError("the admitted planner CLI executable changed", code="unavailable_route")


def preflight(profile, timeout):
    if current_privacy() is not None:
        raise PrivacyRefusal("native CLI workspace and provider wire are not verifiable")
    provider = profile["provider"]
    if timeout <= 0:
        raise QAError("planner deadline expired before executable preflight", code="deadline_exceeded")
    if provider == "codex":
        native_codex.preflight(profile, timeout)
        return
    if provider == "muse":
        raise QAError("Muse Wonder Full live admission is held: this version does not prove native personal-context exclusion",
                      code="unavailable_route")
    if not os.environ.get("GEMINI_CLI_API_KEY"):
        raise QAError("missing dedicated GEMINI_CLI_API_KEY for the Gemini CLI route", code="missing_credentials")
    _assert_binary(profile)
    with TemporaryDirectory(prefix="qa-gemini-cli-preflight-") as tmp:
        cwd = Path(tmp).resolve()
        raw, status, failure = run_bounded([profile["executable"], "--version"], cwd=cwd,
             env=_env(cwd), payload=b"", deadline=time.monotonic() + min(timeout, 15),
             cap=8192, include_stderr=True)
        if status or failure or raw.strip() != profile["version"].encode("ascii"):
            raise QAError("Gemini CLI did not prove the admitted version", code="unavailable_route")


def _write_private_json(path: Path, data: dict) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as exc:
        raise QAError("failed to write private Gemini CLI settings", code="unavailable_route") from exc
    try:
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(canon(data))
    except OSError as exc:
        raise QAError("failed to write private Gemini CLI settings", code="unavailable_route") from exc


def _gemini_settings(cwd, model):
    """Same single-model, no-tool offline-tested contract as the Manager planner."""
    cfg = cwd / ".gemini"
    if cfg.is_symlink():
        raise QAError("Gemini CLI settings directory must not be a symlink", code="unavailable_route")
    cfg.mkdir(mode=0o700, exist_ok=True)
    try:
        st = os.lstat(cfg)
        resolved_cfg = cfg.resolve(strict=True)
        resolved_cwd = cwd.resolve(strict=True)
    except OSError as exc:
        raise QAError("Gemini CLI settings directory could not be verified", code="unavailable_route") from exc
    if (
        not stat.S_ISDIR(st.st_mode)
        or (hasattr(os, "getuid") and st.st_uid != os.getuid())
        or resolved_cfg != resolved_cwd / ".gemini"
    ):
        raise QAError("Gemini CLI settings directory failed safety check", code="unavailable_route")
    os.chmod(cfg, 0o700)
    states = ("terminal", "transient", "not_found", "unknown")
    only_model = [{"model": model, "isLastResort": True, "maxAttempts": 1,
                   "actions": dict.fromkeys(states, "prompt"),
                   "stateTransitions": dict.fromkeys(states, "terminal")}]
    settings = {
        "model": {"name": model, "maxSessionTurns": 1,
                  "disableLoopDetection": True, "skipNextSpeakerCheck": True},
        "modelConfigs": {"modelChains": dict.fromkeys(
            ("preview", "auto-preview", "default", "auto-default", "lite"), only_model)},
        "experimental": {"enableAgents": False, "dynamicModelConfiguration": True},
        "tools": {"core": []}, "mcpServers": {}, "advanced": {"ignoreLocalEnv": True},
        "security": {"auth": {"selectedType": "gemini-api-key"}},
        "billing": {"overageStrategy": "never"}, "privacy": {"usageStatisticsEnabled": False},
    }
    _write_private_json(cfg / "settings.json", settings)
    _write_private_json(cfg / "trustedFolders.json", {str(cwd): "TRUST_FOLDER"})


def parse_gemini(raw, model):
    reply = loads_strict(raw)
    if not isinstance(reply, dict) or reply.get("error") is not None or reply.get("warnings"):
        raise QAError("Gemini CLI returned an invalid terminal envelope", code="invalid_provider_response")
    session = reply.get("session_id")
    text, stats = reply.get("response"), reply.get("stats")
    if not isinstance(session, str) or not session or not isinstance(text, str) or not text.strip() or not isinstance(stats, dict):
        raise QAError("Gemini CLI provided no usable response or statistics", code="invalid_provider_response")
    models, tools = stats.get("models"), stats.get("tools")
    if (not isinstance(models, dict) or not models or not isinstance(tools, dict)
            or type(tools.get("totalCalls")) is not int or tools["totalCalls"] != 0):
        raise QAError("Gemini CLI did not provide model statistics with zero tool calls",
                      code="invalid_provider_response")
    # Only a terminal provider modelVersion attached to the response attributes
    # its text. Stock headless JSON can omit it. Session statistics are totals
    # and can include utility models, so retain them independently of attribution.
    observed = reply.get("modelVersion")
    usage = _gemini_usage(models.values())
    if not isinstance(observed, str) or not observed.strip() or observed == "unknown":
        return "", "unknown", {**usage, "finish_reason": "incomplete"}
    if observed != model:
        return "", observed, {**usage, "finish_reason": "incomplete"}
    evidence = models.get(observed)
    api = evidence.get("api") if isinstance(evidence, dict) else None
    if (not isinstance(api, dict) or type(api.get("totalRequests")) is not int or api["totalRequests"] != 1
            or type(api.get("totalErrors")) is not int or api["totalErrors"] != 0):
        return "", observed, {**usage, "finish_reason": "incomplete"}
    return text, observed, {**usage, "finish_reason": "stop"}


def _gemini_usage(model_rows):
    input_tokens = output_tokens = 0
    for row in model_rows:
        counts = row.get("tokens") if isinstance(row, dict) else None
        if not isinstance(counts, dict):
            return reported_usage()
        prompt, candidates, thoughts, total = (
            counts.get("prompt"), counts.get("candidates"), counts.get("thoughts", 0), counts.get("total"),
        )
        if (not all(type(n) is int and n >= 0 for n in (prompt, candidates, thoughts, total))
                or prompt + candidates + thoughts != total):
            return reported_usage()
        input_tokens += prompt
        output_tokens += candidates + thoughts
    return reported_usage({"input_tokens": input_tokens, "output_tokens": output_tokens})


def parse_muse(raw):
    """Offline exec JSONL decoder. Model identity and cost remain unknown."""
    command = None
    session = None
    started = ended = False
    task_ids = set()
    seq = 0
    answer = None
    allowed = {"runtime.command.accepted", "session.run.linked", "turn.input.user",
               "run.lifecycle.started", "task.stream.linked", "task.lifecycle.proposed",
               "task.lifecycle.accepted", "task.lifecycle.scheduled", "task.lifecycle.side_effect_intent",
               "task.lifecycle.started", "task.lifecycle.completed", "run.output.delta",
               "run.terminal.completed"}
    for line in raw.splitlines():
        try:
            event = loads_strict(line)
        except QAError as exc:
            raise QAError("Muse returned a malformed JSONL event", code="invalid_provider_response") from exc
        if not isinstance(event, dict) or ended or event.get("schema_version") != 1:
            raise QAError("invalid Muse terminal framing", code="invalid_provider_response")
        stream = event.get("stream")
        kind = event.get("payload_type")
        detail = event.get("payload")
        if (not isinstance(kind, str) or kind not in allowed or not isinstance(detail, dict) or not isinstance(stream, dict)
                or stream.get("kind") != "session" or not isinstance(stream.get("id"), str)
                or type(event.get("sequence")) is not int or event["sequence"] != seq + 1):
            raise QAError("unexpected Muse session event", code="invalid_provider_response")
        seq += 1
        if seq == 1:
            session = stream["id"]
            command = detail.get("command_id")
            if kind != "runtime.command.accepted" or not isinstance(command, str) or not command:
                raise QAError("Muse turn is missing its command identity", code="invalid_provider_response")
        if stream["id"] != session or detail.get("command_id") != command:
            raise QAError("mixed Muse session/command evidence", code="invalid_provider_response")
        nested = detail.get("event", {})
        if kind == "task.lifecycle.proposed":
            if not isinstance(nested, dict) or not str(nested.get("task_kind", "")).startswith("model."):
                raise QAError("unexpected Muse non-model task", code="invalid_provider_response")
            task_id = detail.get("task_id")
            if not isinstance(task_id, str) or not task_id:
                raise QAError("Muse task identity is missing", code="invalid_provider_response")
            task_ids.add(task_id)
        if kind == "run.lifecycle.started":
            if started:
                raise QAError("Muse started more than one run", code="invalid_provider_response")
            started = True
        if kind == "run.terminal.completed":
            ended = started and detail.get("terminal") == "completed"
            answer = detail.get("text")
    if (not raw.endswith(b"\n") or not ended or len(task_ids) != 1 or None in task_ids
            or not isinstance(answer, str) or not answer.strip()):
        raise QAError("Muse did not complete one textual model turn", code="invalid_provider_response")
    return answer, "unknown", {**reported_usage(), "finish_reason": "stop"}


def stdin_payload(route, messages):
    if route["provider"] == "codex":
        return native_codex.stdin_payload(messages)
    return (messages[0]["content"] + "\n\n" + messages[1]["content"] + "\n").encode("utf-8")


def call(route, messages, *, before_launch=None, _emit_observer=True):
    if current_privacy() is not None:
        raise PrivacyRefusal("native CLI workspace and provider wire are not verifiable")
    profile = route["_native_cli"]
    provider = profile["provider"]
    if provider == "codex":
        return native_codex.native_call(
            {**route, "_native_codex": profile}, messages,
            **({"before_launch": before_launch} if before_launch else {}),
        )
    if provider == "muse":
        raise QAError("Muse native personal-context qualification required", code="unavailable_route")
    _assert_binary(profile)
    key = os.environ.get("GEMINI_CLI_API_KEY")
    if not key:
        raise QAError("missing dedicated GEMINI_CLI_API_KEY", code="missing_credentials")
    deadline = time.monotonic() + route["timeout_seconds"]
    with TemporaryDirectory(prefix="qa-gemini-cli-turn-") as tmp:
        cwd = Path(tmp).resolve()
        _gemini_settings(cwd, route["model"])
        argv = [profile["executable"], "--output-format", "json", "--model", route["model"],
                "--prompt", "Use only the supplied input. Return one JSON object without tools."]
        # Gemini uses stderr for CLI diagnostics, including on successful runs.
        # The machine contract is exit status plus the complete stdout envelope.
        if not _emit_observer:
            launch_hook = before_launch
        else:
            from ..runtime_observer import record_runtime_event

            def launch_hook():
                if before_launch is not None:
                    before_launch()
                record_runtime_event(
                    "dispatch",
                    boundary="qasensei_v2.planner.native_cli.call",
                    stage=route.get("stage"),
                    details={"provider": provider, "model": route.get("model")},
                )

        raw, status, failure = run_bounded(argv, cwd=cwd, env=_env(cwd, key), payload=stdin_payload(route, messages),
                 deadline=deadline, cap=route["budget"]["effective"]["max_response_bytes"],
                 **({"before_launch": launch_hook} if launch_hook is not None else {}))
    if failure == "response_byte_limit":
        raise QAError("Gemini CLI output exceeded the admitted response size", code="response_too_large")
    if status or failure:
        raise QAError("Gemini CLI turn did not complete successfully", code="unavailable_route")
    return parse_gemini(raw, route["model"])
