"""Single executable installed-package journey contract.

The planner checks action binding without operator fields; the compiler uses
the same binding to emit the independent observations and exact expectations.
"""
from __future__ import annotations

from ..common import QAError, normalized_sha
from ..profiles.installed_package import CORE_PROBES


__all__ = ["bind_installed_observations", "validate_installed_restart_journey"]


def _unresolved(scenario: dict, message: str):
    raise QAError(f"integration scenario {scenario['scenario_id']!r}: {message}",
                  code="unresolved_integration_scenario")


def bind_installed_observations(sc: dict, override: dict) -> tuple[list[dict], dict]:
    """Bind each required read to a specific row. No model-provided argv or shell."""
    steps = sc["steps"]
    if not isinstance(steps, list) or not steps:
        _unresolved(sc, "installed journey steps must be a nonempty list")
    names = [step["action"] for step in steps]
    if names == ["assert_json"]:
        target = steps[0]["target"]
        expected = override.get("expected")
        args = CORE_PROBES.get(target)
        if not args and target in ("retry-amplification/1", "retry-amplification-non-retryable/1"):
            mode = "non_retryable_400" if target.endswith("non-retryable/1") else "retryable_503"
            limit = expected.get("limit") if isinstance(expected, dict) else None
            if (isinstance(expected, dict) and expected.get("failure_mode") == mode
                    and expected.get("basis") == "runtime_observed_count"
                    and type(limit) is int and 1 <= limit <= 1_000_000):
                args = ["run", "--mode", mode, "--request-id", "template", "--limit", str(limit)]
        if not args or not isinstance(expected, dict) or not expected or sc["preserves_unrelated_data"]:
            _unresolved(sc, "a registered JSON probe with exact operator expectations is required")
        return [{"action": "assert_json", "op": "argv", "args": list(args), "parse_json": True}], expected

    sequence = list(steps)
    actions = []
    if sequence[0]["action"] == "arrange":
        actions.append({"action": "cli_boot", "op": "version"})
        sequence.pop(0)
    if sequence and sequence[-1]["action"] == "teardown":
        sequence.pop()
    seed = None
    if sequence and sequence[0]["action"] == "seed_data":
        seed = sequence.pop(0)["expected_effect"]
    if not sequence or sequence[0]["action"] not in ("write_note", "c_store_write"):
        _unresolved(sc, "expected an installed CLI write before reading")
    text = sequence.pop(0)["expected_effect"]
    preserve = sc["preserves_unrelated_data"] or "assert_unrelated_preserved" in names
    if seed is not None or preserve:
        seed = seed or "qa-unrelated-" + normalized_sha(sc)[:16]
        if seed == text:
            _unresolved(sc, "seed and new entry need distinct contents")
        actions.append({"action": "cli_add", "op": "add", "text": seed, "capture_seed": True})
    actions.append({"action": "cli_add", "op": "add", "text": text})
    if sequence and sequence[0]["action"] in ("replace_service", "restart_service"):
        actions.append({"action": "cli_boot", "op": "version"})
        sequence.pop(0)

    observations = {}
    seen = set()

    def add_read(step_id, ref, value):
        if ref in seen or step_id in observations:
            _unresolved(sc, "two assertions cannot reuse the same row or observation ID")
        seen.add(ref)
        actions.append({"action": "cli_show", "op": "show", "note_id": ref, "observe_as": step_id})
        observations[step_id] = {"id": ref, "text": value}

    for step in sequence:
        if step["action"] in ("assert_persisted", "c_store_reconnect_read"):
            add_read(step["step_id"], "$last_id", text)
        elif step["action"] == "assert_unrelated_preserved":
            add_read(step["step_id"], "$seed_id", seed)
        else:
            _unresolved(sc, f"cannot execute {step['action']!r} as an installed CLI read")
    if preserve and "$seed_id" not in seen:
        if any(step["step_id"].strip() == "preserve_unrelated" for step in steps):
            _unresolved(sc, "implicit preservation conflicts with a declared step ID")
        add_read("preserve_unrelated", "$seed_id", seed)
    return actions, {"observations": observations}


def validate_installed_restart_journey(scenario: dict) -> None:
    """Refuse model-produced restart steps the independent compiler cannot bind."""
    bind_installed_observations(scenario, {})
