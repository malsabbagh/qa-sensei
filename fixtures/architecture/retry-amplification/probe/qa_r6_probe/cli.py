"""Independent request-scoped dependency tracer with fake clock (zero sleeps)."""
import argparse
import hashlib
import json
import sys

TRACE_SCHEMA = "sensei.qa.retry-trace/1.0"
MODES = {
    "retryable_503": {
        "control_kind": "retryable_amplification",
        "status_code": 503,
        "retryable": True,
        "expected_final_status": "error_503",
    },
    "non_retryable_400": {
        "control_kind": "non_retryable_control",
        "status_code": 400,
        "retryable": False,
        "expected_final_status": "error_400",
    },
    "missing_trace": {
        "control_kind": "missing_trace_control",
        "status_code": 503,
        "retryable": True,
        "expected_final_status": "missing_trace",
    },
}


def _canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sha256(obj):
    return hashlib.sha256(_canon(obj)).hexdigest()


class FakeClock:
    """Zero-sleep deterministic clock tracking virtual backoff delays in milliseconds."""

    def __init__(self):
        self.now_ms = 0
        self.sleeps_ms = []

    def sleep(self, delay_ms):
        value = max(0, int(delay_ms))
        self.sleeps_ms.append(value)
        self.now_ms += value


class DependencyTracer:
    """Independent request-scoped counter for inventory.read arrivals."""

    def __init__(self, request_id, mode, clock, error_cls):
        self.request_id = request_id
        self.mode = mode
        self.clock = clock
        self.error_cls = error_cls
        self.events = []

    def call_inventory(self, *, layer_chain, mode):
        spec = MODES[self.mode]
        seq = len(self.events) + 1
        self.events.append(
            {
                "seq": seq,
                "request_id": self.request_id,
                "dependency": "inventory.read",
                "layer_chain": list(layer_chain),
                "failure_mode": self.mode,
                "virtual_time_ms": self.clock.now_ms,
            }
        )
        raise self.error_cls(spec["status_code"], spec["retryable"], f"{self.mode} attempt {seq}")


def _emit_json(stream, payload):
    stream.write(json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n")
    stream.flush()


def main(argv=None):
    parser = argparse.ArgumentParser(prog="qa-r6-probe", allow_abbrev=False)
    sub = parser.add_subparsers(dest="cmd", required=True)
    run_p = sub.add_parser("run", allow_abbrev=False)
    run_p.add_argument("--mode", choices=sorted(MODES), required=True)
    run_p.add_argument("--request-id", required=True)
    run_p.add_argument("--limit", type=int, required=True)
    args = parser.parse_args(argv)

    if args.limit < 1 or not args.request_id.strip():
        return 2

    spec = MODES[args.mode]
    control_kind = spec["control_kind"]

    if args.mode == "missing_trace":
        trace = {
            "schema": TRACE_SCHEMA,
            "basis": "runtime_observed_count",
            "request_id": args.request_id,
            "operation": "checkout.read",
            "dependency": "inventory.read",
            "failure_mode": args.mode,
            "control_kind": control_kind,
            "trace_present": False,
            "reached_dependency": False,
            "completed": False,
            "final_status": "missing_trace",
            "observed_attempts": 0,
            "events": [],
            "virtual_sleep_ms": 0,
            "real_sleep_ms": 0,
            "trace_sha256": _sha256([]),
            "obligations": {
                "budget": "incomplete",
                "owner": "unverified",
                "jitter": "unverified",
            },
            "reason": "missing_trace_control",
        }
        _emit_json(sys.stderr, trace)
        return 3

    try:
        from checkout_r6 import handle_checkout_read, policy as cand_policy
        from checkout_r6.layers import DownstreamError
    except Exception as exc:
        trace = {
            "schema": TRACE_SCHEMA,
            "basis": "runtime_observed_count",
            "request_id": args.request_id,
            "operation": "checkout.read",
            "dependency": "inventory.read",
            "failure_mode": args.mode,
            "control_kind": control_kind,
            "trace_present": False,
            "reached_dependency": False,
            "completed": False,
            "final_status": "harness_error",
            "observed_attempts": 0,
            "events": [],
            "virtual_sleep_ms": 0,
            "real_sleep_ms": 0,
            "trace_sha256": _sha256([]),
            "obligations": {
                "budget": "incomplete",
                "owner": "unverified",
                "jitter": "unverified",
            },
            "reason": f"import_error:{type(exc).__name__}",
        }
        _emit_json(sys.stderr, trace)
        return 3

    if not getattr(cand_policy, "INSTRUMENTATION_ENABLED", True):
        trace = {
            "schema": TRACE_SCHEMA,
            "basis": "runtime_observed_count",
            "request_id": args.request_id,
            "operation": "checkout.read",
            "dependency": "inventory.read",
            "failure_mode": args.mode,
            "control_kind": control_kind,
            "trace_present": False,
            "reached_dependency": False,
            "completed": False,
            "final_status": "missing_trace",
            "observed_attempts": 0,
            "events": [],
            "virtual_sleep_ms": 0,
            "real_sleep_ms": 0,
            "trace_sha256": _sha256([]),
            "obligations": {
                "budget": "incomplete",
                "owner": "unverified",
                "jitter": "unverified",
            },
            "reason": "instrumentation_disabled",
        }
        _emit_json(sys.stderr, trace)
        return 3

    clock = FakeClock()
    tracer = DependencyTracer(args.request_id, args.mode, clock, DownstreamError)
    completed = False
    final_status = "unexpected_success"
    reason = None

    try:
        handle_checkout_read(tracer.call_inventory, clock.sleep, mode=args.mode)
        reason = "expected_failure_not_raised"
    except DownstreamError as exc:
        if exc.status_code == spec["status_code"]:
            completed = True
            final_status = spec["expected_final_status"]
        else:
            final_status = f"unexpected_error_{exc.status_code}"
            reason = "unexpected_status_code"
    except Exception as exc:
        final_status = "harness_error"
        reason = f"exception:{type(exc).__name__}"

    observed = len(tracer.events)
    reached = observed > 0
    valid_observation = (
        reached
        and completed
        and final_status == spec["expected_final_status"]
    )
    if args.mode == "non_retryable_400":
        budget_ok = valid_observation and observed == 1 and observed <= args.limit
    else:
        budget_ok = valid_observation and observed <= args.limit

    budget_state = "incomplete" if not valid_observation else ("pass" if budget_ok else "fail")
    trace = {
        "schema": TRACE_SCHEMA,
        "basis": "runtime_observed_count",
        "request_id": args.request_id,
        "operation": "checkout.read",
        "dependency": "inventory.read",
        "failure_mode": args.mode,
        "control_kind": control_kind,
        "trace_present": True,
        "reached_dependency": reached,
        "completed": completed,
        "final_status": final_status,
        "observed_attempts": observed,
        "events": tracer.events,
        "virtual_sleep_ms": clock.now_ms,
        "real_sleep_ms": 0,
        "trace_sha256": _sha256(tracer.events),
        "obligations": {
            "budget": budget_state,
            "owner": "unverified",
            "jitter": "unverified",
        },
        "reason": reason,
    }
    _emit_json(sys.stderr, trace)

    if not valid_observation:
        return 3

    verdict = {
        "basis": "runtime_observed_count",
        "budget_ok": budget_ok,
        "completed": True,
        "control_kind": control_kind,
        "dependency": "inventory.read",
        "failure_mode": args.mode,
        "jitter_obligation": "unverified",
        "limit": args.limit,
        "operation": "checkout.read",
        "owner_obligation": "unverified",
        "reached_dependency": True,
    }
    _emit_json(sys.stdout, verdict)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
