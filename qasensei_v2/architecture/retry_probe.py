"""QA-owned installed probe for the client-owned retry pilot."""

import hashlib
import importlib
from inspect import signature
import json
from pathlib import Path
import sys


class DownstreamError(RuntimeError):
    def __init__(self, status):
        super().__init__("synthetic downstream failure")
        self.status = status
        self.retryable = status == 503


def _exercise(invoke, check, *, entropy=None):
    edges = [0, 0, 0]
    delays = [[], [], []]
    entropy_bounds = []
    last_error = None
    success_value = {"result": "synthetic-inventory", "quantity": 7}
    failure_status = 400 if check == "NonRetryable" else 503

    def downstream():
        nonlocal last_error
        if check == "SuccessfulCall" or (check == "RetryRecovery" and edges[2] > 1):
            return success_value.copy()
        last_error = DownstreamError(failure_status)
        raise last_error

    def randbelow(bound):
        if type(bound) is not int or not entropy < bound <= 128:
            raise ValueError("invalid synthetic entropy bound")
        entropy_bounds.append(bound)
        return entropy

    def exercise_layer(index):
        def child():
            edges[index] += 1
            if edges[index] > 128:
                raise RuntimeError("probe safety cap")
            return downstream() if index == 2 else exercise_layer(index + 1)

        def pause(delay):
            if type(delay) not in (int, float) or not 0 <= delay <= 60000 or len(delays[index]) >= 128:
                raise ValueError("invalid virtual delay")
            delays[index].append(delay)

        kwargs = {"randbelow": randbelow} if index == 2 and entropy is not None else {}
        return invoke[index](child, pause, **kwargs)

    error_status, preserved, success = None, False, False
    try:
        result = exercise_layer(0)
        success = result == success_value
    except DownstreamError as exc:
        error_status = exc.status
        preserved = exc is last_error
    return {"count": edges[2], "edges": edges, "delays": delays, "entropy_bounds": entropy_bounds,
            "error_status": error_status, "error_preserved": preserved, "success_preserved": success}


def _is_static_chain(modules):
    gateway, service, client = modules
    return (
        callable(getattr(gateway, "gateway_invoke", None))
        and callable(getattr(service, "service_invoke", None))
        and callable(getattr(client, "client_invoke", None))
        and callable(getattr(client, "transport", None))
        and isinstance(getattr(client, "FAIL_TERMINAL", None), bool)
    )


def _exercise_static(modules, check):
    if check not in ("RetryBound", "FinalError", "SuccessfulCall"):
        return None
    gateway, service, client = modules
    service_code = service.service_invoke.__code__
    client_code = client.client_invoke.__code__
    leaf_code = client.transport.__code__
    edges = [0, 0, 0]

    def profile(frame, event, _arg):
        if event != "call":
            return
        code = frame.f_code
        if code is service_code:
            edges[0] += 1
            if edges[0] > 128:
                raise RuntimeError("probe safety cap")
        elif code is client_code:
            edges[1] += 1
            if edges[1] > 128:
                raise RuntimeError("probe safety cap")
        elif code is leaf_code:
            edges[2] += 1
            if edges[2] > 128:
                raise RuntimeError("probe safety cap")

    original_fail = client.FAIL_TERMINAL
    client.FAIL_TERMINAL = check != "SuccessfulCall"
    error_status, preserved, success = None, False, False
    sys.setprofile(profile)
    try:
        result = gateway.gateway_invoke()
        success = result == "ok"
    except TimeoutError as exc:
        error_status = 503
        preserved = bool(str(exc))
    finally:
        sys.setprofile(None)
        client.FAIL_TERMINAL = original_fail
    return {
        "count": edges[2],
        "edges": edges,
        "delays": [[], [], []],
        "entropy_bounds": [],
        "error_status": error_status,
        "error_preserved": preserved,
        "success_preserved": success,
    }


def _run_probe(args):
    check, limit, request_id, *sources = args
    if len(sources) != (4 if check == "RetryJitter" else 3):
        return 2
    modules = []
    for expected, module_name in zip(sources[:3], ("retry_gateway", "retry_service", "retry_client"), strict=True):
        module = importlib.import_module(module_name)
        path = Path(module.__file__).resolve(strict=True)
        if not path.is_relative_to(sys.prefix) or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            return 2
        modules.append(module)

    jitter = None
    if all(callable(getattr(module, "invoke", None)) for module in modules):
        invoke = [module.invoke for module in modules]
        if check == "RetryJitter":
            if "randbelow" not in signature(invoke[2]).parameters:
                return 2
            config = json.loads(sources[3])
            jitter = [_exercise(invoke, check, entropy=draw) for draw in config["samples"]]
            bound = config["entropy_bound"]
            base = config["base_ms"]
            passed = all(
                sample["edges"] == [1, 1, int(limit)] and sample["error_status"] == 503
                and sample["error_preserved"] and sample["entropy_bounds"] == [bound] * (int(limit) - 1)
                and sample["delays"] == [[], [], [base + draw] * (int(limit) - 1)]
                for sample, draw in zip(jitter, config["samples"], strict=True)
            )
            trace = jitter[0]
        else:
            trace = _exercise(invoke, check)
            count = trace["count"]
            if check == "RetryBound":
                passed = count <= int(limit)
            elif check == "FinalError":
                passed = trace["error_status"] == 503 and trace["error_preserved"]
            elif check == "SuccessfulCall":
                passed = trace["success_preserved"] and count == 1
            elif check == "NonRetryable":
                passed = trace["error_status"] == 400 and trace["error_preserved"] and count == 1
            elif check == "RetryRecovery":
                passed = trace["success_preserved"] and count == 2
            else:
                return 2
    elif _is_static_chain(modules):
        trace = _exercise_static(modules, check)
        if trace is None:
            return 2
        count = trace["count"]
        if check == "RetryBound":
            passed = count <= int(limit)
        elif check == "FinalError":
            passed = trace["error_status"] == 503 and trace["error_preserved"]
        elif check == "SuccessfulCall":
            passed = trace["success_preserved"] and count == 1
        else:
            return 2
    else:
        return 2
    if not 1 <= trace["count"] <= 128:
        return 2
    print(json.dumps({"satisfied": passed}))
    print(json.dumps({"request_id": request_id, "trace": trace, "jitter": jitter}), file=sys.stderr)
    return 0


def main():
    try:
        return _run_probe(sys.argv[1:])
    except Exception:
        # The caller records probe failures as incomplete observations. Keep
        # candidate exception text and tracebacks out of the evidence bundle.
        return 2
