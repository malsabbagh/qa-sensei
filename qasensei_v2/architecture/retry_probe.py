"""QA-owned installed probe for the client-owned retry pilot."""

import hashlib
import importlib
import json
from pathlib import Path
import sys


class DownstreamError(RuntimeError):
    def __init__(self, status):
        super().__init__("synthetic downstream failure")
        self.status = status
        self.retryable = status == 503


def main():
    check, limit, request_id, *sources = sys.argv[1:]
    if len(sources) != 3:
        return 2
    invoke = []
    for expected, module_name in zip(sources, ("retry_gateway", "retry_service", "retry_client"), strict=True):
        module = importlib.import_module(module_name)
        path = Path(module.__file__).resolve(strict=True)
        if not path.is_relative_to(sys.prefix) or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            return 2
        invoke.append(module.invoke)

    count = 0
    last_error = None
    success_value = {"result": "synthetic-inventory", "quantity": 7}
    failure_status = 400 if check == "NonRetryable" else 503

    def downstream():
        nonlocal count, last_error
        count += 1
        if count > 128:
            raise RuntimeError("probe safety cap")
        if check == "SuccessfulCall" or (check == "RetryRecovery" and count > 1):
            return success_value.copy()
        last_error = DownstreamError(failure_status)
        raise last_error

    def no_sleep(delay):
        if type(delay) not in (int, float) or delay < 0:
            raise ValueError("invalid delay")

    gateway, service, client = invoke
    error_status, preserved, success = None, False, False
    try:
        result = gateway(lambda: service(lambda: client(downstream, no_sleep), no_sleep), no_sleep)
        success = result == success_value
    except DownstreamError as exc:
        error_status = exc.status
        preserved = exc is last_error
    if not 1 <= count <= 128:
        return 2

    if check == "RetryBound":
        passed = count <= int(limit)
    elif check == "FinalError":
        passed = error_status == 503 and preserved
    elif check == "SuccessfulCall":
        passed = success and count == 1
    elif check == "NonRetryable":
        passed = error_status == 400 and preserved and count == 1
    elif check == "RetryRecovery":
        passed = success and count == 2
    else:
        return 2
    print(json.dumps({"satisfied": passed}))
    print(json.dumps({"request_id": request_id, "count": count, "error_status": error_status,
                      "error_preserved": preserved, "success_preserved": success}), file=sys.stderr)
    return 0
