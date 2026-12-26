"""Three-layer checkout.read -> inventory.read request path with fake-clock backoff."""
from . import policy

MAX_SAFE_ATTEMPTS = 128


class DownstreamError(RuntimeError):
    """Deterministic downstream failure emitted by inventory.read."""

    def __init__(self, status_code, retryable, message=""):
        super().__init__(message or f"inventory.read failed with HTTP {status_code}")
        self.status_code = status_code
        self.retryable = bool(retryable)


def _retry_loop(layer_name, max_attempts, call, sleep_fn, state):
    attempts = max(1, int(max_attempts))
    last_exc = None
    for idx in range(attempts):
        if state["total_invocations"] >= MAX_SAFE_ATTEMPTS:
            raise DownstreamError(503, True, "safety_cap_reached")
        try:
            return call()
        except DownstreamError as exc:
            last_exc = exc
            if not exc.retryable or idx + 1 >= attempts:
                raise
            delay_ms = policy.BACKOFF_BASE_MS * (2 ** idx)
            sleep_fn(delay_ms)
    raise last_exc


def handle_checkout_read(dependency_call, sleep_fn, *, mode="retryable_503"):
    """Execute one checkout.read request traversing gateway -> service -> http-client."""
    state = {"total_invocations": 0}

    def http_client_call():
        def invoke():
            state["total_invocations"] += 1
            return dependency_call(
                layer_chain=("gateway", "service", "http-client"),
                mode=mode,
            )

        return _retry_loop("http-client", policy.CLIENT_MAX_ATTEMPTS, invoke, sleep_fn, state)

    def service_call():
        return _retry_loop("service", policy.SERVICE_MAX_ATTEMPTS, http_client_call, sleep_fn, state)

    def gateway_call():
        return _retry_loop("gateway", policy.GATEWAY_MAX_ATTEMPTS, service_call, sleep_fn, state)

    return gateway_call()
