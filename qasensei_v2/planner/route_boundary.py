"""Explicit, read-only route compatibility with product-owned dispatch."""

from contextlib import contextmanager
from contextvars import ContextVar
from copy import deepcopy
from dataclasses import dataclass
from typing import Protocol
from urllib.parse import urlsplit

from ..common import QAError, S64, normalized_sha


class RouteResolver(Protocol):
    def __call__(self, request: dict) -> dict: ...


@dataclass(frozen=True)
class RouteBoundary:
    resolve: RouteResolver
    grant_sha256: str

    def verify(self, request):
        pin = normalized_sha(request)
        try:
            result = self.resolve(deepcopy(request))
        except Exception:
            raise QAError("route compatibility unavailable", code="route_boundary_hold") from None
        if result != {"schema": "sensei.qa.route-compatibility/1", "status": "verified",
                       "request_sha256": pin, "grant_sha256": self.grant_sha256}:
            raise QAError("route compatibility or grant refused", code="route_boundary_hold")
        return pin


_active = ContextVar("qa_route_boundary", default=None)


def current_route_boundary():
    return _active.get()


@contextmanager
def route_boundary(resolve: RouteResolver, *, grant_sha256: str):
    """Select an explicit resolver for a task. The resolver never receives credentials."""
    if (_active.get() is not None or not callable(resolve) or not isinstance(grant_sha256, str)
            or not S64.fullmatch(grant_sha256)):
        raise QAError("invalid planner route boundary", code="route_boundary_hold")
    token = _active.set(RouteBoundary(resolve, grant_sha256))
    try:
        yield
    finally:
        _active.reset(token)


def resolution_request(route):
    from .routing import _validate_base_url, route_identity
    from ..outbound_privacy import check_route_input

    endpoint, cli = route.get("base_url"), route.get("native_cli")
    options = route.get("request_options", {})
    check_route_input(options)
    if cli:
        if endpoint is not None:
            raise QAError("selected native CLI cannot declare an API endpoint", code="route_boundary_hold")
        origin = None
    else:
        try:
            url = urlsplit(_validate_base_url(route["provider"], endpoint, "selected route"))
        except QAError:
            raise QAError("selected API route requires a valid HTTP(S) endpoint",
                          code="route_boundary_hold") from None
        origin = f"{url.scheme}://{url.netloc}"
    return {
        "schema": "sensei.qa.route-resolution/1", "stage": route["stage"],
        "provider": route["provider"], "model": route["model"],
        "transport": "cli" if cli else "api", "endpoint_profile": endpoint or cli,
        "origin": origin, "options": options,
        "required_capabilities": ["structured_json"], "route_sha256": normalized_sha(route_identity(route)),
    }


def validate_selected_route(route):
    boundary = current_route_boundary()
    if boundary is not None:
        pin = boundary.verify(resolution_request(route))
        if route.get("_compatibility_sha256", pin) != pin:
            raise QAError("selected route changed after admission", code="route_boundary_hold")
        return pin
    if "_compatibility_sha256" in route:
        raise QAError("selected route boundary is unavailable", code="route_boundary_hold")
    return None
