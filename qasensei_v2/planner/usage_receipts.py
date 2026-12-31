"""Redacted, deduplicated QA planner usage with explicit price provenance."""

from decimal import Decimal, localcontext
import re

from ..common import QAError, S64, normalized_sha

_UNITS = ("input", "cached_input", "output", "reasoning")
_RATE = re.compile(r"[0-9]{1,12}(?:\.[0-9]{1,12})?")
_SCHEMA = "sensei.qa.dispatch-usage/1"


def usage_record(*, subject, operation, stage, attempt, request, route, usage, outcome):
    usage = usage or {}
    units = {}
    for short, field in (("input", "input_tokens"), ("output", "output_tokens"),
                         ("cached_input", "cached_input_tokens"), ("reasoning", "reasoning_tokens")):
        value = usage.get(field)
        if type(value) is int and 0 <= value <= 10**12:
            units[short] = value
    for field in ("cached_in_input", "reasoning_in_output"):
        if type(usage.get(field)) is bool:
            units[field] = usage[field]
    unit_basis = usage.get("unit_basis", "measured")
    if unit_basis not in ("estimated", "measured"):
        raise QAError("invalid usage basis", code="invalid_usage")
    return {
        "schema": _SCHEMA, "product": "qa", "task": normalized_sha(subject), "stage": stage,
        "operation": normalized_sha(operation), "attempt": normalized_sha(attempt),
        "request": normalized_sha([operation, stage, request]),
        "provider": route["provider"], "model": normalized_sha(route["model"]),
        "outcome": outcome, "unit_basis": unit_basis if any(k in units for k in _UNITS) else "unavailable", "units": units,
    }


def reconcile_usage(records, *, rates=None):
    """Price verified native receipts once per original request and attempt."""
    rates = rates or {}
    unique = {}
    for record in records:
        if record.get("schema") != _SCHEMA or record.get("product") != "qa":
            raise QAError("invalid planner usage record", code="invalid_usage")
        identity = (record.get("request"), record.get("attempt"))
        if not all(isinstance(pin, str) and S64.fullmatch(pin) for pin in identity):
            raise QAError("invalid planner usage identity", code="invalid_usage")
        if identity in unique and record != unique[identity]:
            raise QAError("conflicting usage for one request attempt", code="invalid_usage")
        unique[identity] = record
    totals = {basis: dict.fromkeys(_UNITS, 0) for basis in ("measured", "estimated")}
    confirmed = unknown = 0
    cost_unknown = False
    cost = Decimal(0)
    rate_versions = set()
    with localcontext() as context:
        context.prec = 64
        for record in unique.values():
            if record["outcome"] == "not_sent":
                continue
            if record["outcome"] in ("unknown", "rejected"):
                unknown += 1
                cost_unknown = True
                continue
            if record["outcome"] != "acknowledged":
                raise QAError("unknown planner usage disposition", code="invalid_usage")
            confirmed += 1
            units = {unit: record["units"].get(unit) for unit in _UNITS}
            basis = record["unit_basis"]
            if basis not in ("measured", "estimated", "unavailable"):
                raise QAError("invalid usage basis", code="invalid_usage")
            if any(count is not None and (type(count) is not int or not 0 <= count <= 10**12)
                   for count in units.values()):
                raise QAError("invalid usage count", code="invalid_usage")
            if basis == "unavailable":
                cost_unknown = True
                continue
            rate = rates.get((record["provider"], record["model"]))
            if rate is not None:
                if not isinstance(rate.get("version"), str) or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", rate["version"]):
                    raise QAError("invalid decimal price version", code="invalid_usage")
                rate_versions.add(rate["version"])
            bucket = totals[basis]
            for unit, count in units.items():
                bucket[unit] = None if count is None or bucket[unit] is None else bucket[unit] + count
            for base, subset, flag in (("input", "cached_input", "cached_in_input"),
                                        ("output", "reasoning", "reasoning_in_output")):
                if units[subset] and units[base] is not None:
                    inclusion = record["units"].get(flag)
                    if inclusion is True and units[subset] <= units[base]:
                        units[base] -= units[subset]
                    elif inclusion is not False:
                        units[base] = None
            for unit, count in units.items():
                price = rate.get(unit) if rate else None
                if price is not None and (not isinstance(price, str) or not _RATE.fullmatch(price)):
                    raise QAError("invalid decimal token price", code="invalid_usage")
                if count == 0 or (price is not None and Decimal(price) == 0):
                    continue
                if count is None or price is None:
                    cost_unknown = True
                else:
                    cost += count * Decimal(price)
    return {"confirmed": confirmed, "unsettled": unknown, "measured_units": totals["measured"],
            "estimated_units": totals["estimated"],
            "estimated_cost_usd": None if cost_unknown else format(cost, "f"),
            "rate_versions": sorted(rate_versions)}
