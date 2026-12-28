"""Partition only complete, independently verifiable records; never clip evidence."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from ..common import QAError


@dataclass(frozen=True)
class BatchPolicy:
    fields: tuple[str, ...]
    combine: Callable[[list[dict]], dict]
    validate_part: Callable[[dict, dict], dict] | None = None
    max_parts: int | None = None
    instructions: str = ""
    output_field: str | None = None

    def prompt(self, allowance: int | None = None) -> str:
        if not self.output_field:
            return self.instructions
        return self.instructions + f" Return at most {allowance or self.max_parts} {self.output_field}."


def partition_input(projected: dict, policy: BatchPolicy | None,
                    fits: Callable[[dict, str], bool]) -> list[dict]:
    """Greedily use the largest contiguous group that fits, preserving order."""
    if fits(projected, ""):
        return [projected]
    if policy is None:
        raise QAError("indivisible request exceeds max_input_bytes", code="input_capacity_exceeded")
    # Each part carries all shared context. Nothing is shortened to make it fit.
    context = {**projected, **{field: [] for field in policy.fields}}
    items = [(field, item) for field in policy.fields for item in projected[field]]
    if not items:
        raise QAError("shared context exceeds max_input_bytes", code="input_capacity_exceeded")

    def group(start, end):
        part = {**context, **{field: [] for field in policy.fields}}
        for field, item in items[start:end]:
            part[field].append(item)
        return part

    parts = []
    start = 0
    while start < len(items):
        low, high = start, len(items)
        while low < high:
            mid = (low + high + 1) // 2
            if fits(group(start, mid), policy.prompt()):
                low = mid
            else:
                high = mid - 1
        if low == start:
            raise QAError(f"whole evidence record {start + 1} exceeds max_input_bytes",
                          code="input_capacity_exceeded")
        parts.append(group(start, low))
        start = low
    if policy.max_parts is not None and len(parts) > policy.max_parts:
        raise QAError(f"{len(parts)} batches exceed plan capacity {policy.max_parts}",
                      code="plan_capacity_exceeded")
    return parts
