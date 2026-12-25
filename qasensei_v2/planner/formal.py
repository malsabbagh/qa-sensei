"""Optional formal-verification lane (`FormalPlan/v1` + pinned checker, #59).

Uses a pure-stdlib AST-only integer/boolean evaluator (zero `eval`/`exec`) and
pinned deterministic checker `qasensei-bounded-arith-checker/1.0`.
- Distinguishes all 6 formal statuses:
  `proved_under_assumptions`, `no_counterexample_within_bounds`,
  `counterexample`, `unknown_timeout`, `unsupported`, `not_requested`.
- Requires frozen independent review (`reviewed`, `translation_checked`,
  `non_vacuity_checked`) before executing.
- Abstract-model results (`correspondence_verified == False`) NEVER claim
  implementation proof (`implementation_proof_claimed == False`).
- Required inconclusive results hold; optional results never replace QA tests.
"""
from __future__ import annotations

import ast
from copy import deepcopy
import itertools
import operator
import time

from ..common import QAError, is_int, normalized_sha

FORMAL_PLAN_SCHEMA = "sensei.qa.formal-plan/1.0"
FORMAL_RESULT_SCHEMA = "sensei.qa.formal-result/1.0"
CHECKER_ID = "qasensei-bounded-arith-checker/1.0"
CHECKER_VERSION = "1.0.0"

FORMAL_STATUSES = (
    "proved_under_assumptions",
    "no_counterexample_within_bounds",
    "counterexample",
    "unknown_timeout",
    "unsupported",
    "not_requested",
)

_SAFE_BIN_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
}
_SAFE_UNARY_OPS = {
    ast.UAdd: operator.pos,
    ast.USub: operator.neg,
    ast.Not: operator.not_,
}
_SAFE_CMP_OPS = {
    ast.Eq: operator.eq,
    ast.NotEq: operator.ne,
    ast.Lt: operator.lt,
    ast.LtE: operator.le,
    ast.Gt: operator.gt,
    ast.GtE: operator.ge,
}


def _parse_safe_expr(expr: str) -> ast.AST:
    if not isinstance(expr, str) or not expr.strip():
        raise QAError("formal expression must be a nonempty string", code="unsupported_formal_expr")
    try:
        tree = ast.parse(expr.strip(), mode="eval")
    except SyntaxError as exc:
        raise QAError(f"invalid formal expression syntax: {exc}", code="unsupported_formal_expr") from exc
    _check_safe_ast(tree.body)
    return tree.body


def _check_safe_ast(node: ast.AST) -> None:
    if isinstance(node, ast.Constant):
        if type(node.value) not in (int, bool):
            raise QAError(f"unsupported constant type in formal expression: {type(node.value).__name__}", code="unsupported_formal_expr")
        return
    if isinstance(node, ast.Name):
        return
    if isinstance(node, ast.BinOp) and type(node.op) in _SAFE_BIN_OPS:
        _check_safe_ast(node.left)
        _check_safe_ast(node.right)
        return
    if isinstance(node, ast.UnaryOp) and type(node.op) in _SAFE_UNARY_OPS:
        _check_safe_ast(node.operand)
        return
    if isinstance(node, ast.BoolOp) and isinstance(node.op, (ast.And, ast.Or)):
        for val in node.values:
            _check_safe_ast(val)
        return
    if isinstance(node, ast.Compare):
        _check_safe_ast(node.left)
        for op in node.ops:
            if type(op) not in _SAFE_CMP_OPS:
                raise QAError(f"unsupported comparator in formal expression: {type(op).__name__}", code="unsupported_formal_expr")
        for comp in node.comparators:
            _check_safe_ast(comp)
        return
    raise QAError(f"unsupported AST node in formal expression: {type(node).__name__}", code="unsupported_formal_expr")


def _eval_safe_ast(node: ast.AST, env: dict[str, int]):
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        if node.id not in env:
            raise QAError(f"unbound variable in formal expression: {node.id}", code="unsupported_formal_expr")
        return env[node.id]
    if isinstance(node, ast.BinOp):
        return _SAFE_BIN_OPS[type(node.op)](_eval_safe_ast(node.left, env), _eval_safe_ast(node.right, env))
    if isinstance(node, ast.UnaryOp):
        return _SAFE_UNARY_OPS[type(node.op)](_eval_safe_ast(node.operand, env))
    if isinstance(node, ast.BoolOp):
        if isinstance(node.op, ast.And):
            return all(bool(_eval_safe_ast(v, env)) for v in node.values)
        return any(bool(_eval_safe_ast(v, env)) for v in node.values)
    if isinstance(node, ast.Compare):
        left = _eval_safe_ast(node.left, env)
        for op, comp in zip(node.ops, node.comparators):
            right = _eval_safe_ast(comp, env)
            if not _SAFE_CMP_OPS[type(op)](left, right):
                return False
            left = right
        return True
    raise QAError("unsupported AST evaluation", code="unsupported_formal_expr")


def _affine_coeffs(node: ast.AST, variables: tuple[str, ...]) -> dict[str, int] | None:
    """Return affine dict `{var: coeff, '__const__': c}` or None if nonlinear."""
    if isinstance(node, ast.Constant) and type(node.value) is int:
        return {**{v: 0 for v in variables}, "__const__": node.value}
    if isinstance(node, ast.Name) and node.id in variables:
        return {**{v: (1 if v == node.id else 0) for v in variables}, "__const__": 0}
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
        sub = _affine_coeffs(node.operand, variables)
        if sub is None:
            return None
        sign = 1 if isinstance(node.op, ast.UAdd) else -1
        return {k: sign * val for k, val in sub.items()}
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub)):
        left = _affine_coeffs(node.left, variables)
        right = _affine_coeffs(node.right, variables)
        if left is None or right is None:
            return None
        sign = 1 if isinstance(node.op, ast.Add) else -1
        return {k: left[k] + sign * right[k] for k in left}
    return None


def _try_affine_equality_proof(
    property_node: ast.AST,
    transition: dict[str, ast.AST],
    variables: tuple[str, ...],
) -> bool:
    """Algebraically prove `lhs == rhs` under linear transitions (unbounded over Z)."""
    if not isinstance(property_node, ast.Compare) or len(property_node.ops) != 1 or not isinstance(property_node.ops[0], ast.Eq):
        return False
    all_vars = tuple(sorted(set(variables) | {f"{v}_next" for v in variables}))
    lhs = _affine_coeffs(property_node.left, all_vars)
    rhs = _affine_coeffs(property_node.comparators[0], all_vars)
    if lhs is None or rhs is None:
        return False

    # Substitute `v_next` using affine transition expressions
    subst: dict[str, dict[str, int]] = {}
    for v, tnode in transition.items():
        coeffs = _affine_coeffs(tnode, variables)
        if coeffs is None:
            return False
        subst[f"{v}_next"] = {**{av: 0 for av in all_vars}, **coeffs}

    def eval_affine(expr_coeffs: dict[str, int]) -> dict[str, int]:
        out = {v: 0 for v in variables}
        out["__const__"] = expr_coeffs["__const__"]
        for av, coeff in expr_coeffs.items():
            if av == "__const__" or coeff == 0:
                continue
            if av in subst:
                for bv, bcoeff in subst[av].items():
                    if bcoeff == 0:
                        continue
                    if bv == "__const__":
                        out["__const__"] += coeff * bcoeff
                    elif bv in out:
                        out[bv] += coeff * bcoeff
                    else:
                        return None
            elif av in out:
                out[av] += coeff
            else:
                return None
        return out

    lhs_eval = eval_affine(lhs)
    rhs_eval = eval_affine(rhs)
    if lhs_eval is None or rhs_eval is None:
        return False
    return lhs_eval == rhs_eval


def verify_formal_plan(
    plan: dict,
    *,
    max_states: int = 10000,
    timeout_seconds: float = 5.0,
) -> dict:
    """Execute the pinned formal checker against a reviewed, frozen `FormalPlan/v1`."""
    if not isinstance(plan, dict) or plan.get("schema") != FORMAL_PLAN_SCHEMA:
        raise QAError(f"formal plan schema must be {FORMAL_PLAN_SCHEMA}", code="invalid_formal_plan")
    required = bool(plan.get("required", False))
    requested = bool(plan.get("requested", True))
    representation = plan.get("representation", "abstract_model")
    correspondence = bool(plan.get("correspondence_verified", False))
    plan_digest = normalized_sha(plan)

    def _result(status: str, *, states: int = 0, cex: dict | None = None, reason: str | None = None, impl_proof: bool = False) -> dict:
        hold = required and status in (
            "counterexample",
            "unknown_timeout",
            "unsupported",
            "no_counterexample_within_bounds",
        )
        return {
            "schema": FORMAL_RESULT_SCHEMA,
            "plan_id": plan["plan_id"],
            "criterion_id": plan["criterion_id"],
            "plan_digest": plan_digest,
            "checker_id": CHECKER_ID,
            "checker_version": CHECKER_VERSION,
            "status": status,
            "required": required,
            "gate_hold": hold,
            "representation": representation,
            "correspondence_verified": correspondence,
            "implementation_proof_claimed": impl_proof,
            "states_checked": states,
            "counterexample": cex,
            "reason": reason,
            "replaces_behavioral_qa": False,
        }

    if not requested:
        return _result("not_requested", reason="Formal verification was not requested for this property.")

    if not is_int(max_states) or max_states <= 0 or not isinstance(timeout_seconds, (int, float)) or isinstance(timeout_seconds, bool) or timeout_seconds <= 0:
        raise QAError("max_states and timeout_seconds must be positive", code="invalid_arguments")

    review = plan.get("independent_review") or {}
    if not (
        review.get("reviewed") is True
        and review.get("translation_checked") is True
        and review.get("non_vacuity_checked") is True
    ):
        raise QAError(
            "formal plan must be frozen with independent_review (reviewed, translation_checked, non_vacuity_checked)",
            code="formal_review_required",
        )

    variables = plan.get("variables")
    if not isinstance(variables, dict) or not variables:
        return _result("unsupported", reason="No bounded integer variables declared.")
    var_names = tuple(sorted(variables.keys()))

    ranges = []
    total_space = 1
    for v in var_names:
        bounds = variables[v]
        if (
            not isinstance(bounds, dict)
            or not is_int(bounds.get("min"))
            or not is_int(bounds.get("max"))
            or bounds["min"] > bounds["max"]
        ):
            return _result("unsupported", reason=f"Invalid domain bounds for variable '{v}'.")
        ranges.append(range(bounds["min"], bounds["max"] + 1))
        total_space *= (bounds["max"] - bounds["min"] + 1)

    try:
        assumption_nodes = [_parse_safe_expr(a) for a in (plan.get("assumptions") or [])]
        transition_nodes = {k: _parse_safe_expr(v) for k, v in (plan.get("transition") or {}).items()}
        prop_node = _parse_safe_expr(plan.get("claim", ""))
    except QAError as exc:
        return _result("unsupported", reason=str(exc))

    # Require transition for every declared variable
    if set(transition_nodes.keys()) != set(var_names):
        return _result("unsupported", reason="Transition must define next-state expression for every declared variable.")

    # Check if unbounded affine algebraic proof succeeds immediately
    unbounded_proved = _try_affine_equality_proof(prop_node, transition_nodes, var_names)

    # Also check bounded exhaustive non-vacuity and counterexample search under effort bounds
    start = time.monotonic()
    checked = 0
    non_vacuous_witness = False

    for vals in itertools.product(*ranges):
        if checked >= max_states:
            if unbounded_proved and non_vacuous_witness:
                return _result(
                    "proved_under_assumptions",
                    states=checked,
                    reason="Algebraically proved affine conservation under stated assumptions with non-vacuity witness.",
                    impl_proof=False,
                )
            return _result("unknown_timeout", states=checked, reason=f"Reached max_states={max_states} effort bound.")
        if (time.monotonic() - start) > timeout_seconds:
            return _result("unknown_timeout", states=checked, reason=f"Reached timeout_seconds={timeout_seconds} effort bound.")

        env = dict(zip(var_names, vals))
        checked += 1
        if not all(bool(_eval_safe_ast(a, env)) for a in assumption_nodes):
            continue
        non_vacuous_witness = True
        next_env = dict(env)
        for v in var_names:
            next_env[f"{v}_next"] = _eval_safe_ast(transition_nodes[v], env)
        if not bool(_eval_safe_ast(prop_node, next_env)):
            return _result(
                "counterexample",
                states=checked,
                cex={"pre_state": env, "post_state": {v: next_env[f"{v}_next"] for v in var_names}},
                reason="Found state violating claim under stated assumptions.",
                impl_proof=False,
            )

    if not non_vacuous_witness:
        return _result("unsupported", states=checked, reason="Vacuous assumptions: zero states satisfied assumptions.")

    if unbounded_proved:
        return _result(
            "proved_under_assumptions",
            states=checked,
            reason="Algebraically proved under stated assumptions and confirmed non-vacuous.",
            impl_proof=False,
        )

    return _result(
        "no_counterexample_within_bounds",
        states=checked,
        reason=f"Exhausted all {checked} states within declared bounds; no unbounded proof attempted.",
        impl_proof=False,
    )
