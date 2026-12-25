"""Opt-in standalone QA-Sensei model-assisted planning layer (Epic #53).

All modules in this package are pure Python stdlib and remain strictly optional:
existing v1 and v2 offline commands work without credentials, network access,
or any peer Sensei package.
"""

from .envelope import (
    STAGE_INPUT_SCHEMAS,
    STAGE_OUTPUT_SCHEMA,
    STAGE_STATUSES,
    build_stage_input,
    build_stage_output,
    project_fields,
    verify_stage_output,
    verify_upstream_chain,
)
from .routing import (
    PLANNER_CONFIG_SCHEMA,
    PLANNER_STAGES,
    SUPPORTED_PROVIDERS,
    load_planner_config,
    resolve_stage_route,
    validate_planner_config,
)
from .sanitizer import (
    BUILTIN_SANITIZER_ID,
    BUILTIN_SANITIZER_VERSION,
    SANITIZATION_CATEGORIES,
    SANITIZER_POLICY_ID,
    BuiltinLocalSanitizer,
    LocalPseudonymVault,
    evaluate_outbound_request,
    evaluate_retained_evidence_bytes,
    list_outbound_evaluators,
    register_outbound_evaluator,
    register_sanitizer_backend,
    resolve_sanitizer,
    unregister_outbound_evaluator,
)
from .formal import (
    FORMAL_PLAN_SCHEMA,
    FORMAL_RESULT_SCHEMA,
    freeze_formal_plan,
    run_formal_stage,
    validate_formal_plan_draft,
    verify_formal_plan,
)
from .transport import (
    call_stage_model,
    replay_stage_artifact,
)

__all__ = [
    "BUILTIN_SANITIZER_ID",
    "BUILTIN_SANITIZER_VERSION",
    "FORMAL_PLAN_SCHEMA",
    "FORMAL_RESULT_SCHEMA",
    "PLANNER_CONFIG_SCHEMA",
    "PLANNER_STAGES",
    "SANITIZATION_CATEGORIES",
    "SANITIZER_POLICY_ID",
    "STAGE_INPUT_SCHEMAS",
    "STAGE_OUTPUT_SCHEMA",
    "STAGE_STATUSES",
    "SUPPORTED_PROVIDERS",
    "BuiltinLocalSanitizer",
    "LocalPseudonymVault",
    "build_stage_input",
    "build_stage_output",
    "call_stage_model",
    "evaluate_outbound_request",
    "evaluate_retained_evidence_bytes",
    "freeze_formal_plan",
    "list_outbound_evaluators",
    "load_planner_config",
    "project_fields",
    "register_outbound_evaluator",
    "register_sanitizer_backend",
    "replay_stage_artifact",
    "resolve_sanitizer",
    "resolve_stage_route",
    "run_formal_stage",
    "unregister_outbound_evaluator",
    "validate_formal_plan_draft",
    "validate_planner_config",
    "verify_formal_plan",
    "verify_stage_output",
    "verify_upstream_chain",
]
