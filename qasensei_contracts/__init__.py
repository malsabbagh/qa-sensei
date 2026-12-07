"""Structural contracts shared by the CLI and the standalone JSON Schemas."""
import json
import math
from pathlib import Path
import re


DIALECT = "https://json-schema.org/draft/2020-12/schema"
OUTCOMES = ("passed", "failed", "blocked", "skipped", "flaky", "not_run")


def record(**properties):
    return {"type": "object", "properties": properties, "required": list(properties),
            "additionalProperties": False}


def array(items, low=None, high=None):
    result = {"type": "array", "items": items}
    if low is not None:
        result["minItems"] = low
    if high is not None:
        result["maxItems"] = high
    return result


def ref(name):
    return {"$ref": "#/$defs/" + name}


def fixed(value):
    return {"const": value}


def choice(*values):
    return {"enum": list(values)}


STRING = {"type": "string"}
TEXT = {"type": "string", "minLength": 1}
NULLABLE_TEXT = {"type": ["string", "null"]}
BOOL = {"type": "boolean"}
OBJECT = {"type": "object"}
UINT = {"type": "integer", "minimum": 0}
SHA = {"type": "string", "maxLength": 64, "pattern": "^[0-9a-f]{64}$"}
OID = {"type": "string", "maxLength": 40, "pattern": "^[0-9a-f]{40}$"}
ABS = {"type": "string", "pattern": "^/"}


def relative_path(excluded_segment):
    # A negative lookahead for end-of-string also works with a final newline.
    end = r"(?![\s\S])"
    segment = rf"(?!{excluded_segment}(?:/|{end}))[^/]+"
    return {"type": "string", "pattern": rf"^{segment}(?:/{segment})*{end}"}


FIXTURE = relative_path(r"\.\.")
REL = relative_path(r"\.{1,2}")
VERDICT = choice("passed", "failed", "incomplete")
STATUS = choice(*OUTCOMES)
V1 = {"type": "integer", "const": 1}
ARGV = {**array(STRING, 2), "prefixItems": [ABS]}
EFFECTS = array({})

DEFS = {
    "file": record(path=REL, sha256=SHA, size=UINT),
    "fixture-file": record(path=FIXTURE, sha256=SHA, size=UINT),
    "check": record(id=TEXT, required=BOOL, argv=ARGV, expected=OBJECT,
                    fixtures=array(FIXTURE), timeout_seconds={"type": "number", "minimum": 1, "maximum": 60}),
    "source": record(repository=ABS, commit=OID, tree=OID,
                     manifest=array(ref("file")), manifest_sha256=SHA),
    "environment": record(python=TEXT, platform=TEXT, executable=ABS, executable_sha256=SHA,
                          git=ABS, git_sha256=SHA, dependencies=array(array(STRING, 2, 2))),
    "frozen-check": record(id=TEXT, executable=record(path=ABS, resolved_path=ABS, sha256=SHA, size=UINT),
                           fixtures=array(ref("fixture-file"))),
    "check-receipt": record(check_spec_sha256=SHA, id=TEXT, required=BOOL,
                            argv=ARGV, cwd=ABS, started_at=TEXT, ended_at=TEXT,
                            elapsed_seconds={"type": "number", "minimum": 0},
                            exit_code={"type": ["integer", "null"]}, timeout=BOOL, output_capped=BOOL,
                            expected=OBJECT, observed=OBJECT, effects=EFFECTS,
                            reported_status=choice(None, *OUTCOMES), status=STATUS, reason=NULLABLE_TEXT,
                            stdout=ref("file"), stderr=ref("file")),
    "counts": record(**{status: UINT for status in OUTCOMES}),
    "artifact-ref": record(path=ABS, sha256=SHA, bytes=UINT, media_type=fixed("application/json"),
                           producer=fixed("qasensei"), created_at=TEXT),
    "export-check": record(id=TEXT, execution=choice("completed", "not_run"),
                           outcome=STATUS, expected=OBJECT, observed=OBJECT, check_spec_sha256=SHA,
                           evidence_refs=array(SHA, 1, 1), effects=EFFECTS),
    "spec": record(version=V1, workflow_id=TEXT, repository=ABS, candidate_commit=OID,
                   checks=array(ref("check"), 1, 32)),
    "observation": record(version=V1, status=STATUS, observed=OBJECT, effects=EFFECTS),
    "candidate": record(schema=fixed("sensei.candidate/1.0"), repository=ABS, base_commit=OID,
                        commit=OID, tree=OID, diff_sha256=SHA, dirty=fixed(False),
                        untracked_sha256=SHA, fixture_sha256=SHA, environment_sha256=SHA),
    "plan": record(version=V1, kind=fixed("qa_plan"), created_at=TEXT, spec=ref("spec"),
                   candidate=ref("source"), checks=array(ref("frozen-check"), 1, 32),
                   environment=ref("environment")),
    "receipt": record(version=V1, kind=fixed("qa_report"), producer=fixed("qasensei"), workflow_id=TEXT,
                      started_at=TEXT, ended_at=TEXT, candidate=ref("source"), candidate_unchanged=BOOL,
                      plan_sha256=SHA, runner_sha256=SHA, environment=ref("environment"),
                      checks=array(ref("check-receipt"), 1, 32), artifact_manifest=array(ref("file"), 1, 65),
                      counts=ref("counts"), verdict=VERDICT, error=NULLABLE_TEXT),
    "manifest": record(version=V1, kind=fixed("qa_bundle_manifest"), plan_sha256=SHA, receipt_sha256=SHA,
                       artifacts=array(ref("file"), 2, 66)),
    "running-marker": record(version=V1, kind=fixed("qa_run_marker"), state=fixed("running"),
                             started_at=TEXT, plan_sha256=SHA),
    "complete-marker": record(version=V1, kind=fixed("qa_run_marker"), state=fixed("complete"),
                              plan_sha256=SHA),
    "export": record(schema=fixed("sensei.qa/1.0"), task_id=STRING, suite=STRING, workflow_id=TEXT,
                     candidate_commit=OID, candidate=ref("candidate"), environment_ref=SHA,
                     checks=array(ref("export-check"), 1, 32), coverage=record(required=UINT, executed=UINT, not_run=UINT),
                     verdict=VERDICT, execution_status=fixed("completed"), plan_sha256=SHA,
                     native_receipt=ref("artifact-ref"), manifest=ref("artifact-ref")),
    "plan-result": record(version=V1, kind=fixed("qa_plan_result"), status=fixed("passed"), verdict=fixed("passed"),
                          plan_sha256=SHA, plan=ABS, workflow_id=TEXT, candidate_commit=OID),
    "candidate-result": record(schema=fixed("sensei.candidate/1.0"), candidate=ref("candidate"), path=ABS, sha256=SHA),
    "blocked": record(version=V1, status=fixed("blocked"), verdict=fixed("blocked"), error=STRING),
    "capabilities": record(schema=fixed("sensei.qa.capabilities/1.0"), operations=array(TEXT), runner_profile=TEXT,
                           schemas=array(TEXT), canonical_outcomes=array(STATUS), verdicts=array(VERDICT),
                           limits=record(checks=UINT, timeout_seconds_per_check=UINT, combined_output_bytes_per_check=UINT,
                                         input_bytes=UINT, plan_bytes=UINT, observation_bytes_per_check=UINT),
                           source=TEXT, resume=TEXT, containment=TEXT, legacy_pass=TEXT),
}

SUMMARY = dict(version=V1, kind=fixed("qa_report"), status=VERDICT, verdict=VERDICT, workflow_id=TEXT,
               candidate_commit=OID, plan_sha256=SHA, bundle=ABS, counts=ref("counts"),
               checks=array(record(id=TEXT, status=STATUS, required=BOOL), 1, 32), error=NULLABLE_TEXT)
DEFS["run-result"] = record(**SUMMARY)
DEFS["report"] = record(**SUMMARY, execution_status=fixed("completed"), evidence_integrity=fixed("passed"),
                        authenticity=fixed("not_established"), candidate=ref("source"), environment_sha256=SHA,
                        receipt=ref("artifact-ref"), manifest=ref("artifact-ref"))

PUBLIC = ("spec", "observation", "plan", "receipt", "manifest", "running-marker", "complete-marker",
          "candidate", "artifact-ref", "export", "plan-result", "candidate-result", "run-result", "report",
          "blocked", "capabilities")


def standalone(name):
    """A standard schema with local definitions only, usable without Python or the repository."""
    definitions = {}

    def include(node):
        if isinstance(node, list):
            for item in node:
                include(item)
        if isinstance(node, dict):
            if "$ref" in node:
                key = node["$ref"].split("/")[-1]
                if key not in definitions:
                    definitions[key] = DEFS[key]
                    include(DEFS[key])
            else:
                for value in node.values():
                    include(value)

    schema = DEFS[name]
    include(schema)
    result = {"$schema": DIALECT, "$id": f"urn:qasensei:schema:1.0:{name}",
              "$comment": "Native JSON uses UTF-8, unique keys, finite numbers and integer tokens for integer fields. "
                          "The CLI additionally checks byte limits, linked records, hashes and execution identity.",
              **schema}
    if definitions:
        result["$defs"] = definitions
    return result


class Invalid(ValueError):
    """A JSON value does not satisfy the producer's structural contract."""


_TYPES = {"object": (dict,), "array": (list,), "string": (str,), "boolean": (bool,),
          "integer": (int,), "number": (int, float), "null": (type(None),)}


def validate(name, value):
    """Enforce the closed vocabulary used above; external schema documents are never loaded."""
    _validate(DEFS[name], value, name)
    return value


def _validate(schema, value, path):
    if "$ref" in schema:
        return _validate(DEFS[schema["$ref"].split("/")[-1]], value, path)
    kinds = schema.get("type", [])
    if isinstance(kinds, str):
        kinds = [kinds]
    if kinds and not any(type(value) in _TYPES[kind] for kind in kinds):
        raise Invalid(f"{path} has an invalid type")
    if "const" in schema:
        literal = schema["const"]
        if type(value) is not type(literal) or value != literal:
            raise Invalid(f"{path} has an invalid constant")
    if "enum" in schema and value not in schema["enum"]:
        raise Invalid(f"{path} has an unsupported value")
    if type(value) in (int, float):
        if (isinstance(value, float) and not math.isfinite(value)
                or "minimum" in schema and value < schema["minimum"]
                or "maximum" in schema and value > schema["maximum"]):
            raise Invalid(f"{path} is out of range")
    if isinstance(value, str):
        if (len(value) < schema.get("minLength", 0) or "maxLength" in schema and len(value) > schema["maxLength"]
                or "pattern" in schema and not re.search(schema["pattern"], value)):
            raise Invalid(f"{path} is an invalid string")
    if isinstance(value, list):
        if len(value) < schema.get("minItems", 0) or "maxItems" in schema and len(value) > schema["maxItems"]:
            raise Invalid(f"{path} has an invalid length")
        prefix = schema.get("prefixItems", [])
        for i, item in enumerate(value):
            _validate(prefix[i] if i < len(prefix) else schema.get("items", {}), item, f"{path}[{i}]")
    if isinstance(value, dict):
        properties = schema.get("properties", {})
        missing = set(schema.get("required", ())) - value.keys()
        if missing or (schema.get("additionalProperties") is False and value.keys() - properties.keys()):
            raise Invalid(f"{path} has missing or unexpected properties")
        for field, child in properties.items():
            if field in value:
                _validate(child, value[field], f"{path}.{field}")


if __name__ == "__main__":
    directory = Path(__file__).with_name("v1")
    directory.mkdir(exist_ok=True)
    for name in PUBLIC:
        text = json.dumps(standalone(name), indent=2, ensure_ascii=False)
        (directory / f"{name}.schema.json").write_text(text + "\n", encoding="utf-8")
