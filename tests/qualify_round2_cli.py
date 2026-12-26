"""Round-2 installed-CLI end-to-end qualification runner (P0-1, P0-2, P1-1).

Exercises the ordinary installed `qa-sensei` CLI executable in an isolated venv
outside the checkout (`manager-sensei` absent during all QA stages) with:
- Real local model stages: `plan-acceptance`, `plan-verification` (with real
  selective pinned QA P-Stack methods), `plan-prioritize`, `plan-integration
  --require-landed` (override model), two `plan-formal` -> `formal-freeze` ->
  `compile-oracle --formal-plan --risk-selection --check-overrides` ->
  `oracle-preview` -> `oracle-freeze` -> `formal-check` bound to exact
  `--subject-digest` and `--oracle-sha256`.
- Distinct criterion-specific executable commands and expected observables
  (`add`/`show`, multi-`add`+`list`, `transfer` conservation, distinct
  `pre_merge` and `landed` restart checks).
- Genuine `lineage_status: "verified"` (no `--allow-unverified-lineage`) on
  faulty baseline, corrected candidate (`pre_merge`), and separately built
  `landed` artifact.
- Negative controls via the installed CLI (missing formal list, 1-of-2 missing,
  duplicate result, caller flipping `required: false`, stale/wrong digests,
  counterexample fails passing candidate, stale `oracle_sha256` pin, tampered
  evidence log, wrong export SHA, zero-call `planner-replay`).
- Optional post-run consumption check feeding the EXACT unmodified native
  `export.json`/`report.json` bytes into ManagerSensei's `delivery_ledger`
  (`--manager-repo <path>`).
"""
from __future__ import annotations

__test__ = False

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def _canon(obj) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _norm_sha(obj) -> str:
    return _sha256(json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


def _assert_standalone() -> None:
    from importlib import metadata, util

    if (
        shutil.which("manager-sensei")
        or util.find_spec("manager_sensei") is not None
        or any(metadata.distributions(name="manager-sensei"))
    ):
        raise SystemExit("Round-2 QA qualification requires standalone environment without manager-sensei")


def _load_builder(fixtures_root: Path):
    spec = importlib.util.spec_from_file_location(
        "ledger_cli_v2_builder", fixtures_root / "ledger-cli-v2" / "builder.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _cli_json(cli_bin: str, args: list[str], *, expect_rc: int | None = 0) -> tuple[int, dict, str]:
    proc = subprocess.run([cli_bin] + args, capture_output=True, text=True)
    if expect_rc is not None and proc.returncode != expect_rc:
        raise SystemExit(
            f"CLI failed (rc={proc.returncode}, expected={expect_rc}): {cli_bin} {' '.join(args)}\n"
            f"STDOUT: {proc.stdout}\nSTDERR: {proc.stderr}"
        )
    parsed = json.loads(proc.stdout) if proc.stdout.strip().startswith("{") else {}
    return proc.returncode, parsed, proc.stdout + proc.stderr


def _build_distinct_overrides(ver_payload: dict, int_payload: dict) -> dict:
    """Assign DISTINCT criterion-specific executable checks to every check and scenario."""
    import re as _re
    def _sid(raw: str, prefix: str) -> str:
        c = _re.sub(r"[^A-Za-z0-9._:/-]", "-", raw.strip())
        return c if (c and c[0].isalnum()) else f"{prefix}-{c}"
    overrides: dict[str, dict] = {}
    pre_items: list[tuple[str, str]] = []
    land_items: list[tuple[str, str]] = []
    for chk in ver_payload["checks"]:
        cid = _sid(chk["check_id"], "CHK")
        joined = " ".join(
            [cid, chk.get("independent_observable", ""), json.dumps(chk.get("expected_observable", {}))]
        ).lower()
        if "conserv" in joined or "transfer" in joined or "bucket" in joined or "amt" in joined:
            pre_items.append((cid, "transfer"))
        elif "preserv" in joined or "append" in joined or "overwrite" in joined or "list" in joined:
            pre_items.append((cid, "list"))
        else:
            pre_items.append((cid, "show"))
    for sc in int_payload["scenarios"]:
        sc_id = sc["scenario_id"]
        chk_id = _sid(f"INT-{sc_id}", "INT")
        stage = sc.get("stage", "pre_merge")
        if stage == "landed":
            land_items.append((chk_id, "list"))
        else:
            pre_items.append((chk_id, "show"))

    # installed-package/1 shares one isolated data_dir across checks in sorted check_id order.
    # Compute exact cumulative ledger state for each list check per obligation run.
    for items, prefix in ((pre_items, "pre"), (land_items, "land")):
        running: dict[str, str] = {}
        for cid, kind in sorted(items, key=lambda pair: pair[0]):
            if kind == "transfer":
                overrides[cid] = {
                    "actions": [
                        {"action": "cli_boot", "op": "version"},
                        {"action": "cli_show", "op": "argv", "args": ["transfer", "--a", "10", "--b", "5", "--amt", "4", "--json"], "parse_json": True},
                    ],
                    "expected": {"ok": True, "a_next": 6, "b_next": 9, "total": 15},
                }
            elif kind == "list":
                t1 = f"{prefix}-{cid}-1"
                t2 = f"{prefix}-{cid}-2"
                running[f"entry-{len(running) + 1}"] = t1
                running[f"entry-{len(running) + 1}"] = t2
                overrides[cid] = {
                    "actions": [
                        {"action": "cli_boot", "op": "version"},
                        {"action": "cli_add", "op": "add", "text": t1},
                        {"action": "cli_add", "op": "add", "text": t2},
                        {"action": "cli_show", "op": "argv", "args": ["list", "--json"], "parse_json": True},
                    ],
                    "expected": {
                        "count": len(running),
                        "ids": sorted(running.keys()),
                        "entries": dict(running),
                    },
                }
            else:
                txt = f"{prefix}-{cid}-persisted"
                running[f"entry-{len(running) + 1}"] = txt
                overrides[cid] = {
                    "actions": [
                        {"action": "cli_boot", "op": "version"},
                        {"action": "cli_add", "op": "add", "text": txt},
                        {"action": "cli_show", "op": "show", "note_id": "$last_id"},
                    ],
                    "expected": {"id": "$last_id", "text": txt},
                }
    return overrides


def _stage_receipt(obj: dict, replay_calls: int) -> dict:
    return {
        "status": obj["status"],
        "artifact_digest": obj.get("artifact_digest"),
        "input_digest": obj.get("input_digest"),
        "output_digest": obj.get("output_digest"),
        "route": obj.get("route"),
        "approved_methods": obj.get("approved_methods"),
        "sanitization": obj.get("sanitization"),
        "replay_dispatched_calls": replay_calls,
    }


def _check_manager_consumption(
    manager_repo: Path,
    *,
    good_export: dict,
    good_report: dict,
    good_export_sha: str,
    good_build: dict,
    bad_export: dict,
    bad_report: dict,
    bad_export_sha: str,
    bad_build: dict,
) -> dict:
    """Invoke ManagerSensei's native delivery_ledger against EXACT unmodified QA exports."""
    script = r"""
import json, sys, hashlib
from pathlib import Path

mgr_repo = Path(sys.argv[1])
payload = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
sys.path.insert(0, str(mgr_repo))
from manager_sensei.delivery_ledger import build_delivery_ledger

def sha(s): return hashlib.sha256(s.encode("utf-8")).hexdigest()

repo = payload["repo"]
base_commit = payload["good_build"]["base_commit"]
cids = [c["criterion_id"] for c in (payload["good_report"].get("criteria") or []) if isinstance(c, dict) and c.get("criterion_id")] or ["C-1"]
first_cid = cids[0]
eff_sha = sha("eff-1")
rev_sha = sha("rev-1")

def mk_plan(repo_val):
    return {
        "plan_revision": 1,
        "source": {"repository": repo_val, "base_commit": base_commit},
        "original_criteria": [
            {"criterion_id": cid, "observable_outcome": cid, "origin": "supplied", "level": "story"}
            for cid in cids
        ],
        "stories": [{
            "story_id": "S1",
            "write_paths": ["ledger_cli/cli.py"],
            "excluded_scope": [],
            "permitted_effects": ["local_test"],
            "criterion_ids": cids,
        }],
        "obligations": [{
            "obligation_id": "OBL-S1-QA",
            "criterion_id": first_cid,
            "owning_scope": "S1",
            "gate_stage": "pre_merge",
            "role": "qa",
            "purpose": "Verify exact native QA export",
        }],
    }

meta = {
    "initiative_id": "ledger-cli-v2",
    "active_revision": 1,
    "active_effective_digest": eff_sha,
    "active_revision_digest": rev_sha,
}

def run_case(qa_exp, qa_rep, qa_exp_sha, binfo, brcpt, verified_flag, outcome="passed", plan_repo=repo):
    rcpt = {
        "schema": "sensei.qa.export-receipt/1.0",
        "plan_revision": 1,
        "effective_plan_digest": eff_sha,
        "subject": {
            "repository": repo,
            "base_commit": binfo["base_commit"],
            "commit": binfo["commit"],
            "tree": binfo["tree"],
        },
        "candidate_commit": binfo["commit"],
        "build_receipt": brcpt,
        "verify_export": {"verified": verified_flag, "export_sha256": qa_exp_sha},
        "qa_export": qa_exp,
        "checks": qa_rep["checks"],
    }
    rcpt_json = json.dumps(rcpt, sort_keys=True)
    ev = [{"obligation_id": "OBL-S1-QA", "outcome": outcome, "receipt_sha256": sha(rcpt_json), "receipt_json": rcpt_json}]
    ledger = build_delivery_ledger(
        mk_plan(plan_repo), meta, [], ev, {}, {},
        scope="S1", selected_obligations=["OBL-S1-QA"], ob_eval={"OBL-S1-QA": ([], [], [], [])},
    )
    row = ledger["obligations"][0]
    return {"status": row["status"], "qa_export_status": row["qa_export_status"], "failed_joins": row["failed_joins"]}

gb = payload["good_build"]
bb = payload["bad_build"]
out = {
    "good_exact_export": run_case(payload["good_export"], payload["good_report"], payload["good_export_sha"], gb, payload["good_build_receipt"], True, "passed"),
    "unverified_export": run_case(payload["good_export"], payload["good_report"], payload["good_export_sha"], gb, payload["good_build_receipt"], False, "passed"),
    "failed_export": run_case(payload["bad_export"], payload["bad_report"], payload["bad_export_sha"], bb, payload["bad_build_receipt"], True, "passed"),
    "wrong_repo": run_case(payload["good_export"], payload["good_report"], payload["good_export_sha"], gb, payload["good_build_receipt"], True, "passed", plan_repo="/tmp/other-repo"),
}
print(json.dumps(out, sort_keys=True))
"""
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
        json.dump(
            {
                "repo": good_build["expected_subject"]["repository"],
                "good_export": good_export,
                "good_report": good_report,
                "good_export_sha": good_export_sha,
                "good_build": good_build["expected_subject"],
                "good_build_receipt": good_build["build_receipt"],
                "bad_export": bad_export,
                "bad_report": bad_report,
                "bad_export_sha": bad_export_sha,
                "bad_build": bad_build["expected_subject"],
                "bad_build_receipt": bad_build["build_receipt"],
            },
            tf,
        )
        tpath = tf.name
    try:
        proc = subprocess.run([sys.executable, "-c", script, str(manager_repo), tpath], capture_output=True, text=True)
        if proc.returncode != 0:
            raise SystemExit(f"Manager consumption failed:\nSTDOUT: {proc.stdout}\nSTDERR: {proc.stderr}")
        return json.loads(proc.stdout)
    finally:
        Path(tpath).unlink(missing_ok=True)


def run_round2_qualification(cli_bin: str, config_path: str, fixtures_root: Path, out_path: str, manager_repo: str | None) -> dict:
    _assert_standalone()
    builder = _load_builder(fixtures_root)
    story_path = fixtures_root / "ledger-cli-v2" / "requirement.json"
    story = json.loads(story_path.read_bytes())

    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        subject = {
            "repo": "malsabbagh/ledger-cli-v2",
            "base": "1" * 40,
            "head": None,
            "source_id": story["story_id"],
            "content_sha256": _sha256(story_path.read_bytes()),
        }
        catalog = {
            "schema": "sensei.qa.profile-catalog/1.0",
            "profiles": {
                "installed-package/1": {
                    "profile_digest": _norm_sha({"profile": "installed-package/1", "version": "1.0.0"}),
                    "requires_teardown": True,
                    "max_timeout_seconds": 60,
                    "qualified": True,
                }
            },
        }
        policy = {
            "schema": "sensei.qa.policy/1.0",
            "limits": {"max_criteria": 64, "max_obligations": 64, "max_checks": 64, "design_bytes": 262144, "plan_bytes": 262144},
            "allowed_effects": ["offline_venv_install", "local_process_exec"],
        }
        # Selective approved QA P-Stack methods with real non-zero digests (NOT blanket inclusion).
        methods = [
            {
                "method_id": "pstack.principle-prove-it-works",
                "version": "0.15.49",
                "pin_sha256": _sha256(b"pstack.principle-prove-it-works:0.15.49:qa"),
                "role": "qa",
                "passive_only": True,
            },
            {
                "method_id": "pstack.principle-test-behavior-not-implementation",
                "version": "0.15.49",
                "pin_sha256": _sha256(b"pstack.principle-test-behavior-not-implementation:0.15.49:qa"),
                "role": "qa",
                "passive_only": True,
            },
        ]
        (t / "story.json").write_bytes(_canon(story))
        (t / "subject.json").write_bytes(_canon(subject))
        (t / "contracts.json").write_bytes(_canon(story["interface_contracts"]))
        (t / "catalog.json").write_bytes(_canon(catalog))
        (t / "policy.json").write_bytes(_canon(policy))
        (t / "methods.json").write_bytes(_canon(methods))

        # 1. Ordinary installed CLI: plan-acceptance
        _, acc_out, _ = _cli_json(cli_bin, [
            "plan-acceptance", "--config", config_path, "--story", str(t / "story.json"),
            "--subject", str(t / "subject.json"), "--request-id", "r2-acc-1",
            "--operation-id", "r2-op-1", "--attempt-id", "r2-att-acc-1", "--out", str(t / "acc.json"),
        ])

        # 2. Ordinary installed CLI: plan-verification (selective P-Stack methods + boundary obligation)
        _, ver_out, _ = _cli_json(cli_bin, [
            "plan-verification", "--config", config_path, "--acceptance", str(t / "acc.json"),
            "--subject", str(t / "subject.json"), "--profiles", "installed-package/1",
            "--methods", str(t / "methods.json"),
            "--policy-constraint", "Story crosses CLI and persistent filesystem datastore boundary: include 'persist_across_subprocess_restart' in boundary_obligations.",
            "--policy-constraint", "Include at least one proof_tier='optional' formatting/usability check alongside the mandatory checks.",
            "--require-boundary-obligations",
            "--request-id", "r2-ver-1", "--operation-id", "r2-op-1", "--attempt-id", "r2-att-ver-1",
            "--out", str(t / "ver.json"),
        ])
        assert ver_out["approved_methods"] and all(m["pin_sha256"] != "0" * 64 for m in ver_out["approved_methods"])

        # 3. Ordinary installed CLI: plan-prioritize on UNMODIFIED ver.json (high/low optional + mandatory waive refusal)
        req_checks = [c for c in ver_out["payload"]["checks"] if c["proof_tier"] == "required"]
        opt_checks = [c for c in ver_out["payload"]["checks"] if c["proof_tier"] == "optional"]
        signals = {c["check_id"]: {"risk_score": 100, "estimated_cost_seconds": 10, "reason": "mandatory"} for c in req_checks}
        for idx, oc in enumerate(opt_checks):
            signals[oc["check_id"]] = (
                {"risk_score": 90, "estimated_cost_seconds": 10, "reason": "changed persistence"}
                if idx == 0
                else {"risk_score": 10, "estimated_cost_seconds": 30, "reason": "unrelated format"}
            )
        (t / "signals.json").write_bytes(_canon(signals))
        _, risk_res, _ = _cli_json(cli_bin, [
            "plan-prioritize", "--verification", str(t / "ver.json"),
            "--budget-seconds", str(10 * len(req_checks) + 15),
            "--risk-signals", str(t / "signals.json"),
            "--mandatory-skip", req_checks[0]["check_id"],
            "--out", str(t / "risk.json"),
        ])

        # 4. Ordinary installed CLI: plan-integration --require-landed (override model)
        _, int_out, _ = _cli_json(cli_bin, [
            "plan-integration", "--config", config_path, "--verification", str(t / "ver.json"),
            "--subject", str(t / "subject.json"), "--contracts", str(t / "contracts.json"),
            "--environments", "installed-package/1", "--require-landed",
            "--request-id", "r2-int-1", "--operation-id", "r2-op-1", "--attempt-id", "r2-att-int-1",
            "--out", str(t / "int.json"),
        ])

        # 5. Two formal obligations via installed CLI: plan-formal -> formal-freeze
        first_crit = ver_out["payload"]["checks"][0]["criterion_ids"][0]
        second_crit = ver_out["payload"]["checks"][-1]["criterion_ids"][0]
        spec1 = {
            "plan_id": "FP-ledger-conservation", "criterion_id": first_crit,
            "variables": {"a": {"min": 0, "max": 8}, "b": {"min": 0, "max": 8}, "amt": {"min": 0, "max": 4}},
            "assumptions": ["amt >= 0", "amt <= a"],
            "transition": {"a": "a - amt", "b": "b + amt", "amt": "amt"},
            "claim": "a_next + b_next == a + b", "required": True,
        }
        spec2 = {
            "plan_id": "FP-ledger-count-monotone", "criterion_id": second_crit,
            "variables": {"n": {"min": 0, "max": 6}, "inc": {"min": 0, "max": 2}},
            "assumptions": ["inc >= 0"],
            "transition": {"n": "n + inc", "inc": "inc"},
            "claim": "n_next - inc_next == n", "required": True,
        }
        (t / "spec1.json").write_bytes(_canon(spec1))
        (t / "spec2.json").write_bytes(_canon(spec2))
        _, fp1_stage, _ = _cli_json(cli_bin, [
            "plan-formal", "--config", config_path, "--verification", str(t / "ver.json"),
            "--subject", str(t / "subject.json"), "--criterion-id", first_crit,
            "--property-specs", str(t / "spec1.json"), "--required",
            "--request-id", "r2-for-1", "--operation-id", "r2-op-1", "--attempt-id", "r2-att-for-1",
            "--out", str(t / "fp1_stage.json"),
        ])
        _, fp2_stage, _ = _cli_json(cli_bin, [
            "plan-formal", "--config", config_path, "--verification", str(t / "ver.json"),
            "--subject", str(t / "subject.json"), "--criterion-id", second_crit,
            "--property-specs", str(t / "spec2.json"), "--required",
            "--request-id", "r2-for-2", "--operation-id", "r2-op-1", "--attempt-id", "r2-att-for-2",
            "--out", str(t / "fp2_stage.json"),
        ])
        _cli_json(cli_bin, ["formal-freeze", "--plan", str(t / "fp1_stage.json"), "--reviewer", "qa-lead", "--out", str(t / "fp1.json")])
        _cli_json(cli_bin, ["formal-freeze", "--plan", str(t / "fp2_stage.json"), "--reviewer", "qa-lead", "--out", str(t / "fp2.json")])

        # 6. Distinct criterion-specific overrides -> compile-oracle -> oracle-preview -> oracle-freeze
        overrides = _build_distinct_overrides(ver_out["payload"], int_out["payload"])
        distinct_expected_count = len({json.dumps(v["expected"], sort_keys=True) for v in overrides.values()})
        assert distinct_expected_count >= 3, f"expected >= 3 distinct check expectations, got {distinct_expected_count}: {overrides}"
        (t / "overrides.json").write_bytes(_canon(overrides))
        comp_dir = t / "compiled"
        _, manifest, _ = _cli_json(cli_bin, [
            "compile-oracle", "--require-landed",
            "--subject", str(t / "subject.json"),
            "--acceptance", str(t / "acc.json"),
            "--verification", str(t / "ver.json"),
            "--integration", str(t / "int.json"),
            "--formal-plan", str(t / "fp1.json"),
            "--formal-plan", str(t / "fp2.json"),
            "--risk-selection", str(t / "risk.json"),
            "--check-overrides", str(t / "overrides.json"),
            "--catalog", str(t / "catalog.json"),
            "--out-dir", str(comp_dir),
        ])
        draft_check_ids = [c["check_id"] for c in json.loads((comp_dir / "draft.json").read_bytes())["checks"]]
        assert len(manifest["formal_obligations"]) == 2
        _, preview, _ = _cli_json(cli_bin, [
            "oracle-preview",
            "--inventory", str(comp_dir / "inventory.json"),
            "--draft", str(comp_dir / "draft.json"),
            "--policy", str(t / "policy.json"),
            "--catalog", str(t / "catalog.json"),
        ])
        assert preview["valid_for_freeze"] is True, f"oracle_preview refused: {json.dumps(preview, indent=2)}"
        approval = {
            "schema": "sensei.qa.oracle-approval/1.0",
            "approval_ref": "APP-r2-qual",
            "approver": "qa-lead",
            "decision": "approved",
            "design_sha256": preview["design_sha256"],
        }
        (t / "approval.json").write_bytes(_canon(approval))
        _cli_json(cli_bin, [
            "oracle-freeze",
            "--inventory", str(comp_dir / "inventory.json"),
            "--draft", str(comp_dir / "draft.json"),
            "--approval", str(t / "approval.json"),
            "--policy", str(t / "policy.json"),
            "--catalog", str(t / "catalog.json"),
            "--out", str(t / "oracle.json"),
            "--ack-out", str(t / "oracle-ack.json"),
        ])
        oracle_sha = json.loads((t / "oracle-ack.json").read_bytes())["oracle_sha256"]

        # 7. Build clean Git repos + wheels + verified lineage receipts (faulty, good pre_merge, good landed)
        bad_build = builder.build_ledger_git_repo_and_wheel(t / "bad_repo", t / "bad_dist", variant="faulty_zero_exit", operation_id="r2-bad", stage="pre_merge")
        good_build = builder.build_ledger_git_repo_and_wheel(t / "good_repo", t / "good_dist", variant="good", operation_id="r2-good", stage="pre_merge")
        landed_build = builder.build_ledger_git_repo_and_wheel(t / "landed_repo", t / "landed_dist", variant="good", version="1.0.1", operation_id="r2-landed", stage="landed", commit_message="landed release 1.0.1")

        def _exec_bound(label: str, binfo: dict, obligation_id: str, stage: str, expect_gate_rc: int):
            pdir = t / f"exec_{label}"
            pdir.mkdir(parents=True, exist_ok=True)
            (pdir / "subj.json").write_bytes(_canon(binfo["subject"]))
            (pdir / "exp_subj.json").write_bytes(_canon(binfo["expected_subject"]))
            (pdir / "rt.json").write_bytes(_canon(binfo["runtime_profile"]))
            (pdir / "rcpt.json").write_bytes(_canon(binfo["build_receipt"]))
            (pdir / "pol.json").write_bytes(_canon(binfo["trusted_policy"]))
            _, b_ack, _ = _cli_json(cli_bin, [
                "bind", "--oracle", str(t / "oracle.json"), "--oracle-sha256", oracle_sha,
                "--obligation", obligation_id, "--scope", "story", "--stage", stage,
                "--run-key", f"r2-run-{label}", "--subject", str(pdir / "subj.json"),
                "--profile", "installed-package/1", "--runtime-profile", str(pdir / "rt.json"),
                "--task-id", "r2-qual", "--suite", "ledger-cli-v2",
                "--out", str(pdir / "plan.json"),
            ])
            plan_obj = json.loads((pdir / "plan.json").read_bytes())
            plan_sha = b_ack["plan_sha256"] if "plan_sha256" in b_ack else _sha256((pdir / "plan.json").read_bytes())
            subj_digest = plan_obj["subject_digest"]
            _, fr1, _ = _cli_json(cli_bin, [
                "formal-check", "--plan", str(t / "fp1.json"),
                "--subject-digest", subj_digest, "--oracle-sha256", oracle_sha,
                "--out", str(pdir / "fr1.json"),
            ])
            _, fr2, _ = _cli_json(cli_bin, [
                "formal-check", "--plan", str(t / "fp2.json"),
                "--subject-digest", subj_digest, "--oracle-sha256", oracle_sha,
                "--out", str(pdir / "fr2.json"),
            ])
            _cli_json(cli_bin, [
                "run", "--format", "2", "--plan", str(pdir / "plan.json"),
                "--plan-sha256", plan_sha, "--out", str(pdir / "bundle"),
            ], expect_rc=None)
            _cli_json(cli_bin, [
                "export", "--format", "2", "--bundle", str(pdir / "bundle"),
                "--out", str(pdir / "export.json"), "--report-out", str(pdir / "report.json"),
                "--build-receipt", str(pdir / "rcpt.json"), "--policy", str(pdir / "pol.json"),
                "--subject", str(pdir / "exp_subj.json"), "--stage", stage,
                "--operation-id", binfo["expected_subject"]["operation_id"],
            ])
            exp_bytes = (pdir / "export.json").read_bytes()
            exp_sha = _sha256(exp_bytes)
            _cli_json(cli_bin, [
                "verify-export", "--format", "2", "--export", str(pdir / "export.json"),
                "--export-sha256", exp_sha, "--bundle", str(pdir / "bundle"),
                "--report", str(pdir / "report.json"),
            ])
            bound_fps = {fo["plan_id"] for fo in (plan_obj.get("formal_obligations") or [])}
            fr_args: list[str] = []
            if "FP-ledger-conservation" in bound_fps:
                fr_args.extend(["--formal-result", str(pdir / "fr1.json")])
            if "FP-ledger-count-monotone" in bound_fps:
                fr_args.extend(["--formal-result", str(pdir / "fr2.json")])
            _, gate_out, _ = _cli_json(cli_bin, [
                "gate", "--format", "2", "--export", str(pdir / "export.json"),
                "--require-lineage", "--oracle", str(t / "oracle.json"),
            ] + fr_args, expect_rc=expect_gate_rc)
            return pdir, json.loads(exp_bytes), json.loads((pdir / "report.json").read_bytes()), exp_sha, gate_out, fr1, fr2

        bad_dir, bad_exp, bad_rep, bad_esha, bad_gate, bad_fr1, bad_fr2 = _exec_bound("bad", bad_build, "OBL-ledger-cli-v2-pre_merge", "pre_merge", 1)
        good_dir, good_exp, good_rep, good_esha, good_gate, good_fr1, good_fr2 = _exec_bound("good", good_build, "OBL-ledger-cli-v2-pre_merge", "pre_merge", 0)
        land_dir, land_exp, land_rep, land_esha, land_gate, _, _ = _exec_bound("landed", landed_build, "OBL-ledger-cli-v2-landed", "landed", 0)

        assert good_exp["lineage_verified"] is True and good_exp["lineage_status"] == "verified"
        assert land_exp["lineage_verified"] is True and land_exp["lineage_status"] == "verified"
        assert good_exp["artifact_match"] is True and land_exp["artifact_match"] is True

        # 8. Advisory Failure Analyst via installed CLI leaves export bytes unchanged
        bad_exp_before = (bad_dir / "export.json").read_bytes()
        _, fa_out, _ = _cli_json(cli_bin, [
            "explain-failure", "--config", config_path, "--export", str(bad_dir / "report.json"),
            "--subject", str(t / "subject.json"), "--request-id", "r2-fa-1",
            "--operation-id", "r2-bad", "--attempt-id", "r2-att-fa-1", "--out", str(t / "fa.json"),
        ])
        fa_unchanged = (bad_dir / "export.json").read_bytes() == bad_exp_before

        # 9. Installed CLI negative controls
        def _gate_rc(args):
            rc, data, _ = _cli_json(cli_bin, ["gate", "--format", "2", "--export", str(good_dir / "export.json"), "--require-lineage", "--oracle", str(t / "oracle.json")] + args, expect_rc=None)
            return rc, data.get("reasons", [])

        rc_no_fr, _ = _gate_rc([])
        rc_one_fr, _ = _gate_rc(["--formal-result", str(good_dir / "fr1.json")])
        rc_dup_fr, _ = _gate_rc(["--formal-result", str(good_dir / "fr1.json"), "--formal-result", str(good_dir / "fr1.json")])
        (good_dir / "fr2_flip.json").write_bytes(_canon({**good_fr2, "required": False}))
        rc_flip, _ = _gate_rc(["--formal-result", str(good_dir / "fr1.json"), "--formal-result", str(good_dir / "fr2_flip.json")])
        (good_dir / "fr2_cex.json").write_bytes(_canon({**good_fr2, "status": "counterexample", "gate_hold": True}))
        rc_cex, _ = _gate_rc(["--formal-result", str(good_dir / "fr1.json"), "--formal-result", str(good_dir / "fr2_cex.json")])

        rc_stale_oracle, _, _ = _cli_json(cli_bin, [
            "verify-export", "--format", "2", "--export", str(good_dir / "export.json"),
            "--export-sha256", good_esha, "--bundle", str(good_dir / "bundle"),
            "--report", str(good_dir / "report.json"),
            "--oracle-sha256", "e" * 64,
        ], expect_rc=None)
        rc_wrong_sha, _, _ = _cli_json(cli_bin, [
            "verify-export", "--format", "2", "--export", str(good_dir / "export.json"),
            "--export-sha256", "0" * 64, "--bundle", str(good_dir / "bundle"),
            "--report", str(good_dir / "report.json"),
        ], expect_rc=None)
        tampered = t / "tampered_bundle"
        shutil.copytree(good_dir / "bundle", tampered)
        next((tampered / "evidence").glob("*.log")).write_bytes(b"TAMPERED")
        rc_tampered, _, _ = _cli_json(cli_bin, [
            "verify-export", "--format", "2", "--export", str(good_dir / "export.json"),
            "--export-sha256", good_esha, "--bundle", str(tampered),
            "--report", str(good_dir / "report.json"),
        ], expect_rc=None)

        neg = {
            "missing_formal_list_held": rc_no_fr == 2,
            "missing_one_formal_held": rc_one_fr == 2,
            "duplicate_formal_held": rc_dup_fr == 2,
            "flipped_required_held": rc_flip == 2,
            "counterexample_fails_passing_candidate": rc_cex == 1,
            "stale_oracle_pin_refused": rc_stale_oracle != 0,
            "wrong_export_sha_refused": rc_wrong_sha != 0,
            "tampered_evidence_refused": rc_tampered != 0,
        }
        assert all(neg.values()), f"negative control failed: {neg}"

        # 10. Zero-call offline replay across all completed stage artifacts
        replay_counts = {}
        for name, path in (
            ("acceptance", t / "acc.json"),
            ("verification", t / "ver.json"),
            ("integration", t / "int.json"),
            ("formal-1", t / "fp1_stage.json"),
            ("formal-2", t / "fp2_stage.json"),
            ("failure-analysis", t / "fa.json"),
        ):
            stage_name = "formal" if name.startswith("formal-") else name
            raw_art = json.loads(path.read_bytes())
            if name == "failure-analysis":
                raw_art = {k: v for k, v in raw_art.items() if k not in ("advisory_only", "export_digest", "native_verdict", "verdict_mutated")}
                (t / "fa_replay.json").write_bytes(_canon(raw_art))
                rpath = t / "fa_replay.json"
            else:
                rpath = path
            _, rep, _ = _cli_json(cli_bin, ["planner-replay", "--artifact", str(rpath), "--stage", stage_name])
            replay_counts[name] = rep["model_calls_dispatched"]
            assert replay_counts[name] == 0

        # 11. ManagerSensei #120 consumption of EXACT unmodified QA exports
        mgr_res = None
        if manager_repo:
            mgr_res = _check_manager_consumption(
                Path(manager_repo),
                good_export=good_exp, good_report=good_rep, good_export_sha=good_esha, good_build=good_build,
                bad_export=bad_exp, bad_report=bad_rep, bad_export_sha=bad_esha, bad_build=bad_build,
            )
            assert mgr_res["good_exact_export"]["status"] == "verified", mgr_res
            assert mgr_res["good_exact_export"]["qa_export_status"] == "verified", mgr_res
            assert mgr_res["unverified_export"]["status"] != "verified", mgr_res
            assert mgr_res["failed_export"]["status"] == "failed", mgr_res
            assert mgr_res["wrong_repo"]["status"] != "verified", mgr_res

    receipt = {
        "schema": "sensei.qa.round2-qualification-receipt/1.0",
        "standalone_manager_absent_during_qa": True,
        "stages": {
            "acceptance": _stage_receipt(acc_out, replay_counts["acceptance"]),
            "verification": _stage_receipt(ver_out, replay_counts["verification"]),
            "integration": {**_stage_receipt(int_out, replay_counts["integration"]), "scenario_count": len(int_out["payload"]["scenarios"])},
            "formal_1": _stage_receipt(fp1_stage, replay_counts["formal-1"]),
            "formal_2": _stage_receipt(fp2_stage, replay_counts["formal-2"]),
            "failure_analysis": {**_stage_receipt(fa_out, replay_counts["failure-analysis"]), "export_unchanged": fa_unchanged},
        },
        "risk_selection": {
            "ver_optional_check_ids": [c["check_id"] for c in opt_checks],
            "compiled_check_ids": draft_check_ids,
            "selected_mandatory_check_ids": risk_res["selected_mandatory_check_ids"],
            "selected_optional_check_ids": risk_res["selected_optional_check_ids"],
            "deprioritized_optional": risk_res["deprioritized_optional"],
            "ignored_mandatory_waive_attempts": risk_res["ignored_mandatory_waive_attempts"],
        },
        "oracle": {
            "design_sha256": manifest["design_sha256"],
            "oracle_sha256": oracle_sha,
            "distinct_expected_count": distinct_expected_count,
            "compiled_integration_check_ids": manifest["compiled_integration_check_ids"],
            "formal_obligation_count": len(manifest["formal_obligations"]),
        },
        "executions": {
            "faulty_baseline": {"verdict": bad_exp["verdict"], "gate_exit": bad_gate["exit_code"], "export_sha256": bad_esha, "source_qualified": bad_exp["source_qualified"], "lineage_status": bad_exp["lineage_status"]},
            "good_candidate": {"verdict": good_exp["verdict"], "gate_exit": good_gate["exit_code"], "export_sha256": good_esha, "source_qualified": good_exp["source_qualified"], "lineage_status": good_exp["lineage_status"], "checks": good_rep["checks"]},
            "good_landed": {"verdict": land_exp["verdict"], "gate_exit": land_gate["exit_code"], "export_sha256": land_esha, "source_qualified": land_exp["source_qualified"], "lineage_status": land_exp["lineage_status"]},
        },
        "negative_controls": neg,
        "manager_consumption": mgr_res,
    }
    Path(out_path).write_bytes(_canon(receipt))
    return receipt


def run_persona_qualification(cli_bin: str, config_path: str, fixtures_root: Path, out_path: str) -> dict:
    """Qualify #79-#83 configurable persona workflow (default + 4th specialist + selective replay)."""
    _assert_standalone()
    builder = _load_builder(fixtures_root)
    story_path = fixtures_root / "ledger-cli-v2" / "requirement.json"
    story = json.loads(story_path.read_bytes())

    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        subject = {
            "repo": "malsabbagh/ledger-cli-v2",
            "base": "1" * 40,
            "head": None,
            "source_id": story["story_id"],
            "content_sha256": _sha256(story_path.read_bytes()),
        }
        catalog = {
            "schema": "sensei.qa.profile-catalog/1.0",
            "profiles": {
                "installed-package/1": {
                    "profile_digest": _norm_sha({"profile": "installed-package/1", "version": "1.0.0"}),
                    "requires_teardown": True,
                    "max_timeout_seconds": 60,
                    "qualified": True,
                }
            },
        }
        policy = {
            "schema": "sensei.qa.policy/1.0",
            "limits": {"max_criteria": 64, "max_obligations": 64, "max_checks": 64, "design_bytes": 262144, "plan_bytes": 262144},
            "allowed_effects": ["offline_venv_install", "local_process_exec"],
        }
        (t / "story.json").write_bytes(_canon(story))
        (t / "subject.json").write_bytes(_canon(subject))
        (t / "contracts.json").write_bytes(_canon(story["interface_contracts"]))
        (t / "catalog.json").write_bytes(_canon(catalog))
        (t / "policy.json").write_bytes(_canon(policy))

        # 1. Default workflow-explain (NO workflow file, 0 calls)
        _, exp_def, _ = _cli_json(cli_bin, ["workflow-explain", "--profiles", "installed-package/1"])
        assert exp_def["recipe_id"] == "qa-default/1"
        assert exp_def["overlay_applied"] is False
        assert exp_def["model_calls_dispatched"] == 0
        assert [s["id"] for s in exp_def["stages"]] == ["acceptance", "verification", "integration"]

        # 2. Default plan-workflow (NO custom workflow file, real live local model calls)
        def_wf_dir = t / "wf_default"
        _, def_m, _ = _cli_json(cli_bin, [
            "plan-workflow", "--config", config_path, "--story", str(t / "story.json"),
            "--subject", str(t / "subject.json"), "--profiles", "installed-package/1",
            "--contracts", str(t / "contracts.json"), "--environments", "installed-package/1",
            "--policy-constraint", "Story crosses CLI and persistent filesystem datastore boundary: include 'persist_across_subprocess_restart' in boundary_obligations.",
            "--require-boundary-obligations", "--require-landed",
            "--request-id", "p83-def", "--operation-id", "p83-op", "--out-dir", str(def_wf_dir),
        ])
        assert def_m["status"] == "completed", def_m
        assert def_m["executed_stages"] == ["acceptance", "verification", "integration"]
        assert def_m["reused_stages"] == []
        assert def_m["total_model_calls"] >= 3

        # 3. Unchanged default replay -> 0 model calls
        def_replay_dir = t / "wf_default_replay"
        _, def_rep_m, _ = _cli_json(cli_bin, [
            "plan-workflow", "--config", config_path, "--story", str(t / "story.json"),
            "--subject", str(t / "subject.json"), "--profiles", "installed-package/1",
            "--contracts", str(t / "contracts.json"), "--environments", "installed-package/1",
            "--policy-constraint", "Story crosses CLI and persistent filesystem datastore boundary: include 'persist_across_subprocess_restart' in boundary_obligations.",
            "--require-boundary-obligations", "--require-landed",
            "--prior-manifest", str(def_wf_dir / "workflow-manifest.json"),
            "--request-id", "p83-def-rep", "--operation-id", "p83-op", "--out-dir", str(def_replay_dir),
        ])
        assert def_rep_m["total_model_calls"] == 0, def_rep_m
        assert def_rep_m["reused_stages"] == ["acceptance", "verification", "integration"]

        def _compile_freeze_run(label: str, wf_dir: Path, wf_manifest: dict):
            ver_out = json.loads((wf_dir / "stage-verification.json").read_bytes())
            int_out = json.loads((wf_dir / "stage-integration.json").read_bytes())
            overrides = _build_distinct_overrides(ver_out["payload"], int_out["payload"])
            ovr_path = t / f"overrides_{label}.json"
            ovr_path.write_bytes(_canon(overrides))
            comp_dir = t / f"compile_{label}"
            _, comp_m, _ = _cli_json(cli_bin, [
                "compile-oracle", "--require-landed", "--subject", str(t / "subject.json"),
                "--acceptance", str(wf_dir / "stage-acceptance.json"),
                "--verification", str(wf_dir / "stage-verification.json"),
                "--integration", str(wf_dir / "stage-integration.json"),
                "--workflow-manifest", str(wf_dir / "workflow-manifest.json"),
                "--check-overrides", str(ovr_path),
                "--catalog", str(t / "catalog.json"),
                "--owner", "qa-lead", "--scope", "story", "--stage", "pre_merge",
                "--out-dir", str(comp_dir),
            ])
            _, prev, _ = _cli_json(cli_bin, [
                "oracle-preview", "--inventory", str(comp_dir / "inventory.json"),
                "--draft", str(comp_dir / "draft.json"),
                "--policy", str(t / "policy.json"), "--catalog", str(t / "catalog.json"),
            ])
            assert prev["valid_for_freeze"] is True, prev
            approval = {
                "schema": "sensei.qa.oracle-approval/1.0",
                "approval_ref": f"APP-{label}",
                "approver": "qa-lead",
                "decision": "approved",
                "design_sha256": prev["design_sha256"],
            }
            app_path = t / f"approval_{label}.json"
            app_path.write_bytes(_canon(approval))
            ora_path = t / f"oracle_{label}.json"
            ack_path = t / f"oracle_ack_{label}.json"
            _cli_json(cli_bin, [
                "oracle-freeze", "--inventory", str(comp_dir / "inventory.json"),
                "--draft", str(comp_dir / "draft.json"), "--approval", str(app_path),
                "--policy", str(t / "policy.json"), "--catalog", str(t / "catalog.json"),
                "--out", str(ora_path), "--ack-out", str(ack_path),
            ])
            ora_sha = json.loads(ack_path.read_bytes())["oracle_sha256"]

            bad_b = builder.build_ledger_git_repo_and_wheel(t / f"{label}_bad_r", t / f"{label}_bad_d", variant="faulty_zero_exit", operation_id=f"{label}-bad", stage="pre_merge")
            good_b = builder.build_ledger_git_repo_and_wheel(t / f"{label}_good_r", t / f"{label}_good_d", variant="good", operation_id=f"{label}-good", stage="pre_merge")

            def _run_one(kind: str, binfo: dict, expect_rc: int):
                pdir = t / f"exec_{label}_{kind}"
                pdir.mkdir(parents=True, exist_ok=True)
                (pdir / "subj.json").write_bytes(_canon(binfo["subject"]))
                (pdir / "exp_subj.json").write_bytes(_canon(binfo["expected_subject"]))
                (pdir / "rt.json").write_bytes(_canon(binfo["runtime_profile"]))
                (pdir / "rcpt.json").write_bytes(_canon(binfo["build_receipt"]))
                (pdir / "pol.json").write_bytes(_canon(binfo["trusted_policy"]))
                _, b_ack, _ = _cli_json(cli_bin, [
                    "bind", "--oracle", str(ora_path), "--oracle-sha256", ora_sha,
                    "--obligation", "OBL-ledger-cli-v2-pre_merge", "--scope", "story", "--stage", "pre_merge",
                    "--run-key", f"{label}-{kind}", "--subject", str(pdir / "subj.json"),
                    "--profile", "installed-package/1", "--runtime-profile", str(pdir / "rt.json"),
                    "--task-id", f"{label}-qual", "--suite", "ledger-cli-v2",
                    "--out", str(pdir / "plan.json"),
                ])
                psha = b_ack["plan_sha256"] if "plan_sha256" in b_ack else _sha256((pdir / "plan.json").read_bytes())
                _cli_json(cli_bin, [
                    "run", "--format", "2", "--plan", str(pdir / "plan.json"),
                    "--plan-sha256", psha, "--out", str(pdir / "bundle"),
                ], expect_rc=None)
                _cli_json(cli_bin, [
                    "export", "--format", "2", "--bundle", str(pdir / "bundle"),
                    "--out", str(pdir / "export.json"), "--report-out", str(pdir / "report.json"),
                    "--build-receipt", str(pdir / "rcpt.json"), "--policy", str(pdir / "pol.json"),
                    "--subject", str(pdir / "exp_subj.json"), "--stage", "pre_merge",
                    "--operation-id", binfo["expected_subject"]["operation_id"],
                ])
                eb = (pdir / "export.json").read_bytes()
                esha = _sha256(eb)
                _cli_json(cli_bin, [
                    "verify-export", "--format", "2", "--export", str(pdir / "export.json"),
                    "--export-sha256", esha, "--bundle", str(pdir / "bundle"),
                    "--report", str(pdir / "report.json"),
                ])
                _, gate_out, _ = _cli_json(cli_bin, [
                    "gate", "--format", "2", "--export", str(pdir / "export.json"),
                    "--require-lineage", "--oracle", str(ora_path),
                ], expect_rc=None)
                if gate_out.get("exit_code") != expect_rc:
                    rep_obj = json.loads((pdir / "report.json").read_bytes())
                    raise SystemExit(
                        f"Gate mismatch for {label}/{kind}: got rc={gate_out.get('exit_code')} expected={expect_rc}\n"
                        f"GATE={json.dumps(gate_out)}\n"
                        f"CHECKS={json.dumps(rep_obj.get('checks'), indent=2)}\n"
                        f"OVERRIDES={json.dumps(overrides, indent=2)}"
                    )
                return {"verdict": json.loads(eb)["verdict"], "gate_exit": gate_out["exit_code"], "export_sha256": esha}

            bad_res = _run_one("bad", bad_b, 1)
            good_res = _run_one("good", good_b, 0)
            return {
                "compile_manifest": comp_m,
                "design_sha256": prev["design_sha256"],
                "oracle_sha256": ora_sha,
                "faulty_baseline": bad_res,
                "good_candidate": good_res,
            }

        def_exec = _compile_freeze_run("default", def_wf_dir, def_m)

        # 4. Extended overlay (4th specialist qa-advice/1 + verification prompt/model override)
        ov_dir = t / "overlay"
        (ov_dir / "prompts").mkdir(parents=True)
        (ov_dir / "prompts" / "verification_team.md").write_text(
            "Ensure every mandatory criterion has a required check with clear discriminating negative controls.\n",
            encoding="utf-8",
        )
        (ov_dir / "prompts" / "edge_cases.md").write_text(
            "Suggest concrete restart, empty-store, and conservation edge-case recommendations linked to criterion_ids.\n",
            encoding="utf-8",
        )
        overlay = {
            "schema": "sensei.qa.workflow-overlay/1.0",
            "base": "qa-default/1",
            "override": {
                "verification": {
                    "prompt": "prompts/verification_team.md",
                    "model": "qwen2.5-coder:14b",
                }
            },
            "add": [
                {
                    "id": "edge-cases",
                    "kind": "qa-advice/1",
                    "before": "verification",
                    "reads": ["acceptance.criteria"],
                    "feeds": "verification.advice",
                    "prompt": "prompts/edge_cases.md",
                    "model": "gemma4:latest",
                    "optional": True,
                }
            ],
        }
        ov_path = ov_dir / "workflow.json"
        ov_path.write_bytes(_canon(overlay))

        _, exp_ext, _ = _cli_json(cli_bin, [
            "workflow-explain", "--workflow", str(ov_path), "--config", config_path,
            "--profiles", "installed-package/1",
        ])
        assert exp_ext["overlay_applied"] is True
        assert exp_ext["model_calls_dispatched"] == 0
        assert [s["id"] for s in exp_ext["stages"]] == ["acceptance", "edge-cases", "verification", "integration"]
        assert exp_ext["effective_recipe_sha256"] != exp_def["effective_recipe_sha256"]

        # Selective invalidation: reuse `acceptance` from default manifest, run ONLY edge-cases/verification/integration
        ext_wf_dir = t / "wf_extended"
        _, ext_m, _ = _cli_json(cli_bin, [
            "plan-workflow", "--config", config_path, "--story", str(t / "story.json"),
            "--subject", str(t / "subject.json"), "--profiles", "installed-package/1",
            "--workflow", str(ov_path),
            "--contracts", str(t / "contracts.json"), "--environments", "installed-package/1",
            "--policy-constraint", "Story crosses CLI and persistent filesystem datastore boundary: include 'persist_across_subprocess_restart' in boundary_obligations.",
            "--require-boundary-obligations", "--require-landed",
            "--prior-manifest", str(def_wf_dir / "workflow-manifest.json"),
            "--request-id", "p83-ext", "--operation-id", "p83-op", "--out-dir", str(ext_wf_dir),
        ])
        assert ext_m["status"] == "completed", ext_m
        assert ext_m["reused_stages"] == ["acceptance"], ext_m
        assert ext_m["executed_stages"] == ["edge-cases", "verification", "integration"], ext_m
        edge_art = json.loads((ext_wf_dir / "stage-edge-cases.json").read_bytes())
        assert edge_art["payload"]["advisory_only"] is True

        ext_exec = _compile_freeze_run("extended", ext_wf_dir, ext_m)
        assert "edge-cases" in ext_exec["compile_manifest"]["workflow_provenance"]["specialist_digests"]

        # 5. Unchanged extended replay -> 0 model calls, all 4 stages reused
        ext_replay_dir = t / "wf_extended_replay"
        _, ext_rep_m, _ = _cli_json(cli_bin, [
            "plan-workflow", "--config", config_path, "--story", str(t / "story.json"),
            "--subject", str(t / "subject.json"), "--profiles", "installed-package/1",
            "--workflow", str(ov_path),
            "--contracts", str(t / "contracts.json"), "--environments", "installed-package/1",
            "--policy-constraint", "Story crosses CLI and persistent filesystem datastore boundary: include 'persist_across_subprocess_restart' in boundary_obligations.",
            "--require-boundary-obligations", "--require-landed",
            "--prior-manifest", str(ext_wf_dir / "workflow-manifest.json"),
            "--request-id", "p83-ext-rep", "--operation-id", "p83-op", "--out-dir", str(ext_replay_dir),
        ])
        assert ext_rep_m["total_model_calls"] == 0, ext_rep_m
        assert ext_rep_m["reused_stages"] == ["acceptance", "edge-cases", "verification", "integration"]

        # 6. Installed CLI negative controls for persona overlays
        bad_cases = {
            "config_conflict": {"schema": "sensei.qa.workflow-overlay/1.0", "base": "qa-default/1", "override": {"verification": {"model": "gemma4:latest", "route": {"provider": "local-ollama", "model": "qwen2.5-coder:14b"}}}},
            "invalid_role": {"schema": "sensei.qa.workflow-overlay/1.0", "base": "qa-default/1", "add": [{"id": "bad-r", "kind": "qa-advice/1", "role": "approver", "before": "verification", "reads": ["acceptance.criteria"], "feeds": "verification.advice"}]},
            "unknown_stage": {"schema": "sensei.qa.workflow-overlay/1.0", "base": "qa-default/1", "override": {"nope": {"model": "gemma4:latest"}}},
            "forward_port": {"schema": "sensei.qa.workflow-overlay/1.0", "base": "qa-default/1", "add": [{"id": "fwd", "kind": "qa-advice/1", "before": "verification", "reads": ["verification.checks"], "feeds": "verification.advice"}]},
            "invalid_feed": {"schema": "sensei.qa.workflow-overlay/1.0", "base": "qa-default/1", "add": [{"id": "bf", "kind": "qa-advice/1", "before": "verification", "reads": ["acceptance.criteria"], "feeds": "verification.checks"}]},
            "prompt_traversal": {"schema": "sensei.qa.workflow-overlay/1.0", "base": "qa-default/1", "override": {"verification": {"prompt": "../secret.md"}}},
        }
        neg_results = {}
        for name, obj in bad_cases.items():
            bp = ov_dir / f"bad_{name}.json"
            bp.write_bytes(_canon(obj))
            rc, parsed, _ = _cli_json(cli_bin, ["workflow-explain", "--workflow", str(bp)], expect_rc=None)
            neg_results[f"{name}_refused"] = rc == 2 and parsed.get("verdict") == "blocked"
        assert all(neg_results.values()), neg_results

        # Stale workflow manifest refused by compile-oracle
        rc_stale_wf, _, _ = _cli_json(cli_bin, [
            "compile-oracle", "--require-landed", "--subject", str(t / "subject.json"),
            "--acceptance", str(ext_wf_dir / "stage-acceptance.json"),
            "--verification", str(ext_wf_dir / "stage-verification.json"),
            "--integration", str(ext_wf_dir / "stage-integration.json"),
            "--workflow-manifest", str(def_wf_dir / "workflow-manifest.json"),
            "--catalog", str(t / "catalog.json"),
            "--out-dir", str(t / "stale_wf_out"),
        ], expect_rc=None)
        neg_results["stale_workflow_manifest_refused"] = rc_stale_wf == 2
        assert neg_results["stale_workflow_manifest_refused"]

    receipt = {
        "schema": "sensei.qa.persona-qualification-receipt/1.0",
        "standalone_manager_absent_during_qa": True,
        "default_workflow": {
            "explain": {"recipe_id": exp_def["recipe_id"], "effective_recipe_sha256": exp_def["effective_recipe_sha256"], "model_calls_dispatched": exp_def["model_calls_dispatched"], "stages": [s["id"] for s in exp_def["stages"]]},
            "manifest_sha256": def_m["manifest_sha256"],
            "executed_stages": def_m["executed_stages"],
            "total_model_calls": def_m["total_model_calls"],
            "replay_total_model_calls": def_rep_m["total_model_calls"],
            "stage_routes": {s["id"]: {"model": s["route"]["observed_model"], "calls": s["calls"], "tokens": s["route"]["usage"]["total_tokens"], "cost_usd": s["route"]["usage"]["cost_usd"], "artifact_digest": s["artifact_digest"]} for s in def_m["stages"]},
            "executions": def_exec,
        },
        "extended_workflow": {
            "explain": {"recipe_id": exp_ext["recipe_id"], "overlay_sha256": exp_ext["overlay_sha256"], "effective_recipe_sha256": exp_ext["effective_recipe_sha256"], "model_calls_dispatched": exp_ext["model_calls_dispatched"], "stages": [s["id"] for s in exp_ext["stages"]]},
            "manifest_sha256": ext_m["manifest_sha256"],
            "reused_stages_from_default": ext_m["reused_stages"],
            "executed_stages": ext_m["executed_stages"],
            "total_model_calls": ext_m["total_model_calls"],
            "replay_total_model_calls": ext_rep_m["total_model_calls"],
            "stage_routes": {s["id"]: {"model": s["route"]["observed_model"], "calls": s["calls"], "reused": s["reused_from_prior"], "tokens": s["route"]["usage"]["total_tokens"], "cost_usd": s["route"]["usage"]["cost_usd"], "artifact_digest": s["artifact_digest"]} for s in ext_m["stages"]},
            "specialist_advisory_only": True,
            "executions": ext_exec,
        },
        "negative_controls": neg_results,
    }
    Path(out_path).write_bytes(_canon(receipt))
    return receipt


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--mode", choices=("p0", "persona"), default="p0")
    p.add_argument("--cli", required=True)
    p.add_argument("--config", required=True)
    p.add_argument("--fixtures-root", default=str(Path(__file__).resolve().parent.parent / "fixtures"))
    p.add_argument("--out", required=True)
    p.add_argument("--manager-repo", default=None)
    args = p.parse_args()
    if args.mode == "persona":
        receipt = run_persona_qualification(args.cli, args.config, Path(args.fixtures_root), args.out)
    else:
        receipt = run_round2_qualification(args.cli, args.config, Path(args.fixtures_root), args.out, args.manager_repo)
    print(json.dumps(receipt, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
