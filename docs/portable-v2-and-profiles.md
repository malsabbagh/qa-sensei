# Portable `sensei.candidate/2.0` and Optional Profile Decisions (Slice 8, Q4–Q5)

This document records the additive `sensei.candidate/2.0` separation between
portable source identity, verification contract, and QA execution binding
([`#8`](https://github.com/malsabbagh/qa-sensei/issues/8)), along with the
separate Q4 and Q5 profile adoption and deferral decisions.

> **Invariants:** `delivery_authorized: false`, `publication: null`,
> `fabricated_passes: 0`. No peer package imports, no secret values, and no
> local checkout paths are stored inside `SourceSubject`.

## 1. Additive `sensei.candidate/2.0` Contract

All digests are lowercase 64-hex SHA-256 over canonical JSON:

```python
json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
```

Historical `sensei.candidate/1.0`, `sensei.qa/1.0`, `qasensei_contracts/v1/*`,
and all v1 CLI validators/receipts remain unchanged.

| Object | Schema | Closed Keys |
| --- | --- | --- |
| `SourceSubject` | `sensei.source-subject/2.0` | `schema`, `repository_id`, `base_commit`, `merge_base_commit`, `commit`, `tree`, `diff_sha256`, `dirty` (`false`), `untracked_sha256` |
| `VerificationContract` | `sensei.verification-contract/2.0` | `schema`, `policy_sha256`, `suite_id`, `oracle_sha256`, `fixture_sha256`, `required_roles` |
| `ExecutionBinding` | `sensei.execution-binding/2.0` | `schema`, `component` (`manager\|code\|qa\|review`), `execution_id`, `workspace_digest`, `environment_sha256`, `tool_version`, `generation_profile` |
| Envelope | `sensei.candidate/2.0` | `schema`, `source_subject`, `source_subject_sha256`, `verification_contract`, `verification_contract_sha256`, `portable_identity_sha256`, `execution_binding`, `execution_binding_sha256`, `v1_projection_sha256` |

Derived digests:

- `source_subject_sha256 = sha256(canonical_json(source_subject))`
- `verification_contract_sha256 = sha256(canonical_json(verification_contract))`
- `portable_identity_sha256 = sha256(canonical_json({"source_subject_sha256": ..., "verification_contract_sha256": ...}))`
- `execution_binding_sha256 = sha256(canonical_json(execution_binding))`

### Separation guarantees

1. `SourceSubject.repository_id` accepts only a logical repository slug (e.g.,
   `malsabbagh/qa-sensei`) or non-local remote URI (`https://`, `http://`,
   `ssh://`, `git://`, or SCP `git@host:owner/repo`). Local filesystem paths
   (absolute paths, `~`, `./`, `../`, Windows drives, `file:` URIs, and
   loopback hosts) are refused with `non_portable_repository_id`.
2. Local checkout paths are hashed into `ExecutionBinding.workspace_digest`
   and never appear in `SourceSubject`.
3. Observed runtime environment (`environment_sha256`), component role,
   execution ID, tool version, and generation profile live exclusively in
   `ExecutionBinding`.
4. Declared `policy_sha256`, `suite_id`, `oracle_sha256`, `fixture_sha256`, and
   sorted unique `required_roles` live in `VerificationContract`.
5. Mapping from `sensei.candidate/1.0` (`map_v1_candidate_to_v2`) preserves
   `v1_projection_sha256` without mutating the v1 object.
6. Offline bundle verification (`verify_portable_qa_bundle`) checks bundle
   integrity, `oracle_sha256`, `suite_id`, `fixture_sha256`, capture status,
   and optional build provenance without opening historical checkout paths.
   Dirty, untracked, symlink, and gitlink checkouts remain refused on both v1
   and v2 Git inspection.

### Packaged schemas

Four closed Draft 2020-12 schemas are added under `qasensei_contracts/v2/`:

- `source-subject-v2.schema.json`
- `verification-contract-v2.schema.json`
- `execution-binding-v2.schema.json`
- `candidate-v2.schema.json`

## 2. Q4 and Q5 Optional Profile Decisions

Optional profiles do **not** gate the four-CLI trial. Each selected profile
requires a named target and a scoped reviewed issue before implementation,
followed by positive and negative installed evidence before being activated or
advertised as qualified.

| Area | Profile / Target | Status | Existing Evidence | Decision |
| --- | --- | --- | --- | --- |
| Q4 | `container-service/1` (`#20`) on `linux/amd64` | Qualified (opt-in) | [CI run `50641489422`](https://github.com/malsabbagh/qa-sensei/actions/runs/50641489422/job/156262463852) on `0673450` (Docker Engine `29.4.2`, API `1.54`, kernel `7.0.0-1024-azure`, `set -euo pipefail`, zero skips); docs in [container-service-profile.md](container-service-profile.md) | **Adopted for opt-in `linux/amd64` journeys only.** Non-`linux/amd64` hosts report `qualified: false`. |
| Q4 | `browser-journey/1` (`#23`) on `linux/amd64` | Qualified (opt-in, lazy Playwright dep) | [CI run `50641489422`](https://github.com/malsabbagh/qa-sensei/actions/runs/50641489422/job/156262463294) on `0673450` (Playwright `1.66.1`, Chrome for Testing `161.0.8219.4`, `chromium_sandbox=True`, `set -euo pipefail`, zero skips); docs in [browser-journey-profile.md](browser-journey-profile.md) | **Adopted for opt-in `linux/amd64` browser journeys only.** Base wheel keeps `dependencies = []`; hosts without Playwright or outside `linux/amd64` report `installed: false` / `qualified: false`. |
| Q5 | `installed-package/1` (`#22`) on `linux` / `darwin` (CPython 3.11 & 3.14) | Active (base wheel, offline venv) | Default push/PR CI on Ubuntu Linux Python 3.11 & 3.14 (`.github/workflows/ci.yml`); local macOS `arm64` evidence in [`PROGRESS.md`](../PROGRESS.md); docs in [installed-package-profile.md](installed-package-profile.md) | **Adopted for isolated offline wheel verification.** No package index access is performed. |
| Q4 | Non-`linux/amd64` container & browser targets (`linux/arm64`, `darwin/arm64`, Windows) | **Deferred** | No qualification run exists; descriptors emit `unqualified_platform:<os>/<arch>` | Deferred until a named journey and scoped issue require the target, with positive and negative installed evidence before advertisement. |
| Q4 | Additional OS-level sandboxing profiles beyond v1 process groups, container hardening (`#20`), and Chromium sandbox (`#23`) | **Deferred** | No named journey requires additional OS sandbox wrappers (e.g., seccomp/AppArmor custom profiles or Firecracker/VM sandboxes) | Deferred; existing v1 `capabilities` documents trusted local process-group containment honestly without claiming OS sandboxing. |
| Q5 | Distribution expansion (registry publication, signed release channels, Windows wheel qualification, expanded OS/arch matrices) | **Deferred** | No package-registry release is claimed in [`PROGRESS.md`](../PROGRESS.md) | Deferred until a named distribution target is authorized under a scoped reviewed issue with release-channel qualification evidence. |

## 3. Coordination & Scope

This work aligns with the shared `sensei.candidate/2.0` contract coordinated
with `manager-sensei#12`, `code-sensei#79`, and `review-sensei#683`. Native QA
execution, evidence custody, and verdict derivation remain in `qa-sensei`.
Profile-specific offline prototypes (`#20`, `#22`, `#23`) supply their own
evidence and do not require umbrella closure here.
