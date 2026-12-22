# QA-Sensei v2 Acceptance Verification Guide (Epic #18)

This guide covers the additive `--format 2` workflow introduced under
[Epic #18](https://github.com/malsabbagh/qa-sensei/issues/18) (`#21`, `#19`,
`#22`, `#20`, `#23`). All v1 commands, `qasensei_contracts/v1/` schemas, and
v1 exit codes remain unchanged, and the wheel keeps `dependencies = []`.

## Worked CLI transcript

This sequence runs offline with an installed `qa-sensei`, `python3` and POSIX
shell tools. Set `QA_SOURCE` to a checkout or unpacked source distribution of the
installed revision, then run the blocks in order, in one shell, from an empty
scratch directory.

`fixture-double/1` is a deterministic test double. The sequence demonstrates the
evidence protocol and says nothing about a real product; the subject, build
receipt and trust policy are synthetic. For a real service, bind the real profile
(for example [`container-service/1`](container-service-profile.md)) with its
pinned artifact digest on a qualified host.

```sh
sha256() { python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$1"; }

mkdir qa-producer && cd qa-producer
cp "$QA_SOURCE"/fixtures/notes-v2/inventory.json "$QA_SOURCE"/fixtures/notes-v2/draft.json \
  "$QA_SOURCE"/fixtures/notes-v2/approval.json "$QA_SOURCE"/fixtures/notes-v2/policy.json \
  "$QA_SOURCE"/fixtures/notes-v2/catalog.json .

cat > subject.json <<'EOF'
{"kind": "service", "label": "B", "source_qualified": false, "candidate_ref": "cand-B",
 "operation_id": "op-1",
 "artifact": {"kind": "fixture", "platform": "any", "algorithm": "sha256", "digest_scope": "fixture",
  "expected_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}
EOF
```

`policy.json` above is the oracle policy. The `--policy` option of `report`,
`export`, `verify-export` and `gate` takes a different file: the build trust
policy.

```sh
cat > build-receipt.json <<'EOF'
{"schema": "sensei.code.build-receipt/1.0", "producer": "code-sensei", "operation_id": "op-1",
 "receipt_id": "br-op-1", "plan_sha256": "7777777777777777777777777777777777777777777777777777777777777777",
 "revision": "rev-1", "scope": "integrated_feature", "stage": "pre_merge", "repository": "/repos/notes",
 "base_commit": "1111111111111111111111111111111111111111",
 "commit": "2222222222222222222222222222222222222222",
 "tree": "3333333333333333333333333333333333333333",
 "diff_sha256": "4444444444444444444444444444444444444444444444444444444444444444",
 "recipe_sha256": "5555555555555555555555555555555555555555555555555555555555555555",
 "materials_sha256": "6666666666666666666666666666666666666666666666666666666666666666",
 "builder_id": "builder-synthetic", "builder_profile": "synthetic/1", "platform": "any",
 "output_kind": "fixture", "digest_algorithm": "sha256", "digest_scope": "fixture",
 "output_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
 "authenticated": true, "attestation_ref": "attest://code-sensei/op-1",
 "created_at": "2026-12-20T00:00:00Z"}
EOF
cat > build-policy.json <<'EOF'
{"policy_id": "notes-v2-build-trust", "trusted_producers": ["code-sensei"],
 "trusted_builders": ["builder-synthetic"], "allowed_attestation_prefixes": ["attest://code-sensei/"],
 "require_authenticated": true}
EOF
```

Freeze the oracle, bind one obligation and execute it once:

```sh
# 1. Discover v2 schemas, limits, and live profile availability
qa-sensei capabilities --profiles --json
qa-sensei schema oracle --format 2

# 2. Preview and freeze an immutable oracle from acceptance criteria
qa-sensei oracle-preview --inventory inventory.json --draft draft.json \
  --policy policy.json --catalog catalog.json
qa-sensei oracle-freeze --inventory inventory.json --draft draft.json \
  --approval approval.json --policy policy.json --catalog catalog.json \
  --out oracle.json --ack-out oracle-ack.json
ORACLE_SHA="$(sha256 oracle.json)"

# 3. Bind a frozen obligation to an exact execution subject
qa-sensei bind --oracle oracle.json --oracle-sha256 "$ORACLE_SHA" \
  --obligation OBL-INT-B --scope integrated_feature --stage pre_merge \
  --run-key run-1 --subject subject.json --profile fixture-double/1 \
  --task-id notes --suite notes-v2 --out plan.json
PLAN_SHA="$(sha256 plan.json)"

# 4. Execute once into an exclusively created bundle directory
qa-sensei run --format 2 --plan plan.json --plan-sha256 "$PLAN_SHA" --out bundle/
```

Report and export outside the completed bundle. `--out transfer/` creates that
directory with `transfer/export.json` and its sibling `transfer/report.json`
(alternatively, name both files with `--out` and `--report-out`). Neither command
redispatches a check. Record the export digest now, on the producer.

```sh
# 5. Report and export (read the bundle only)
qa-sensei report --format 2 --bundle bundle/ --build-receipt build-receipt.json \
  --policy build-policy.json --stage pre_merge --operation-id op-1 --render-out report.md
qa-sensei export --format 2 --bundle bundle/ --out transfer/ \
  --build-receipt build-receipt.json --policy build-policy.json
EXPORT_SHA256="$(sha256 transfer/export.json)"
```

Send `$EXPORT_SHA256`, `$PLAN_SHA`, `$ORACLE_SHA` and the expected task, suite,
operation, obligation, scope and stage with the handoff record, separately from
the transferred files. Never hash the received `export.json` and pass that value
back as the expected digest; it would accept a replaced export.

```sh
# 6. Relocate the evidence. The trust policy is the consumer's own file.
mkdir ../qa-consumer
cp -R bundle transfer build-receipt.json ../qa-consumer/
cp build-policy.json ../qa-consumer/
cd ../qa-consumer
```

```sh
# 7. Verify offline with the retained pins, twice, then gate
for replay in replay-1.json replay-2.json; do
  qa-sensei verify-export --format 2 --export transfer/export.json \
    --export-sha256 "$EXPORT_SHA256" --bundle bundle/ \
    --build-receipt build-receipt.json --policy build-policy.json \
    --task-id notes --suite notes-v2 --operation-id op-1 --obligation-id OBL-INT-B \
    --scope integrated_feature --stage pre_merge \
    --plan-sha256 "$PLAN_SHA" --oracle-sha256 "$ORACLE_SHA" > "$replay"
  cmp transfer/export.json "$replay"
done
qa-sensei gate --format 2 --bundle bundle/ --build-receipt build-receipt.json \
  --policy build-policy.json --operation-id op-1 --stage pre_merge
```

Every command above exits `0`. `verify-export` returns the retained export
bytes and the gate reports `verdict: "passed"` with `lineage_status: "verified"`.
It also reports `source_qualified: false`, because this subject binds an artifact
digest and no source candidate. Verification succeeds for an authentic failed
result too; read `verdict` and gate it. If a plan declares captures, keep `transfer/` outside the completed bundle, carry
both `transfer/export.json` and its sibling `report.json` along with the bundle,
build receipt, policy and captures directory, and pass `--captures-dir` to
`report`, `export`, `verify-export` and `gate` (omitting it leaves
`optional_captures_status` `absent` on a raw `gate --format 2` call).

## Refusals at verification

Each case exits `2` with a `status: "blocked"` JSON result and leaves the
evidence unchanged.

| Case | `code` |
| --- | --- |
| `--export-sha256` omitted | `invalid_arguments` |
| Wrong digest, or an altered `export.json` | `export_sha256_mismatch` |
| `--export` names a directory, such as `transfer/` | `unsafe_path` |
| `--export` names a missing file | `internal_error` (the message names the path) |
| `--bundle` names a missing directory | `invalid_bundle` |
| Receipt and policy that do not reproduce the recorded lineage, such as `--policy` without `--build-receipt` | `provenance_mismatch` |

`verify-export` recomputes lineage only when you pass `--build-receipt`,
`--policy` or `--verification`. With none of them it returns the producer's
recorded `lineage_status` without checking it, so pass the consumer's receipt and
policy whenever lineage matters.

## Recovering owned resources

Only when a receipt or report lists an unresolved obligation whose
`recovery_ref` names a journal, and you are authorized to remove those resources:

```sh
qa-sensei reconcile --format 2 --profile installed-package/1 --journal journal.json
qa-sensei reconcile --format 2 --profile container-service/1 --journal journal.json
```

Use the profile and journal path from that obligation; the container form calls
the local Docker CLI. A missing journal exits `2` with `journal_unreadable`.
The `fixture-double/1` sequence above creates no journal.

## Exit codes for `gate --format 2`
- `0`: `verdict == "passed"`, clean cleanup, valid proof, verified lineage.
- `1`: witnessed behavioral failure (`verdict == "failed"`) without holds (when lineage is allowed unverified or verified).
- `2`: hold or incomplete (`invalid_required_proof`, `tampered_captures`, `unresolved_cleanup`, `lineage_mismatch`, missing lineage when required, or `incomplete` verdict). Failure + unresolved cleanup preserves BOTH `verdict == "failed"` and `cleanup_status == "unresolved"` with exit code `2`.

## Pin acquisition and staging

- **Oracle pin:** Freeze once with `oracle-freeze` and retain `oracle_sha256` alongside `design_sha256` and `policy_sha256`. Never mutate a frozen oracle; bind a new plan per stage (`pre_merge` vs `post_merge`).
- **Export pin:** Hash the exact `export.json` bytes at production and deliver the value with the expected handoff, apart from the files. `verify-export` requires it as `--export-sha256`.
- **Build receipt pin (Code `#100`):** Pass the exact stage-matched `sensei.code.build-receipt/1.0`. Reusing a `pre_merge` receipt for `post_merge` fails with `lineage_status: "mismatch"` even when `output_sha256` bytes are identical.
- **Artifact pin:**
  - `installed-package/1` pins `expected_wheel_sha256` and `lock_path`.
  - `container-service/1` requires `artifact.expected_sha256` (refuses execution with `missing_image_digest` if absent).
  - `browser-journey/1` enforces loopback-only `OriginGuard` and relative routes.

## Packaged v2 schema digests (`schema_digests_v2()`)

| Schema | SHA-256 |
| --- | --- |
| `browser-journey-profile` | `6f165bed23201b040b5ab98c65c4ba4d2aa1930c33f99f8afcc83787060cca6d` |
| `build-receipt` | `e89490e1497ac97d11f67cee498358cd05282e60bec117c1cd7b01139e64f1e3` |
| `capabilities` | `397ad482379778440461b52d97a01671aae08af35ff081c3f6cb202a88ece839` |
| `complete-marker-v2` | `eeba3d6300eaa20a26bf15b1da4b3c96fcb980a7078037339b4fd7bfc53709d5` |
| `container-service-profile` | `29c7164cd728ed07c058fa0f702d1417eec08af7850c5b95dccaec4d276e9e0a` |
| `export-v2` | `2d5fdd4832c89408476350835be5b062c7058083389cece8d895eb8e0c8a9d1c` |
| `handoff-v2` | `8e81c16898ed08c659c71f6e43c585c0097d6c144b0a4702872d0e5bfb1847cb` |
| `installed-package-profile` | `f6ec5ec27cf20bdba91eefbe181df70a89e81653e39c89555134359863daf3ab` |
| `manifest-v2` | `51aa2bb7e0fcb322946acdb5ed510d08da26aa0bf2c7cc8a04db43e8bdd21185` |
| `oracle` | `bb35ee1e31cc68c8b394e6dd70a20025c32f61d4fe4327562015b9db0a902799` |
| `oracle-ack` | `961a7bb0898cbc56feb1a88262e633ea7c3b2dca703962021d3bbcda5936f43b` |
| `oracle-draft` | `17c259ebba51e395a824a2b78162c848d3afc4e7641f9422cca12cea1bc8039a` |
| `oracle-preview` | `90f66602fc8f880cd4897faa641e823f5f6b1929313be02b58d1daebe627e0a6` |
| `plan-v2` | `0ff098b5c5dbb033faa9b0d4d545ca6ad1f78537d9f057e5539de8bfcbc4fac6` |
| `receipt-v2` | `34e1237f0913493f3021dcf5d9ff88ed37e24c4edf8866f091858675583f8126` |
| `report-v2` | `3e33f7eecd50ae15e20d4369e138299ac504df8b44274f8bc2ec4f24bb8b154f` |
| `requirement-inventory` | `3e2bc3cfb9e409cdf8a3622650a2bc095da89ee5e65438a57afa1d0e4c9486aa` |
| `running-marker-v2` | `15254a5d03434c52d834c63bf40c5bbef06b1a77dbd292f9e06b703436947c7d` |
| `service-handle` | `ba4613f5d5423003d56e456ff70668f420b6c3f3fd2ff4fafc3c9e99b79e2d79` |
| `verification-v2` | `fc3fbba0bf2e054ca40382a69f027499ed0f1ee3e37dfa47e805a6d17f13bdc4` |

## Fixture digests (`fixtures/notes-v2/digests.json`)

- `core.design_sha256`: `5c97e452e3fe8f1a07f9213acd6a4751ae88b18082a68993716597f6547bcda4`
- `core.oracle_sha256`: `1245f1c6231546b2f1c01be68f9ba972cfef684f0fa91fbc4fba6859befdd5be`
- `with_deferral.design_sha256`: `562bb42e1defbd6ee7cc9d3b2a77aac6017095c94dc12021e7da873ed15c948e`
- `with_deferral.oracle_sha256`: `4d37f715b764ce89e73b9bfb166ebef6bc7f8a1cbae86d5276e45974a8135d24`

## Per-scope fixture counts & metrics

| Scope / fixture | Criteria | Checks | Obligations | Provider cost USD | Token usage |
| --- | --- | --- | --- | --- | --- |
| `notes-v2` core | 4 | 4 | 8 | `null` | `null` |
| `notes-v2` with deferral | 5 | 4 | 8 | `null` | `null` |
| `epic18` `O`/`A`/`B`/`faulty-memory`/`B_landed` matrix | 1 per run | 1 journey check per run | 1 | `null` | `null` |

Unavailable provider cost and token usage metrics are explicitly recorded as `null` (deterministic local execution makes zero live model/provider calls).

## Simulated vs real-runtime qualification

| Layer | Runner / driver | CI mode | Qualification claim |
| --- | --- | --- | --- |
| Contracts, oracle, evidence, gate, provenance | `fixture-double/1` | Default push/PR (Python 3.11 & 3.14) | Standalone wheel verified |
| Package smoke & isolation | `installed-package/1` | Default push/PR (Python 3.11 & 3.14) | Standalone wheel verified |
| Container lifecycle & C-store | `FakeContainerEngine`, `LocalSocketEngine` | Default push/PR | Simulated / local loopback HTTP only |
| Real Docker Engine (`container-service/1`) | `DockerEngine` | `workflow_dispatch` (`QA_SENSEI_REAL_DOCKER=1`, `set -euo pipefail`) | `qualified: true` on `linux/amd64` ([run `50641489422`](https://github.com/malsabbagh/qa-sensei/actions/runs/50641489422/job/156262463852), Docker `29.4.2` / API `1.54` / kernel `7.0.0-1024-azure`, wheel `78ef2720...`); `false` on other platforms |
| Real Playwright Chromium (`browser-journey/1`) | `PlaywrightChromiumDriver` | `workflow_dispatch` (`QA_SENSEI_REAL_BROWSER=1`, `set -euo pipefail`) | `qualified: true` on `linux/amd64` with Playwright installed ([run `50641489422`](https://github.com/malsabbagh/qa-sensei/actions/runs/50641489422/job/156262463294), Playwright `1.66.1` / CfT `161.0.8219.4`, `chromium_sandbox=True`, wheel `217d192e...`); `false` on other platforms |
