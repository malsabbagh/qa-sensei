# Independent architecture obligations

`qa-sensei architecture` is an opt-in, local consumer of an approved architecture-baseline/v1.
It can exercise named JSON operations of a dependency-free Python wheel through its
installed entry point. QA never runs an audit, accepts prose as a command,
changes an approved rule or closes a finding. The existing v1 commands, default
profile and runtime dependencies are unchanged.

## Try the installed standalone pilot

From a full clone containing commit `60b5f0c2ea7472ed5a7d6ff82d26ba133d1c3696`,
use Python 3.11.4+ with Git, venv, ensurepip, pip, build and setuptools 77+
on macOS or Linux. Use a new output directory for each run.

```sh
python3 -m build --no-isolation --sdist --wheel
python3 -I tests/qualify_architecture.py --wheel dist/*.whl --out artifacts-pilot
```

The pilot installs a QA wheel with no sibling tools, verifies a fixed **test-only**
approval and freezes both native oracles before constructing the local Git
history. It builds four QA wheels independently from Git archives. The
candidate schema command exits zero in every case. The unrelated observation
schema must pass in all four.

| Directory | Local revision | Stage | Observed candidate type | Native gate |
| --- | --- | --- | --- | --- |
| `original/` | Depends on the absent Manager adapter | pre_merge | null | 1 |
| `conforming/` | Restores the standalone command | pre_merge | object | 0 |
| `faulted/` | Introduces a separate regression on the corrected branch | pre_merge | array | 1 |
| `landed/` | Merges only the correction into the original branch | landed | object | 0 |

Inspect `qualification.json` and the two native exports in each revision's
relocated directory. Check the merge parents, equal corrected and landed trees
and wheel contents, and distinct plans, receipts and exports. ZIP timestamps
can change the archive digests. Each build retains its own archive pin.
The pilot rejects dirty source, stale wheels, modified exports, exchanged
snapshots and stage substitutions. It verifies each relocated index twice
after moving the source and wheels offline. A peer stays missing and a manual
obligation stays manual.

The pinned DESIGN.md supplies the independence requirement. Both expectations
come from checked-in v1 contracts. The [standalone fixture](../fixtures/architecture/standalone/)
approval covers only this local control. The run does not demonstrate a hosted
merge or a live four-tool exchange.

## Reproduce the pinned R6 retry probe

Test #116 requires an independently approved synthetic probe, not a newly
accepted digest per run. The approved archive (`270f3091816b5641988afa9d12c79ca73aeb48ca807196d6a1334850667c8da8`)
was reproduced on macOS 26.5.1 arm64 with the python.org CPython 3.14.6 build
(`c63aec69bd5`), zlib 1.2.12 and patched setuptools 84.1.0 from the
[fixture builder lock](../fixtures/architecture/retry-amplification/builder-requirements.txt),
and independently approved in both the
[mapping](../fixtures/architecture/retry-amplification/mapping.json) and
[approval](../fixtures/architecture/retry-amplification/approval.json)
(replacing the earlier setuptools 84.0.0 pin).
Setuptools supplies the wheel command, so a separate `wheel` distribution is
not needed. Other platforms or toolchains are unqualified unless
they reproduce the exact approved bytes.

Build and pin the **QA-Sensei candidate** separately, then set `QA_WHEEL` to
its verified absolute path. From the candidate's source checkout, use an
fresh scratch and preload an absolute local wheelhouse during the dependency
staging step. After staging, package installation and qualification are offline:

```sh
# Example: QA_WHEEL=/absolute/path/to/qa_sensei-0.1.0a2-py3-none-any.whl
: "${QA_WHEEL:?Set QA_WHEEL to the pinned QA-Sensei candidate wheel}"
case "$QA_WHEEL" in /*) ;; *) exit 2 ;; esac
test -f "$QA_WHEEL" || exit 2
REPO="$PWD"; WORK=$(mktemp -d)
python3.14 -m venv "$WORK/builder"
PY="$WORK/builder/bin/python"
LOCK="$REPO/fixtures/architecture/retry-amplification/builder-requirements.txt"
WHEELHOUSE="$WORK/wheelhouse"; mkdir "$WHEELHOUSE"
"$PY" -I -m pip download --no-deps --only-binary=:all: --dest "$WHEELHOUSE" -r "$LOCK"
"$PY" -I -m pip install --no-index --no-deps --find-links "$WHEELHOUSE" -r "$LOCK"
"$PY" -I -m build --version  # must report build from this builder venv
test ! -e "$WORK/r6"           # --out must name a path that does not exist
"$PY" -I "$REPO/tests/qualify_retry_amplification.py" --wheel "$QA_WHEEL" --out "$WORK/r6"
```

The isolated flag `-I` excludes the user site and Python environment variables,
not the builder venv’s installed site-packages. The harness spawns the same
interpreter via `sys.executable`; it does not download or install builder
packages. There is no separate manual probe build. The harness
copies only `probe/pyproject.toml` and the `qa_r6_probe` package (excluding
bytecode) into each of `$WORK/r6/probe-build/src` and `$WORK/r6/probe-repeat/src`.
It runs `python -I -m build --no-isolation --wheel` in each copy with
`SOURCE_DATE_EPOCH=1766707200`, writing to that copy's sibling `dist/`. The exact build outputs are
`$WORK/r6/probe-build/dist/*.whl` and `$WORK/r6/probe-repeat/dist/*.whl` (the
harness moves them aside for the final offline replay).
The input `QA_WHEEL` is not one of these probe wheels.
Its isolated interpreter (`-I`) ignores Python's `PYTHONHASHSEED` startup
variable; the digest check, not reliance on that variable, proves the archive
identity. Two independent builds with patched setuptools 84.1.0 must reproduce
the exact approved mapping pin; the harness rejects any mismatch (including
obsolete setuptools 84.0.0 bytes) before probe execution. Substituting a
different digest in the mapping without renewing the approval also fails the
exact-preview check.
The native command must also refuse a changed-byte probe without an execution bundle
independently for every fixture revision, including the non-retryable case.
Frozen replay uses retained evidence, not a current wheel: with only the
retained probe digest forged, the old outer pin fails file-digest validation
and the matching outer pin fails native-evidence reconciliation.

Read `r6/qualification.json`: the independent retry observations must be
3 (passed), 9 (failed), 27 (failed), 9 (failed), 3 (passed), 1 (non-retryable,
passed) and a missing-trace hold. Each retained index verifies twice after
the candidate source and wheels are moved aside; mismatched stage and snapshot
are rejected. Owner and jitter stay unverified. Retain the build logs, fixture
and QA wheel digests and qualification receipt privately; remove the disposable
workspace after retaining needed evidence. This is offline fixture qualification
only, not a release or proof for a live provider.

## Approve the mapping before opening a candidate

The [R1 baseline schema](../qasensei_v2/architecture/architecture-baseline-v1.schema.json)
requires a project, revision, owner, repositories, modules, rules, exceptions
and exact policy document references. Use the operator's trusted baseline digest
`H` over sorted-key, compact UTF-8 JSON without a trailing newline. Preserve array
order. All file pins passed with `--*-sha256` are SHA-256 over the original bytes.
Obtain these pins independently of the inputs whose identity they establish.

```sh
qa-sensei architecture inventory --baseline baseline.json --snapshot snapshot.json
qa-sensei architecture preview --baseline baseline.json --approved-baseline "$BASELINE_H" \
  --mapping mapping.json > preview.json
qa-sensei architecture freeze --baseline baseline.json --approved-baseline "$BASELINE_H" \
  --mapping mapping.json --approval approval.json --approval-sha256 "$APPROVAL_SHA" \
  --out frozen.json
```

Inventory is read-only and accepts an absent or unapproved baseline. No executable
authority follows from the baseline's owner string. The mapping supplies a unique
rule ID, author, exact profile, named fixture, positive and negative observables,
distribution, module, entry point, version and builder pins. Only
`installed-package/1` with one wheel and no extra packages is supported.
The fixed operations are `core-status/1` (`status --json`),
`core-capabilities/1` (`capabilities --json`), `core-candidate-schema/1`
(`schema candidate`) and `core-observation-schema/1` (`schema observation`).
These names select command arguments. Expectations are exact JSON observations,
including ordinary objects such as `{"ready":true}` for a status command.
The adapter does not interpret them as schema definitions. Review the positive
and negative values against the intended project contract before approving.
Arbitrary argv, profile substitutions and waivers are refused. No provider is called.

An independent reviewer must check that each operation actually exercises its rule,
then issue [an approval](../fixtures/architecture/standalone/approval.json)
binding the exact preview digest and each rule's design digest. QA validates a
distinct approver and a trusted approval file pin. Identity and authorization
of the human reviewer are external responsibilities. Any baseline, mapping,
expectation, fixture or profile change requires a fresh review. Keep the returned
frozen SHA separately. The native planner validates and compiles acceptance,
verification and integration plans. The pre-merge obligation includes the core
probe and a fresh process. The landed obligation has a separate native check.

## Bind and run

`snapshot.json` is an array sorted by unique `repo_id`. Each entry has that ID,
a full Git SHA-1 `commit` and its `tree`. The separately entrusted subject has
the following shape. Replace every placeholder and use absolute local paths.

```json
{
  "schema": "sensei.qa.architecture-subject/1.0",
  "stage": "pre_merge",
  "snapshot": [{"repo_id": "app", "commit": "<head>", "tree": "<tree>"}],
  "repositories": {"app": "/project/app"},
  "builds": {
    "app": {
      "wheel": "/build/app-1.0.0-py3-none-any.whl",
      "lock": "/build/requirements.txt",
      "receipt": {
        "schema": "sensei.code.build-receipt/1.0",
        "repository": "app", "base_commit": "<base>", "commit": "<head>", "tree": "<tree>",
        "diff_sha256": "<diff>", "materials_sha256": "<H of the app snapshot entry>",
        "output_sha256": "<wheel file SHA>", "recipe_sha256": "<approved recipe SHA>",
        "producer": "operator", "builder_id": "local", "builder_profile": "offline-wheel",
        "stage": "pre_merge", "operation_id": "original-1", "output_kind": "wheel",
        "platform": "py3-none-any", "digest_scope": "wheel_archive", "digest_algorithm": "sha256"
      }
    }
  }
}
```

Use the SHA-256 of `git diff --no-ext-diff --no-textconv --binary BASE HEAD --`.
The lock contains one line such as `app==1.0.0 --hash=sha256:<wheel file SHA>`.
See [the pilot builder](../tests/qualify_architecture.py) for exact bytes. The
operator must validate the build and independently pin the subject, including the
local receipt. Native lineage is evaluated under that local policy with the
approved builder, recipe and producer. This mode does not authenticate a remote
builder or reconstruct a build. Never accept a subject pin supplied solely by
the candidate. Trusted code runs locally. See the [profile limits](installed-package-profile.md).

```sh
qa-sensei architecture run --frozen frozen.json --frozen-sha256 "$FROZEN_SHA" \
  --subject subject.json --subject-sha256 "$SUBJECT_SHA" --out transfer
qa-sensei architecture verify --index transfer/index.json --index-sha256 "$INDEX_SHA" \
  --frozen-sha256 "$FROZEN_SHA" --snapshot snapshot.json --stage pre_merge
```

For an optional Review pair add `--request R --request-sha256 SHA --report T
--report-sha256 SHA` to inventory or run. Inventory can take its baseline
from the request. A Manager QA follow-up adds `--manager M --manager-sha256 SHA`.
A proposal or its approval gives no authority to run checks. Both Review objects
must match the exact baseline and vector. Their closed v1 schemas and
[golden examples](../fixtures/architecture/review-v1/) are vendored for offline use.
Each Review request covers one primary repository. A complete report for it
does not cover peer-owned rules. QA lists obligations across the whole baseline.
The native candidate check compares every tracked file and its mode against
the pinned Git tree before and after execution, regardless of Review coverage.
Rule scopes guide Review. They are not additional frozen source files that
must stay identical across revisions. QA checks the report's source anchors
for a run and retains the original evaluation instant.
An approved exception is advisory and expires at the stated UTC second. It never
removes a mandatory check. Only new producer evidence can describe a new evaluation.
QA does not independently reproduce Review's analysis.

A Manager proposal may include additional advisory paths. The sorted, unique
list must contain the finding scope and has a limit of 100,000 paths within
the existing 1 MiB file limit. Paths never select QA commands.

## Read an evidence transfer

Exit 0 acknowledges a valid protocol result, including a behavioral failure or
incomplete coverage. Exit 2 refuses an invalid handoff. Use a new destination
outside every checkout. A run checks clean Git trees before and after execution.

Only the final `index.json` and its separately retained SHA authorize readback.
If the source changes during execution, the final check refuses publication.
Earlier files may remain for diagnosis. Use a fresh directory for a new run.
Keep the whole directory private. It includes local paths, build receipts, audit
context and native observations. Copy it intact to relocate it.

`architecture verify` checks the frozen design, exact stage and vector, reconstructs
each bound plan and calls native `verify-export` and `gate` without running a check,
reading the original checkout or calling a provider. The index ties each rule to
all finding IDs, native obligation and mandatory check IDs, oracle, receipt,
plan, wheel and export hashes. For a failure require complete observed JSON,
clean lineage and a witnessed `expected_mismatch`. A failed process, partial
observation or invalid evidence cannot alone establish a behavioral defect.

`coverage.tested` counts only passed and witnessed failed rules. `eligible` counts
approved mappings. Missing mappings, builds or peers stay incomplete. Narrative
rules without probes stay manual. Multi-repository contracts without a native
peer fixture stay unsupported even with both repositories present. The index
never declares whole-project alignment. For a repair compare both exact vectors
under the same frozen SHA and matching per-rule oracle. Rerun with a fresh landed
receipt, subject and actual landed revision to obtain post-merge evidence.

## Preview an offline knowledge snapshot

Give QA a snapshot and a separately trusted grant and local checkout map.
The grant supplies `producer`, `extractor`, `scope_digest`, `policy_digest`,
`repositories` (ordered `id`, `commit` and `tree` records), `paths` (a list of
allowed relative files per repository) and `snapshot_digest`. The checkout
map associates those repository IDs with checkout paths. Both files are caller
inputs. The wire schema is `sensei.knowledge/1`. The public
`tests/test_sensei_core_1.py` fixture generates an example using two local
synthetic Git repositories.

```sh
qa-sensei architecture snapshot-preview --knowledge-snapshot snapshot.json \
  --knowledge-grant grant.json --knowledge-roots roots.json
```

The preview emits a redacted JSON status. `verified` exits 0. `incomplete`,
`stale`, `incompatible`, `denied` and `invalid` exit 2. QA validates the
schema, detached digest, grant, pinned Git state, allowed regular source
bytes and line spans without fetching, writing or importing source. Local
verification allows up to 1 MiB per source file and 32 MiB total. Observed
facts are inputs to advisory planning. A granted repository may have no
observations. Its commit and tree are still checked. Only referenced source
files are read. Declared rules and generated hints
carry no authority.

The same three flags can be given to `qa-sensei architecture preview`. The
grant's policy digest must match the approved baseline digest. A refused or
incomplete snapshot stops that preview. Omit all three flags for new jobs to
use the standalone flow. Native approvals, previously frozen oracles and
workspace v1 receipts retain their own inputs and identities.

## Run the client-owned retry impact pilot

`qa-sensei architecture retry-impact` is the offline client-owned control.
Its approved policy fixes the operation `checkout.read`, dependency
`inventory.read`, ordered gateway, service and client layers, and a limit
of three downstream attempts including the initial call. The QA-owned
`CLIENT_RETRY_POLICY` in `qasensei_v2.architecture.retry` defines the policy
digest. Use the original synthetic wheel and subject builders in
`tests/test_sensei_core_2.py` to reproduce the pilot.

```sh
qa-sensei architecture retry-impact --subject subject.json \
  --subject-sha256 "$SUBJECT_SHA256" --max-checks 5 --out observations.json
```

Supply the SHA-256 of the exact canonical QA subject JSON (including its
trailing newline) through an independent local handoff. The
`sensei.qa.client-retry-subject/1.0` document pins the policy digest, three
role-specific repositories and wheel build receipts, the QA probe wheel,
its hash-pinned offline lock and changed roles. The pilot accepts bounded
single-module Python fixture wheels. The runner verifies the Git candidates
and wheel bytes before and after execution, and the probe checks that the
modules it loads from the isolated installation match the tracked files.
The observations export includes commitment hashes for each runtime build
receipt, the independently frozen oracle and the actual native QA receipt.
The disposable native bundle and raw logs are cleaned after projection.
Treat the export as local evidence from the run. Replaying the export
cannot reproduce or replace its runtime observations.

The optional `--knowledge-snapshot`, `--knowledge-grant` and
`--knowledge-roots` inputs must match the policy and entire runtime vector.
An admitted graph orders additional approved checks within `--max-checks`
and reports unmapped dependencies and absent expected graph edges. The
native probe independently checks all required behavior across all three
runtime roles, even when knowledge coverage omits an edge. The count,
final-error and successful-call checks are mandatory. A retry recovery
check and a nonretryable error check use remaining slots. The optional
`RetryJitter` check is available with six check slots. Budget below three,
absent peers and stale pins hold execution. Invalid CLI arguments use QA's
standard CLI refusal. A valid invocation with an unavailable subject or
incomplete evidence returns the observation status. The command exits 0 for
passed, 1 for a witnessed mismatch and 2 for incomplete evidence. The
count probe measures callbacks at each installed layer and reports the
observed owner separately from the count. An equal-count gateway retry
fails the client-owner policy. `RetryJitter` injects two independently
frozen entropy values through the fixture's `randbelow` hook and compares
the client delays it observes through the virtual clock. The result covers
that installed synthetic policy and reports the original trace digest.
When the entropy check cannot run, jitter remains unverified.

### Durable local retry replay

Add `--checkpoint-dir /absolute/new-run-directory` to retain the private QA
intent and terminal observation. Before starting the installed test runner,
QA records the role, subject, policy, selection, repository vector, sanitized
probe arguments and native plan and oracle digests. When knowledge is selected,
the same record binds the snapshot and current scope and grant digests. The
native workspace v1 schema stays closed. These private records contain no
source, prompts, credentials or external database references.

Repeat the original command with `--checkpoint-dir` and `--resume` to emit the
same terminal observation to stdout. Supply the original subject, selection
limit and any snapshot, grant and pin inputs. A missing or altered required
record holds. Restore the original immutable bytes to the original directory
to replay a completed run. An intent without a verified terminal observation
requires native reconciliation. A copied checkpoint cannot act as the writer.
Keep the original directory and its records until reconciliation is complete.

Delete only disposable index data when purging the producer cache. A retained
verified exchange remains readable after cache removal. Use a new run without
the knowledge options to roll back to standalone behavior. Production
retry timing, hosted routes, provider billing, and other operating systems
require independent qualification.

Public tests use an offline fixture projection. To test a compatible local
producer as well, set `QA_TEST_KNOWLEDGE_PRODUCER` to its explicitly installed
absolute CLI path when running `test_sensei_core_5.py`. The optional tests
exercise cold and warm export, cache removal, stale source, and a read-only
workspace v1 checkpoint comparison. QA requires no producer on its default
installation path.

## Core activation modes (`standalone`, `preview`, `enabled`)

QA exposes optional Sensei Core activation flags (`--core-profile PATH`,
`--core-mode standalone|preview|enabled`, and `--core-explain [--json]`) on the
installed `qa-sensei` launcher and equivalent typed library entry point
(`qasensei_v2.core_activation.run_qa_retry_impact_with_core` /
`resolve_qa_activation`). `sensei-core` remains strictly optional: unchanged
standalone commands and `--core-mode standalone` never import `sensei_core`.

### Runnable synthetic examples per mode

```sh
# 1. Read-only diagnostic (opens no credentials, performs zero effects, grants no authority)
qa-sensei --core-explain --json --core-mode preview --core-workflow retry-impact

# 2. Standalone (default — works with or without sensei-core installed)
qa-sensei architecture retry-impact \
  --subject subject.json --subject-sha256 "$SUBJECT_SHA256" --max-checks 3

# 3. Preview (resolves impact, mandatory IDs, missing coverage and expected cost with 0 probe runs)
qa-sensei architecture retry-impact --core-mode preview \
  --subject subject.json --subject-sha256 "$SUBJECT_SHA256" --max-checks 5 \
  --knowledge-snapshot snapshot.json --knowledge-grant grant.json --knowledge-roots roots.json

# 4. Enabled (requires compatible sensei-core build, pinned subject and verified scope)
qa-sensei architecture retry-impact --core-profile activation-profile.json --core-mode enabled \
  --subject subject.json --subject-sha256 "$SUBJECT_SHA256" --max-checks 5 \
  --knowledge-snapshot snapshot.json --knowledge-grant grant.json --knowledge-roots roots.json \
  --checkpoint-dir /private/qa-retry-checkpoint
```

### Exit behavior, refusal recovery, and rollback

- **Exit `0`:** `standalone` / `enabled` passed, `preview` ready, or `--core-explain` ready.
- **Exit `1`:** Witnessed behavioral mismatch (`retry-impact` failed, e.g., 9 observed attempts against ceiling 3) OR structured Core activation hold/refusal (`core_absent`, `incompatible_build`, `unsupported_capability`, `stale_grant`, `admitted_downgrade_forbidden`).
- **Exit `2`:** Invalid CLI arguments, missing/mismatched subject SHA-256, incomplete evidence, or missing/corrupt checkpoint records.
- **Refusal recovery:** A missing or incompatible Core build, stale/revoked grant, or corrupt checkpoint record holds before executing any probe or writing intent. Restore the original immutable checkpoint files to replay an admitted run (`--resume`); never delete `retry-dispatch.json` to force a retry.
- **Rollback to standalone:** Omit `--core-mode` / `--core-profile` (or pass `--core-mode standalone`) for **new** operations. Deleting only disposable producer/index caches preserves immutable native checkpoints; previously admitted enabled operations remain bound to their original grant, receipts, and protection and cannot be downgraded to standalone on `--resume`.
- **Independent R6 approval (`#130`):** Changing `--core-mode`, editing an activation profile, or running Q5 can never approve or execute unreviewed R6 probe bytes. R6 mapping and approval remain independently held.
