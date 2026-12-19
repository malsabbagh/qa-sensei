# Native QA evidence handoff v1

The producer owns the frozen plan, the checked-out Git source and the trusted
Python check. Pin the reviewed plan SHA-256 and independently expected shared
candidate in the Manager handoff. Both include the original repository identity.

```sh
qa-sensei plan --spec spec.json --out plan.json
qa-sensei candidate --plan plan.json --base-commit "$BASE" --out candidate.json
qa-sensei run --plan plan.json --plan-sha256 "$REVIEWED_PLAN_SHA256" --out bundle
qa-sensei export --bundle bundle --candidate candidate.json --task-id "$TASK" --suite "$SUITE" > export.json
```

Pass the exact reviewed plan bytes and their independently retained SHA-256.
A plan file that does not match that digest is refused with exit 2 before a
bundle is created. Once the bundle exists, inspect its retained `bundle/plan.json`.
Check each command's exit and JSON result before using its output. Record the
digest of the exact successful export bytes at collection. Keep the expected
candidate, task, suite, plan digest and export digest outside the transferred
bundle. The consumer must use its own expected values. Computing a fresh pin
from whatever arrived loses the ability to detect replacement of the entire
handoff. These checks establish byte identity. Provenance depends on how the
application obtained its pins.

Copy `candidate.json`, the original `export.json` and the entire `bundle/`.
Keep transfer notes and sidecar files beside the bundle. The portable verifier
expects a stable copy: the bundle and its evidence directory must be actual
directories, and the metadata and logs must be regular files, not links. Do not
modify the copy during verification. Unlisted files are refused. The expected
candidate is a separate, trusted input; do not substitute a candidate file
from the transfer for the one the consumer already retained.
In a fresh process, supply the local bundle location.

```sh
qa-sensei verify-export --bundle received/bundle --candidate expected/candidate.json \
  --export received/export.json --export-sha256 "$RETAINED_EXPORT_SHA256" \
  --plan-sha256 "$REVIEWED_PLAN_SHA256" --task-id "$TASK" --suite "$SUITE" > replay.json
cmp received/export.json replay.json
```

This verifies the complete marker, plan/receipt/manifest, exact retained logs,
check outcomes and counts, expected plan, every shared candidate field, task
and suite. Each exported check references its native receipt once. That receipt
identifies the check's stdout and stderr logs, observations, effects and required flag. Consumers
can match these IDs to their workflow's required criteria. Both artifact paths
in the export are historical producer paths. The verifier opens the fixed names
`receipt.json` and `manifest.json` under the caller's bundle and checks their
digests, sizes, metadata and original path layout. It returns the input export
unchanged. A local `report` includes the current bundle location, which can
change when evidence is moved.

The live `candidate` and `export` commands require an exact Git commit object
for the baseline, not a tree, blob, or annotated tag object. They verify the
candidate commit and tree and hash the bytes from
`git diff --no-ext-diff --no-textconv --binary BASE COMMIT --`.
Offline verification binds this base and diff to the previously pinned candidate
and export. It derives the repository, commit, tree, clean status, empty
untracked list, fixture map and environment from retained records. Paths inside
the candidate, plan and receipt form part of their recorded identity.

## Operation and outcome

| Operation | Exit | Meaning |
| --- | --- | --- |
| `plan`, `candidate`, `schema`, `capabilities` | 0 | Requested record produced |
| `run` | 0 | Bundle finalized. Inspect `verdict` and per-check outcomes |
| `run` | 3 | Pre-execution identity check refused, with `not_run` evidence and an incomplete verdict |
| `report`, `export`, `verify-export` | 0 | Read succeeded. A valid result can be `passed`, `failed` or `incomplete` |
| `gate` | 0 / 1 / 2 | Verified verdict is passed / failed / incomplete |
| Any command | 2 with `status: blocked` | Invalid input, missing or altered evidence, unfinished run, or another operation-level error |
| `run` or `report` delivering a completed result to a closed pipe | 2 | Output delivery failed. A run may already have committed a bundle. Reconcile that directory |

For a completed check, the receipt records start/end, exit or signal, observed
values, reported status and reason. A structured observation with mismatched
expected values yields `failed/expected_mismatch`. A nonzero check exit has
reason `nonzero_exit`. A missing structured observation with exit zero yields
`blocked/malformed_stdout` and an incomplete verdict. Timeouts and output limits
carry distinct reasons. Required skipped, flaky and not-run checks retain their
own statuses. A completed invoice fixture records one observed append in its
effect trace. The runner accepts the trusted oracle's account of effects.

### Mixed invoice outcomes

The [proposed field mapping](../fixtures/manager-m1/v1/README.md#proposed-result-mapping)
keeps each check's ID and outcome together. The mixed test copies a
[read-only cart check](../fixtures/invoice-v1/check_cart.py) into a disposable
baseline before committing it. The archived product tree stays unchanged.
Both checkers exit 0 and report success. QA compares their observations
with the expected 725 cents.

| Check | Observed cents | Criterion outcome |
| --- | --- | --- |
| `invoice-total` | 325 printed and stored | `failed` |
| `cart-total` | 725 from unit prices and quantities | `passed` |

After the checkout and original bundle paths go offline, `verify-export`
exits 0 and returns the original bytes. Execution is `completed`, assessment
is `failed` and `gate` exits 1. Both outcomes reference the same native
receipt. This checks the QA fields of a proposed result. Manager acceptance
remains a separate step.

With the wheel installed, run the fixture from the QA source directory.

```sh
python -I -m unittest discover -s tests -p test_handoff.py -k test_mixed_invoice_outcomes_survive_offline_replay -v
```

### Bundle lifetime

A run exclusively creates its output directory. An interrupt during a check can
leave real effects and incomplete evidence. The unfinished bundle reports
`status: blocked` and the path stays reserved. Repeating `run` at that path
refuses before dispatch. `report`, `gate` and `verify-export` are read-only.
A fully verified COMPLETE marker commits the result. A matching IN_PROGRESS
marker can remain if cleanup was interrupted. A conflicting marker blocks the
read. An operator can inspect retained partial evidence. Starting another run at a
different path is a new execution and may repeat effects.

## Storage and qualification

- The runner creates bundle directories with mode 0700 and native files with
  mode 0600, subject to the process umask. Retention is local and operator-owned.
  The operator controls deletion and archival. Preserve
  the whole directory through the workflow's reporting and reconciliation period.
- A plan is limited to 256 KiB. Other JSON inputs are limited to 1 MiB. Each of
  up to 32 checks can retain 1 MiB combined sanitized stdout and stderr, giving
  at most 32 MiB of logs per run. A structured observation's `observed` and
  `effects` together are limited to 16 KiB of canonical JSON. The bundle manifest
  indexes at most 66 artifacts (two metadata files plus two logs per check).
  The receipt lists the plan and up to 64 logs (65 entries); the manifest adds
  the receipt itself (66 entries). The manifest and completion marker are
  separate files, not entries in their own index. Evidence names
  deduplicate identical streams of the same kind within one bundle.
- Receipts include approved arguments, absolute paths, environment fingerprints
  and observations. Logs receive best-effort redaction. The source checkout,
  installed dependencies and pre-redaction streams are outside the bundle.
  Store real evidence in the workflow's private evidence directory. The public
  goldens contain only the repository-owned invoice fixture.
- The runner uses POSIX process groups, file permissions and SHA-1 Git working
  trees. See the [qualification matrix](../PROGRESS.md) for observed platforms.
  The trusted Python profile runs with the operator's local privileges. Browser
  profiles and OS isolation remain deferred pending a named product journey.

## Schema conformance

Each [v1 schema](../qasensei_contracts/v1) is a complete Draft 2020-12 document
with local references only. The `schema` subcommand returns the same document as
its packaged file. The CLI uses the same structural definitions for records it
consumes. Conformance tests compare them with an independent JSON Schema
validator over positive, missing-field, extra-field, nested-type and boundary
examples. The `jsonschema` Python package is a test dependency.

Receipt, run-result and report counts share the same six outcome fields. A
consumer can sum those counts for a total. Expected and observed values are
free-form JSON objects. Paths use POSIX filename rules and slash-separated
segments. A literal backslash in a POSIX filename is an ordinary character.
The plan byte limit also bounds the space available for arguments.

JSON Schema describes parsed values. The CLI additionally enforces unique input
keys, finite UTF-8 JSON, integer tokens for integer fields, byte limits,
unique check IDs, sorted source manifests, hashes, cross-record equality and
live Git/interpreter/fixture checks. These constraints require parser, data or
execution context. For normalized candidate digests the encoding is compact
sorted UTF-8 JSON with Unicode preserved and no final LF. Artifact digests
cover the original bytes including any final LF.

## Reproduce the invoice qualification

From the source tree, build a wheel and install it in a fresh environment.
Run the harness with that environment's Python.

```sh
python tests/qualify_invoice.py --out /tmp/qa-invoice-new
python -I -m unittest discover -s tests -p 'test_*.py' -v
```

The first command requires a new output path and retains both plans, native
bundles, shared candidates and exports. Add `--archived` to use the original
v1 oracle and reproduce the product commits recorded in the pinned golden pair.
The current probe reports a blocked check and an incomplete verdict when the
product exits unsuccessfully, the ledger loses its prefix, or a required
invoice record is missing or malformed. A well-formed total of 325 remains a
failed behavior check against the expected 725. The second command also exercises interruption
after an invoice append, lost report delivery, repeat reporting, duplicate
dispatch refusal and replay after removing access to the producing checkout.
The [pinned golden pair](../fixtures/manager-m1/v1/README.md) comes from the
earlier native producer. The joint TaskAlong/ReviewSensei/Manager pilot needs
the actual TaskAlong candidate and matching independent receipts.

## Manager evidence profiles

For the native Manager format-1 handoff, add the sizes of the indexed files
once each (plan, receipt and up to 64 distinct streams). Then add the byte
lengths of the original export, manifest and `COMPLETE` marker. These three
files are outside the 66-entry index. Include all of them in the retention
budget. Any other retained inputs also consume storage.

The verifier limits each indexed file to 1 MiB (1,048,576 bytes). The plan
has a tighter limit of 256 KiB. A check's stdout and stderr together must
fit in 1 MiB. An oversized declaration is refused before comparing the
entry with the file. With an in-range declaration, the verifier checks the
file size before hashing. Duplicate paths have a separate diagnostic.

The verifier checks the completion marker's state and plan identity. The
retaining consumer must also bind the original marker bytes to its own receipt.

Manager's format-0 operator record has 16 top-level artifact slots of up
to 1 MiB each. It records an operator attestation. It cannot establish
complete native evidence from a manifest without its referenced files.
Refuse a full-evidence claim if the selected profile cannot preserve every
required byte. Never truncate the index to fit the slot count.

A proposed `sensei.result/1.0` projection can reference verified roots when
the consumer also retains and checks the full dependency set separately.
An inline-only consumer must count every required file against its own
limits and refuse an unsupported transfer. The original native records
remain authoritative.

The installed test in `tests/test_evidence_bounds.py` generates 32 distinct
stdout/stderr pairs from a local fixture, verifies 66 indexed entries after
relocation, and checks refusal at the count and byte limits. It also checks
that reading the bundle never dispatches another observation.

The [machine-readable limits and refusal cases](../fixtures/manager-m1/v1/evidence-limits.json)
describe each mutation, exit, status, verdict and diagnostic for this verifier
revision. Use the typed result and exit status for control flow. The duplicate
case repeats a valid path in a one-check bundle with room in its index.
The other cases start from the maximum bundle. The 67th entry points to
a real stream with a matching size and digest. Leaving that stream off the
index tests an unbound file. Removing an indexed stream and its file while
keeping the original receipt tests a missing reference. Each refusal must
leave the check ledger unchanged.
