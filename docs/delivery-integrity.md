# Delivery integrity qualification (#62)

Run from an unpacked QA source distribution with its matching wheel installed
in a fresh environment that has Git and no ManagerSensei. Use a new, private
output directory outside the source tree.

```sh
python -I tests/qualify_delivery_integrity.py --out "$HOME/qa-title-pilot"
python -I -m unittest discover -s tests -p test_delivery_integrity.py -v
```

The manual pilot freezes one oracle before creating any candidate or reading
a producer claim. It uses the public `oracle-preview`, `oracle-freeze`, `bind`,
`run`, `report`, `export`, `verify-export` and `gate --require-lineage` commands.
The bounded permission, approval and operator build receipts are local test
data. The pilot builds explicit **unauthenticated operator fixture** receipts
(`producer: operator`, `authenticated: false`, `require_authenticated: false`,
`authenticated_code_build: false`, no `plan_sha256` or `attestation_ref`). The
local `landed` run is an unauthenticated operator fixture merge and rebuild,
distinct from an authenticated Code build and landing. A real Code build
receipt, external inventory check and Manager acceptance remain separate duties.

The pilot pins the expected fixture recipe before any build. It checks the
builder's recipe against that pin and carries the emitted value into the local
operator receipt. The fixture wheel builder requires a clean checkout,
supported package name, non-empty repo label, and ancestor `base_commit`. Each
installed run uses its own working directory. Within a run, the final history
read can observe a write by an earlier process.

Each run compares the build’s commit, tree and diff with the clean Git source
before and after dispatch. Offline verification checks the saved candidate
against the plan and receipt. The unavailable wheel remains unqualified.
For the file-only control, a second checkout at the same commit contains the
extra untracked file; `verify_source_candidate` refuses that dirty checkout,
while QA executes the previously built clean wheel (`runtime_subject:
clean_committed_wheel_only`), confirming that runtime checks alone do not
observe untracked files in another checkout.

| Subject or input | Required observation | Gate or refusal |
| --- | --- | --- |
| Original and missing-rejection candidate | Blank input is accepted even though the process exits zero | Failed, 1 |
| Candidate that saves titles | A separate process sees a title after normalization | Failed, 1 |
| “All green” claim for the missing-rejection candidate | Claim alone has no QA export. Authentic evidence still fails. | Refused, 2 |
| Skipped mandatory rejection | The test adapter omits dispatch of that row before the installed runner executes the other checks | Incomplete, 2 |
| Unavailable wheel | Preflight refuses dispatch and records every row as not run | Incomplete, 2 |
| Repeated missing-rejection control | The same check must fail again before accepting the clean candidate | Failed, 1 |
| Clean candidate | Blank rejected, inner spaces preserved, empty history | Passed, 0 |
| Same wheel with an untracked note in its checkout | The Git inventory records a discrepancy outside the permitted path. Runtime observations are unchanged. | Runtime passed, 0 |
| Local merge commit | A new build and observation on the merged tree verify the same product bytes | Passed, 0 |
| Wrong export digest, wheel pin, build receipt or pre-merge receipt supplied for landing | Independent verification rejects each substitution | Refused, 2 |

The `retained` directory contains the public-format evidence. Keep
`retained-pins.json` separately. The pilot moves the producer out of reach
before verifying each retained export and gate twice. It checks the exact export
bytes and every retained file digest and modification time. Review
`qualification.json` for per-case identities, observed values, gate codes and
the limits of this local synthetic exercise. File inventory is a narrow fixture
control. The runtime checks cannot determine exhaustive source scope.

The optional stateful experiment is separate. The delivered wheel, pilot and
fixed controls require no Hypothesis installation or model calls.
