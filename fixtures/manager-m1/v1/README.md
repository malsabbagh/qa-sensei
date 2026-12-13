# Manager M1 golden evidence v1

These are unedited native files from the installed QASensei wheel built from
`83d1d97878b07d700a66c823648a5f0be4040b87` on macOS arm64, CPython 3.14.6.
Each directory contains `candidate.json`, `export.json` and the entire `bundle/`.
The independent invoice check uses the same criterion, cart, checker and expected
observation of 725 cents at both Git revisions. The baseline failed this criterion,
printing and persisting 325 cents.
Multiplying by quantity produces the expected 725 cents. Each run appended one
invoice. The commits belong to the local product fixture. The joint pilot on a
real Code Sensei candidate remains separate.

| Directory | Product commit | QA verdict | SHA-256 of exact export bytes |
| --- | --- | --- | --- |
| baseline | `8d4630c58ca656eadb383f1d64f53b44e44c8079` | failed | `bd714e088be5269cd43833e945d8c5e25d7b30f75f6bdc607d50dc3ac6618c59` |
| candidate | `ef283b650411d412f081433e65c29766415087c8` | passed | `a5f572467ed185a4102ca7caa0dca651895097df5575819a12fddfe33e3fc603` |

To reconstruct both product commits, run the installed environment's
`python tests/qualify_invoice.py --archived --out /tmp/qa-invoice-archive`
from the QASensei checkout, using a fresh output path. The qualifier starts
from [the product](../../invoice-v1/product), copies [the archived oracle](check_invoice.py)
over its checker, commits the baseline, and finishes the baseline run. It then
applies [quantity.patch](../../invoice-v1/quantity.patch), commits that change
alone, and runs the same oracle. The retained plans pin the exact
`invoice.py` SHA-256 to
`a32d3b408197ebf33cc370a8c985d3d24436049ebee614fd9f58f9529b5be6e6`
before the patch and
`51feafbf9bf7ccbf016f034edfac427f9d9cf6d3bb0a3fb33d67ca21d9863968`
afterward. The archived checker's SHA-256 in both plans is
`b1f1166afdc4378d8cea53118f19c2788bb87b3f77e7f3c7825f7b92d44610ae`.
The qualifier's default mode uses the current checker, which retains more
precise diagnostics for an unusable invoice observation and yields new product
commit identities.

The M1 fixture uses workflow `cart-pilot`, task `qa`, suite and criterion
`invoice-total`. Pin the expected candidate and reviewed plan before dispatch.
The candidate plan SHA-256 is `c035d22aab10b221b23153328a3067514f89b4ab46dc542981450457d85f459e`.
On the producer, capture stdout from
`qa-sensei export --bundle BUNDLE --candidate CANDIDATE --task-id qa --suite invoice-total`
as bytes and retain its digest. Copy the whole bundle, candidate and export.
The native ArtifactRefs record absolute producer paths. After moving the
bundle, open `receipt.json` and `manifest.json` beneath the supplied bundle
directory and verify all referenced bytes there. Preserve the original paths
in the JSON. Producer paths can be unavailable on the reporting host.

The retained candidate receipt SHA-256 is `3468e196c74b5ca90697328fe64aa12cd05d1e0027b6cd91274e12c9a994220a`
and the manifest SHA-256 is `1f60ce88515f93919e85a3bcbb86560e0cf6d59b9794b6d1d36c86dd843bca0c`.
All artifact digests include every byte, including final newlines. The shared
candidate retains the original repository identity, base, commit, tree, diff,
dirty flag and untracked, fixture and environment digests. The archived run
reproduces the two Git revisions and behavior. Run timestamps, measured
durations, paths, host fingerprints and native receipt digests describe each
individual run. Use the checked-in bytes for deterministic adapter tests.

The installed verifier can replay the passing case from the QASensei checkout.

```sh
fixture=fixtures/manager-m1/v1/candidate
qa-sensei verify-export --bundle "$fixture/bundle" --candidate "$fixture/candidate.json" \
  --export "$fixture/export.json" \
  --export-sha256 a5f572467ed185a4102ca7caa0dca651895097df5575819a12fddfe33e3fc603 \
  --plan-sha256 c035d22aab10b221b23153328a3067514f89b4ab46dc542981450457d85f459e \
  --task-id qa --suite invoice-total
```

Exit 0 returns the golden export exactly. For the baseline use the baseline
directory, its export digest above and plan digest
`5349c0a51a645f5dc494cec981c46dff3bc0700083d8ba8b78e956130e866541`.
The baseline export is valid and its gate exits 1 for the observed failed
criterion. See the [consumer contract](../../../docs/native-evidence.md).

## Cross-product vectors

Use [vectors.json](vectors.json) from a trusted, pinned checkout. Its version
describes this fixture index only. The native candidate and export stay at v1.
Each case names its directory. The six SHA-256 values cover original file
bytes, including the final newline when present. The manifest supplies the
remaining stream digests. Keep the original completion marker separate.

For `candidate_normalized_sha256`, encode the parsed candidate as compact
sorted UTF-8 JSON with finite numbers, unescaped Unicode and no final newline.
The same rule applies to the fixture path-to-digest map, environment object
and empty untracked list. Compare the whole candidate, including its source
path. Never follow the historical checkout or executable paths.

Both checks exited 0 and both exports verify with exit 0. The baseline gate
exits 1 with a failed observation. A consumer can use that observation for
an explicitly expected failing baseline only. The candidate gate exits 0
with a passed observation. An incomplete required check yields gate exit 2
and cannot satisfy either case. The installed handoff tests compare the
native verifier to an independent standard-library reader, exercise changed
identities and refuse unsupported live source profiles.

## Proposed result mapping

The `proposed_result` section maps a limited set of fields for the future
`sensei.result/1.0` adapter. It does not change the closed native export.
An executed verifier can return the original bytes for all three verdicts.
Preserve `execution_status` as execution, `verdict` as assessment and each
check ID and outcome as a criterion with its retained evidence. A blocked
invoice observation can leave execution completed and assessment incomplete.
Never derive effect certainty, accounting, command identity or acceptance
from the verifier exit. If the owner cannot supply the remaining evidence,
hold the projection. A malformed, stale or incomplete transfer is a verifier
refusal and cannot stand in for a verified incomplete assessment.
