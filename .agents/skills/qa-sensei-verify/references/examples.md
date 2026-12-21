# Verification examples

Offline, with `qa-sensei` and POSIX tools only; nothing executes a check. Run the blocks in order
in one shell from the project root that holds `.agents/skills/qa-sensei-verify/`. A line ending
`|| echo "exit $?"` prints a nonzero exit that is expected.

## The evidence

`assets/transfers/` is what a producer sends. `assets/retained/` stands for your own handoff
record: the export digest, plan digest and expected candidate (v1), or a handoff file with every
pin and your trust policy (v2). In real use the record never travels with the evidence.

| Set | Source | Verdict |
| --- | --- | --- |
| `v1-pass` | cart total fix, `python-json-check/1` | passed, observed 725 cents |
| `v1-fail` | pre-fix cart baseline | failed, observed 475 cents |
| `v2-pass` | `fixture-double/1` notes checks with one required capture | passed |
| `v2-fail` | same, memory-only variant | failed: note lost after restart |
| `v2-hold` | same, variant with an unfinished cleanup | failed and cleanup unresolved |

The sets were produced with `qa-sensei` 0.1.0a2 (source `a732f8339db6`) on macOS arm64 with
Python 3.14.6 in a disposable directory, whose neutral paths the evidence records. The v2 sets
come from a test double with synthetic build receipts: they exercise verification and prove
nothing about a product.

## Relocate and verify twice

```sh
SKILL="$PWD/.agents/skills/qa-sensei-verify"
WORK="${WORK:-$(mktemp -d)}"
cp -R "$SKILL/assets/transfers" "$SKILL/assets/retained" "$WORK/"
cd "$WORK"
verify_v1() {  # verify_v1 SET [extra options]
  name=$1; shift
  qa-sensei verify-export --bundle "transfers/$name/bundle" --candidate "retained/$name/candidate.json" \
    --export "transfers/$name/export.json" --export-sha256 "$(cat "retained/$name/export.sha256")" \
    --plan-sha256 "$(cat "retained/$name/plan.sha256")" --task-id cart --suite req-cart-1 "$@"
}
verify_v2() {  # verify_v2 SET [extra options]
  name=$1; shift
  qa-sensei verify-export --format 2 --export "transfers/$name/export.json" \
    --export-sha256 "$(cat "retained/$name/export.sha256")" --bundle "transfers/$name/bundle" \
    --captures-dir "transfers/$name/captures" --build-receipt "transfers/$name/build-receipt.json" \
    --handoff "retained/$name/handoff.json" "$@"
}
gate_v2() {  # gate_v2 SET [extra options]
  name=$1; shift
  qa-sensei gate --format 2 --bundle "transfers/$name/bundle" --captures-dir "transfers/$name/captures" \
    --build-receipt "transfers/$name/build-receipt.json" --handoff "retained/$name/handoff.json" "$@"
}
for set in v1-pass v1-fail; do verify_v1 "$set" > "$set.first"; done
for set in v2-pass v2-fail v2-hold; do verify_v2 "$set" > "$set.first"; done
mkdir moved && mv transfers retained moved/ && cd moved
for set in v1-pass v1-fail; do verify_v1 "$set" > "../$set.second"; done
for set in v2-pass v2-fail v2-hold; do verify_v2 "$set" > "../$set.second"; done
for set in v1-pass v1-fail v2-pass v2-fail v2-hold; do
  cmp "transfers/$set/export.json" "../$set.first"
  cmp "../$set.first" "../$set.second"
done
```

Every `verify-export` exits 0, including the failed sets, and returns the original export bytes.

## Report and gate

```sh
qa-sensei report --bundle transfers/v1-pass/bundle
qa-sensei report --format 2 --bundle transfers/v2-hold/bundle --captures-dir transfers/v2-hold/captures \
  --build-receipt transfers/v2-hold/build-receipt.json --handoff retained/v2-hold/handoff.json
qa-sensei gate --bundle transfers/v1-pass/bundle
qa-sensei gate --bundle transfers/v1-fail/bundle || echo "exit $?"
gate_v2 v2-pass
gate_v2 v2-fail || echo "exit $?"
gate_v2 v2-hold || echo "exit $?"
```

| Set | `gate` exit | Meaning |
| --- | --- | --- |
| `v1-pass` | 0 | passed |
| `v1-fail` | 1 | witnessed behavioral failure |
| `v2-pass` | 0 | passed, lineage `verified`, `source_qualified` false (artifact-only subject) |
| `v2-fail` | 1 | witnessed behavioral failure |
| `v2-hold` | 2 | `unresolved_cleanup` and `required_check_failed` |

Report output is read-only. `v2-hold` also lists the unresolved obligation and the next action.

## Refusals hold delivery

Damage a copy; the received originals stay as they are.

```sh
cp -R transfers damaged
rm damaged/v1-pass/bundle/evidence/*.stdout.log
verify_v1 v1-pass --bundle damaged/v1-pass/bundle || echo "exit $?"
printf ' ' >> damaged/v2-hold/bundle/receipt.json
verify_v2 v2-hold --bundle damaged/v2-hold/bundle || echo "exit $?"
touch damaged/v1-fail/bundle/note.txt
verify_v1 v1-fail --bundle damaged/v1-fail/bundle || echo "exit $?"
verify_v2 v2-pass --export transfers/v2-fail/export.json || echo "exit $?"
verify_v2 v2-pass --stage landed || echo "exit $?"
gate_v2 v2-pass --stage landed || echo "exit $?"
verify_v1 v1-pass --candidate retained/v1-fail/candidate.json || echo "exit $?"
```

| Case | Result |
| --- | --- |
| Missing v1 log | `No such file or directory` |
| Modified v2 receipt | `artifact_mismatch` |
| Extra v1 bundle member | `unexpected file in transferred bundle` |
| Substituted export | `export_sha256_mismatch` |
| Pre-merge evidence for a landed claim | `pin_mismatch`; the gate holds with `lineage_mismatch` |
| Mismatched candidate | `shared candidate does not match the retained plan` |

Each exits 2. Without proof that the expected subject passed, delivery waits: ask for the original
bytes again or for a new authorized run. A v1 `gate` on the bundle with the extra file still exits
1, because only `verify-export` checks membership.
