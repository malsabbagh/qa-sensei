# Execution examples

Synthetic, offline, no Docker, browser or credentials; `darwin` or `linux`. Run the blocks in
order in one POSIX shell from the project root that holds `.agents/skills/qa-sensei-run/`, with
`qa-sensei`, Git and `python3` available. A line ending `|| echo "exit $?"` prints a nonzero exit
that is expected. The helper functions stand in for a reviewed handoff (plan plus digest); in real
work you receive both and do not create them.

```sh
: "${QA_PY:?set QA_PY to the Python that has qa-sensei installed}"
SKILL="$PWD/.agents/skills/qa-sensei-run"
WORK="${WORK:-$(mktemp -d)}"
ORACLE_SHA=066f663a47cbe0bfa987294cd115853f2f3c68625daafc16f05daf73c6de2214
digest() { python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["plan_sha256"])' "$1"; }
observed() { python3 -c 'import json, sys
receipt = json.load(open(sys.argv[1] + "/receipt.json"))
for check in receipt["checks"]:
    print(check["id"], check["status"], check["reason"], json.dumps(check["observed"]))
print("verdict", receipt["verdict"], "cleanup", receipt.get("cleanup_status", "n/a"), receipt["counts"])' "$1"; }
supply() {  # supply VARIANT NAME: a disposable wheel and a plan bound to the frozen oracle
  python3 "$SKILL/scripts/notes_artifact.py" --variant "$1" --out "$WORK/$2" >/dev/null
  qa-sensei bind --oracle "$SKILL/assets/notes/oracle.json" --oracle-sha256 "$ORACLE_SHA" \
    --obligation OBL-persist --scope integrated_feature --stage pre_merge --run-key "$2-1" \
    --subject "$WORK/$2/subject.json" --profile installed-package/1 \
    --runtime-profile "$WORK/$2/runtime.json" --out "$WORK/$2/plan.json" > "$WORK/$2/handoff.json"
}
run_plan() {  # run_plan NAME [OUT]: execute the supplied plan once with its supplied digest
  qa-sensei run --format 2 --plan "$WORK/$1/plan.json" --plan-sha256 "$(digest "$WORK/$1/handoff.json")" \
    --out "$WORK/$1/${2:-bundle}"
}
```

The plan's three checks: the CLI installs and reports its version, `add` returns the exact text,
and a later process reads an earlier note (`CHK-restart`).

## Durable and memory-only builds

```sh
supply durable durable
run_plan durable
observed "$WORK/durable/bundle"
qa-sensei gate --format 2 --bundle "$WORK/durable/bundle" || echo "exit $?"
supply volatile volatile
run_plan volatile
observed "$WORK/volatile/bundle"
```

- `durable`: run exit 0, verdict `passed`, 3 passed. The strict gate exits 2 with only
  `unverified_lineage`: behavior passed, but no build receipt was supplied.
- `volatile`: run exit 0, verdict `failed`. `CHK-save` passes while `CHK-restart` observes
  `{"found": false, "id": null, "text": null}`, although every product command exits 0.

## Missing observation and unresolved cleanup

```sh
supply hang hang
run_plan hang
observed "$WORK/hang/bundle"
supply lingering lingering
run_plan lingering
observed "$WORK/lingering/bundle"
qa-sensei gate --format 2 --bundle "$WORK/lingering/bundle" || echo "exit $?"
```

- `hang` (about 10 seconds): `add` exceeds its timeout; both checks are `blocked` with `timeout`
  and an empty observation, so the verdict is `incomplete`.
- `lingering`: verdict `failed` with `cleanup` `unresolved`; the strict gate exits 2 with
  `unresolved_cleanup` and `required_check_failed`, keeping both facts.

Reconcile the disposable run's own journal (this example authorizes it):

```sh
JOURNAL=$(python3 -c 'import json, sys
ref = json.load(open(sys.argv[1]))["unresolved_obligations"][0]["recovery_ref"]
print(ref.removeprefix("journal:"))' "$WORK/lingering/bundle/receipt.json")
qa-sensei reconcile --format 2 --profile installed-package/1 --journal "$JOURNAL" || echo "exit $?"
observed "$WORK/lingering/bundle"
```

`result.status` is `reconciled` with no remaining processes, yet this version still exits 2
(see [recovery](recovery.md)). The bundle still records the failure and the unresolved cleanup.

## Interrupted run

The runner is killed while `add` hangs, leaving the product process and temporary environment.

```sh
supply hang killed
qa-sensei run --format 2 --plan "$WORK/killed/plan.json" \
  --plan-sha256 "$(digest "$WORK/killed/handoff.json")" --out "$WORK/killed/bundle" > "$WORK/killed/run.out" &
RUNNER=$!
for _ in $(seq 1 120); do
  grep -qs ':add"' "$WORK"/killed/.qasensei-journal-*.json && break  # a product command is running
  sleep 0.5
done
kill -KILL "$RUNNER"
wait "$RUNNER" || echo "exit $?"
qa-sensei report --format 2 --bundle "$WORK/killed/bundle" || echo "exit $?"
run_plan killed || echo "exit $?"
qa-sensei reconcile --format 2 --profile installed-package/1 \
  --journal "$(ls "$WORK"/killed/.qasensei-journal-*.json)" || echo "exit $?"
```

Expected: exit 137 for the killed runner, `unfinished_bundle`, `output_exists` (no second
dispatch), then `reconciled` with the hanging process terminated.

## Refusals and repeats

```sh
qa-sensei run --format 2 --plan "$WORK/durable/plan.json" --plan-sha256 "$(printf '%064d' 0)" \
  --out "$WORK/durable/bundle-wrong-digest" || echo "exit $?"
run_plan durable || echo "exit $?"
supply durable stale
cp "$WORK/volatile/notes_cli-1.0.0-py3-none-any.whl" "$WORK/stale/"
run_plan stale || echo "exit $?"
observed "$WORK/stale/bundle"
```

- Wrong digest: `plan_sha256_mismatch`, exit 2, no bundle.
- Repeat into the durable bundle: `output_exists`, exit 2; no new journal, evidence unchanged.
- Stale subject (another build at the planned path): exit 3, `pre_dispatch_refused`, every check
  `not_run`. The claimed bundle is kept.

## v1 cart checks

```sh
cart() {  # cart CASE NAME: a disposable candidate and its reviewed v1 plan
  "$QA_PY" "$SKILL/scripts/cart_candidate.py" --case "$1" --out "$WORK/$2" >/dev/null
  qa-sensei plan --spec "$WORK/$2/spec.json" --out "$WORK/$2/plan.json" > "$WORK/$2/handoff.json"
}
run_cart() {  # run_cart NAME [OUT]
  qa-sensei run --plan "$WORK/$1/plan.json" --plan-sha256 "$(digest "$WORK/$1/handoff.json")" \
    --out "$WORK/$1/${2:-bundle}"
}
for case in fix bug silent slow; do
  cart "$case" "cart-$case"
  run_cart "cart-$case"
  observed "$WORK/cart-$case/bundle"
  qa-sensei gate --bundle "$WORK/cart-$case/bundle" > "$WORK/cart-$case/gate.json" || echo "exit $?"
done
run_cart cart-fix || echo "exit $?"
cart fix cart-stale
echo "# changed after review" >> "$WORK/cart-stale/product/cart.py"
run_cart cart-stale || echo "exit $?"
cat "$WORK"/cart-*/dispatch.log
```

| Case | Verdict | `gate` exit | Why |
| --- | --- | --- | --- |
| `fix` | passed | 0 | observed 725 cents |
| `bug` (negative control) | failed | 1 | observed 475 cents |
| `silent` | incomplete | 2 | checker printed no observation (`malformed_stdout`) |
| `slow` | incomplete | 2 | `timeout` |

The repeat prints `bundle already exists`; the stale candidate exits 3 without running its checker.
Each executed case has one line in its `dispatch.log`; the repeat adds none and the stale
candidate has none.
