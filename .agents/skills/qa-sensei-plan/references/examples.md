# Planning examples

Synthetic inputs, offline, no credentials. Run the blocks in order in one POSIX shell from the
project root that holds `.agents/skills/qa-sensei-plan/`. They need `qa-sensei`, Git and `python3`.
A line ending `|| echo "exit $?"` is an expected refusal and prints `exit 2`. Nothing here runs a
check or edits a product.

```sh
: "${QA_PY:?set QA_PY to the Python that has qa-sensei installed}"
SKILL="$PWD/.agents/skills/qa-sensei-plan"
WORK="${WORK:-$(mktemp -d)}"
```

## One-check fix (v1)

REQ-CART-1: a cart total is the sum of each unit price times its quantity. The example cart holds
3 pens at 125 cents and 1 pad at 350, so the expected total is 725. The one check, `REQ-CART-1`,
proves that total and nothing else. The negative control is the pre-fix baseline
(`--case bug`), which must fail when someone runs it.

```sh
"$QA_PY" "$SKILL/scripts/cart_candidate.py" --case fix --out "$WORK/cart"
qa-sensei plan --spec "$WORK/cart/spec.json" --out "$WORK/cart/plan.json"
python3 -c 'import json, sys
plan = json.load(open(sys.argv[1]))
print("commit", plan["candidate"]["commit"])
for check in plan["spec"]["checks"]:
    print(check["id"], check["expected"], check["fixtures"])' "$WORK/cart/plan.json"
BASE=$(git -C "$WORK/cart/product" rev-list --max-parents=0 HEAD)
qa-sensei candidate --plan "$WORK/cart/plan.json" --base-commit "$BASE" --out "$WORK/cart/candidate.json"
```

Writes `cart/product` (a new Git repository), `spec.json`, `plan.json` and `candidate.json`. Keep
the `plan_sha256` printed by `plan`. No `dispatch.log` appears because no check ran. The
`candidate` step is only for a requested handoff.

A dirty candidate cannot be planned:

```sh
"$QA_PY" "$SKILL/scripts/cart_candidate.py" --case fix --out "$WORK/dirty"
echo scratch > "$WORK/dirty/product/notes.txt"
qa-sensei plan --spec "$WORK/dirty/spec.json" --out "$WORK/dirty/plan.json" || echo "exit $?"
```

`candidate has untracked files`; no plan file. Ask the owner; do not delete their file.

## Multi-story persistence with an integrated restart check (v2)

[The requirement](../assets/notes/requirement.md) has two stories, one integrated restart criterion
and an undecided sync criterion. Copy the inputs so variants never touch the installed skill. The
first preview is the unresolved draft; the second adds the recorded decision that defers C-sync.

```sh
mkdir "$WORK/notes" && cp "$SKILL"/assets/notes/* "$WORK/notes/" && cd "$WORK/notes"
python3 -c 'import json
draft = json.load(open("draft.json"))
draft.update(deferrals=[], decisions=[], questions=["Must notes sync to a second device in this release?"])
json.dump(draft, open("draft-open.json", "w"))'
qa-sensei oracle-preview --inventory inventory.json --draft draft-open.json --policy policy.json \
  --catalog catalog.json --out preview-open.json
qa-sensei oracle-preview --inventory inventory.json --draft draft.json --policy policy.json \
  --catalog catalog.json --out preview.json
python3 -c 'import json
for name in ("preview-open.json", "preview.json"):
    preview = json.load(open(name))
    print(name, "valid_for_freeze", preview["valid_for_freeze"], preview["questions"])
    for row in preview["coverage"]:
        print(" ", row["criterion_id"], row["criterion_plan_status"], row["check_ids"])'
```

The open draft is invalid (C-sync unmapped, one question). The reviewed draft is valid and maps:

| Check | What it does | Proves | Does not prove |
| --- | --- | --- | --- |
| `CHK-boot` | `notes --version` after offline install | C-boot (story S-install) | anything about saved notes |
| `CHK-save` | `add` | C-save (story S-save): ID and exact text returned | that the note survives |
| `CHK-restart` | `add`, then `show` in a new process | C-restart (feature F-persist) | C-sync, which stays deferred |

Passing both stories does not prove C-restart. The `OBL-persist-control` obligation is the negative
control: a memory-only build must fail `CHK-restart`.

The bundled `approval.json` covers only this synthetic design. For real work the approver writes
it after reading the preview.

```sh
mkdir fixtures && cp requirement.md fixtures/
qa-sensei oracle-freeze --inventory inventory.json --draft draft.json --approval approval.json \
  --policy policy.json --catalog catalog.json --fixtures-dir fixtures \
  --out oracle.json --ack-out oracle-ack.json
ORACLE_SHA=$(python3 -c 'import json; print(json.load(open("oracle-ack.json"))["oracle_sha256"])')
```

Bind one obligation per build and stage. The builder writes a disposable wheel and the subject and
runtime files that name it; nothing is installed or executed.

```sh
python3 "$SKILL/scripts/notes_artifact.py" --variant durable --out "$WORK/notes/build"
qa-sensei bind --oracle oracle.json --oracle-sha256 "$ORACLE_SHA" --obligation OBL-persist \
  --scope integrated_feature --stage pre_merge --run-key premerge-1 --subject build/subject.json \
  --profile installed-package/1 --runtime-profile build/runtime.json --out plan-premerge.json
qa-sensei bind --oracle oracle.json --oracle-sha256 "$ORACLE_SHA" --obligation OBL-persist-landed \
  --scope integrated_feature --stage landed --run-key landed-1 --subject build/subject.json \
  --profile installed-package/1 --runtime-profile build/runtime.json --out plan-landed.json
```

Hand off each plan file with its `plan_sha256`. For a real landed claim, the subject must name the
landed build. Planning ends here.

## Refusals: no dispatch, no product edits, no output files

```sh
python3 -c 'import json
draft = json.load(open("draft.json"))
next(c for c in draft["checks"] if c["check_id"] == "CHK-restart")["expected"] = {"id": "$last_id", "text": "anything"}
json.dump(draft, open("draft-changed.json", "w"))'
qa-sensei oracle-freeze --inventory inventory.json --draft draft-changed.json --approval approval.json \
  --policy policy.json --catalog catalog.json --fixtures-dir fixtures --out oracle-changed.json || echo "exit $?"
python3 -c 'import json
draft = json.load(open("draft.json"))
draft["selected_criteria"].remove("C-restart")
draft["deferrals"].append({"criterion_id": "C-restart", "owner": "notes-team", "authority_ref": "DEC-none",
                           "reason": "Not needed.", "scope": "integrated_feature"})
json.dump(draft, open("draft-deferred.json", "w"))'
qa-sensei oracle-preview --inventory inventory.json --draft draft-deferred.json --policy policy.json \
  --catalog catalog.json
qa-sensei oracle-freeze --inventory inventory.json --draft draft-deferred.json --approval approval.json \
  --policy policy.json --catalog catalog.json --fixtures-dir fixtures --out oracle-deferred.json || echo "exit $?"
mkdir changed && cp requirement.md changed/ && echo "C-restart may return any text." >> changed/requirement.md
qa-sensei oracle-freeze --inventory inventory.json --draft draft.json --approval approval.json \
  --policy policy.json --catalog catalog.json --fixtures-dir changed --out oracle-fixture.json || echo "exit $?"
qa-sensei bind --oracle oracle.json --oracle-sha256 "$ORACLE_SHA" --obligation OBL-persist \
  --scope integrated_feature --stage pre_merge --run-key double-1 --subject build/subject.json \
  --profile fixture-double/1 --out plan-double.json || echo "exit $?"
qa-sensei bind --oracle oracle.json --oracle-sha256 "$ORACLE_SHA" --obligation OBL-persist \
  --scope integrated_feature --stage landed --run-key stage-1 --subject build/subject.json \
  --profile installed-package/1 --runtime-profile build/runtime.json --out plan-stage.json || echo "exit $?"
```

| Case | `code` |
| --- | --- |
| Expectation weakened after approval | `approval_digest_mismatch` |
| Deferring a non-waivable criterion without a decision (preview lists both reasons) | `non_waivable_deferral` |
| Reviewed fixture changed | `fixture_hash_mismatch` |
| Profile outside the approved catalog, including a test double | `unknown_profile` |
| Reusing the pre-merge obligation as a landed claim | `stage_mismatch` |

`capabilities --profiles --json` shows whether a profile exists on this host at all; an
unavailable or unqualified profile is a hold, not a reason to substitute another one.
