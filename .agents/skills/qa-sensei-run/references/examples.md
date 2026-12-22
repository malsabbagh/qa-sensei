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

## Required capture guard

Before trusting a `qa-sensei gate --format 2` exit 0, check whether `plan.json` or
`receipt.json` declares any required capture (`optional: false`). If so, carry
`--captures-dir` through every `run`, `report`, `export`, `verify-export` and `gate` command
and verify the capture directory directly: raw `qa-sensei gate --format 2` exits 0 with
`optional_captures_status` `absent` when `--captures-dir` is omitted. Undeclared or
optional-only plans keep their existing rules.

```sh
check_required_captures() {  # check_required_captures PLAN RECEIPT [CAPTURES_DIR]
  python3 - "$@" <<'PY'
import hashlib, json, os, stat, sys
plan = json.loads(open(sys.argv[1], encoding="utf-8").read())
receipt = json.loads(open(sys.argv[2], encoding="utf-8").read())
cap_dir = sys.argv[3] if len(sys.argv) > 3 and sys.argv[3] else None

def collect(doc):
    items = []
    for key in ("declared_captures", "captures"):
        val = doc.get(key)
        if isinstance(val, list):
            items.extend(x for x in val if isinstance(x, dict))
    for chk in doc.get("checks") or []:
        if isinstance(chk, dict):
            setup_cap = (chk.get("setup") or {}).get("capture")
            if isinstance(setup_cap, dict):
                items.append(setup_cap)
    return items

declared = {}
for item in collect(plan) + collect(receipt):
    cid = item.get("capture_id") or item.get("id")
    rel = item.get("path") or item.get("rel_path")
    if not cid or not rel:
        continue
    prev = declared.get(rel)
    merged = {**(prev or {}), **item}
    if prev and prev.get("optional") is False:
        merged["optional"] = False
    declared[rel] = merged

required = {rel: item for rel, item in declared.items() if item.get("optional", False) is False}
if not declared:
    print("captures: none declared")
    sys.exit(0)
if cap_dir is None:
    if required:
        print("hold: required captures declared but --captures-dir omitted:", sorted(required))
        sys.exit(2)
    print("captures: optional-only and --captures-dir omitted")
    sys.exit(0)
try:
    st = os.lstat(cap_dir)
except OSError:
    print("hold: captures directory missing or unreadable:", cap_dir)
    sys.exit(2)
if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
    print("hold: captures directory is not a real directory:", cap_dir)
    sys.exit(2)
present = set()
for root, dirs, files in os.walk(cap_dir, followlinks=False):
    for name in list(dirs) + list(files):
        full = os.path.join(root, name)
        if os.path.islink(full):
            print("hold: symlink in captures directory:", os.path.relpath(full, cap_dir))
            sys.exit(2)
    for name in files:
        full = os.path.join(root, name)
        if not stat.S_ISREG(os.lstat(full).st_mode):
            print("hold: non-regular entry in captures directory:", os.path.relpath(full, cap_dir))
            sys.exit(2)
        present.add(os.path.relpath(full, cap_dir).replace(os.sep, "/"))
extra = sorted(present - set(declared))
if extra:
    print("hold: unexpected files in captures directory:", extra)
    sys.exit(2)
for rel, item in sorted(required.items()):
    if rel not in present:
        print("hold: missing required capture:", rel)
        sys.exit(2)
    data = open(os.path.join(cap_dir, rel), "rb").read()
    exp_sha = item.get("sha256")
    exp_size = item.get("size")
    if exp_size is not None and len(data) != exp_size:
        print("hold: required capture size mismatch:", rel)
        sys.exit(2)
    if exp_sha is not None and hashlib.sha256(data).hexdigest() != exp_sha:
        print("hold: required capture sha256 mismatch:", rel)
        sys.exit(2)
print("captures: verified", len(required), "required,", len(declared) - len(required), "optional")
PY
}
mkdir -p "$WORK/cap-guard/ok" "$WORK/cap-guard/empty" "$WORK/cap-guard/bad" "$WORK/cap-guard/extra"
python3 -c 'import hashlib, json, pathlib, sys
d = pathlib.Path(sys.argv[1])
payload = b"{\"capture\":\"ok\"}\n"
sha = hashlib.sha256(payload).hexdigest()
entry = {"capture_id": "restart", "rel_path": "restart.json", "sha256": sha, "size": len(payload), "optional": False}
(d / "plan.json").write_text(json.dumps({"declared_captures": [entry]}))
(d / "receipt.json").write_text(json.dumps({"declared_captures": [entry]}))
(d / "opt-plan.json").write_text(json.dumps({"declared_captures": [{**entry, "optional": True}]}))
(d / "opt-receipt.json").write_text(json.dumps({"declared_captures": [{**entry, "optional": True}]}))
(d / "ok/restart.json").write_bytes(payload)
(d / "bad/restart.json").write_bytes(b"tampered")
(d / "extra/restart.json").write_bytes(payload)
(d / "extra/unexpected.txt").write_bytes(b"extra")' "$WORK/cap-guard"
check_required_captures "$WORK/cap-guard/plan.json" "$WORK/cap-guard/receipt.json" "$WORK/cap-guard/ok"
check_required_captures "$WORK/cap-guard/opt-plan.json" "$WORK/cap-guard/opt-receipt.json"
check_required_captures "$WORK/cap-guard/plan.json" "$WORK/cap-guard/receipt.json" || echo "exit $?"
check_required_captures "$WORK/cap-guard/plan.json" "$WORK/cap-guard/receipt.json" "$WORK/cap-guard/empty" || echo "exit $?"
check_required_captures "$WORK/cap-guard/plan.json" "$WORK/cap-guard/receipt.json" "$WORK/cap-guard/bad" || echo "exit $?"
check_required_captures "$WORK/cap-guard/plan.json" "$WORK/cap-guard/receipt.json" "$WORK/cap-guard/extra" || echo "exit $?"
```

The guard passes complete required captures and optional-only plans, and holds (exit 2) on
omitted, empty, altered and unexpected captures.

## Missing observation and unresolved cleanup

Check process-inspection visibility before creating the `lingering` fixture. If `ps` or
`/proc/<pid>/environ` cannot inspect a spawned child process on this host, stop with a hold
instead of inferring clean shutdown from an empty process scan.

```sh
supply hang hang
run_plan hang
observed "$WORK/hang/bundle"
python3 - <<'PY'
import os, pathlib, subprocess, sys, time
token = f"qa-vis-{os.getpid()}-{time.time_ns()}"
env = {**os.environ, "QASENSEI_RUN_OWNER": token}
child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(5)"], env=env)
try:
    visible = False
    if pathlib.Path(f"/proc/{child.pid}/environ").exists():
        try:
            data = pathlib.Path(f"/proc/{child.pid}/environ").read_bytes()
            visible = f"QASENSEI_RUN_OWNER={token}".encode() in data.split(b"\x00")
        except OSError:
            visible = False
    else:
        try:
            out = subprocess.check_output(["ps", "eww", "-p", str(child.pid), "-o", "command="],
                                          stderr=subprocess.DEVNULL, text=True, timeout=5)
            scan = subprocess.check_output(["ps", "eww", "-axo", "pid=,pgid=,lstart=,command="],
                                           stderr=subprocess.DEVNULL, text=True, timeout=5)
            visible = (f"QASENSEI_RUN_OWNER={token}" in out) and (str(child.pid) in scan)
        except (subprocess.SubprocessError, OSError):
            visible = False
    if not visible:
        print("hold: process inspection unavailable; cannot verify cleanup from empty scan", file=sys.stderr)
        sys.exit(2)
    print("process inspection: ok")
finally:
    child.terminate()
    try:
        child.wait(timeout=5)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait(timeout=5)
PY
supply lingering lingering
run_plan lingering
observed "$WORK/lingering/bundle"
qa-sensei gate --format 2 --bundle "$WORK/lingering/bundle" || echo "exit $?"
```

- `hang` (about 10 seconds): `add` exceeds its timeout; both checks are `blocked` with `timeout`
  and an empty observation, so the verdict is `incomplete`.
- `lingering`: verdict `failed` with `cleanup` `unresolved`; the strict gate exits 2 with
  `unresolved_cleanup` and `required_check_failed`, keeping both facts.

Reconcile the disposable run's own journal (this example authorizes it). Validate
`unresolved_obligations`, the profile and the referenced journal before calling `reconcile`
instead of indexing `unresolved_obligations[0]` blindly:

```sh
JOURNAL=$(python3 - "$WORK/lingering/bundle/receipt.json" <<'PY'
import json, os, stat, sys
receipt = json.load(open(sys.argv[1], encoding="utf-8"))
if receipt.get("profile_id") != "installed-package/1":
    print("hold: unexpected profile_id for installed-package/1 recovery:", receipt.get("profile_id"), file=sys.stderr)
    sys.exit(2)
obligations = receipt.get("unresolved_obligations")
if not isinstance(obligations, list) or not obligations:
    print("hold: receipt has no unresolved_obligations; nothing to reconcile", file=sys.stderr)
    sys.exit(2)
matches = []
for item in obligations:
    if not isinstance(item, dict):
        continue
    ref = item.get("recovery_ref")
    if isinstance(ref, str) and ref.startswith("journal:"):
        path = ref.removeprefix("journal:").split("#", 1)[0]
        if path and path not in matches:
            matches.append(path)
if len(matches) != 1:
    print("hold: expected exactly one journal:<path> recovery_ref, found:", matches, file=sys.stderr)
    sys.exit(2)
journal_path = matches[0]
try:
    st = os.lstat(journal_path)
except OSError:
    print("hold: referenced journal missing or unreadable:", journal_path, file=sys.stderr)
    sys.exit(2)
if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
    print("hold: referenced journal is not a regular file:", journal_path, file=sys.stderr)
    sys.exit(2)
journal = json.load(open(journal_path, encoding="utf-8"))
if (
    journal.get("schema") != "sensei.qa.installed-package-journal/1.0"
    or journal.get("profile_id") != "installed-package/1"
    or not all(isinstance(journal.get(k), str) and journal.get(k) for k in ("run_id", "run_owner_token", "private_root", "venv_dir"))
):
    print("hold: journal schema, profile or ownership fields do not match:", journal_path, file=sys.stderr)
    sys.exit(2)
print(journal_path)
PY
)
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
