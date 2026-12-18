# Check the QA subject against a keyed Code freeze

This [QA #6](https://github.com/malsabbagh/qa-sensei/issues/6) control uses
one closed, disposable addition journal. The producer uses a synthetic
configured Code worker and a local Review fixture. The reader needs only the
installed QA and Manager commands. Its scope is evidence comparison after
the original checkout, Code State and QA bundles have gone offline. No
worker, model, product or hosted review runs during replay.

## What is compared

Start with a trusted, settled Manager journal. Manager validates its native
evidence. The [reader](../tests/qualify_manager.py) additionally checks
the initial blocked Code receipt, its separate Review receipt and the
final Code settlement in that order. Both Code responses must name the
original operation, attempt and run. The original freeze has no independent
acceptance. The settlement must point to the exact normalized freeze and
the independent Review receipt. Publication stays null.

All observations must agree on one clean `sensei.candidate/1.0` including
the repository, base, head, tree, raw diff, untracked, fixture and
environment digests. This pilot requires 40-hex SHA-1 Git IDs. The reader
compares the original candidate manifest bytes, then [replays both QA
exports](manager-q2.md) with the native verifier, report and gate. The
baseline must observe −1 and exit gate 1. The candidate must observe 5
and exit gate 0. Both checks exit 0. The reader verifies stable events and
journal bytes across two more report/resume cycles. The summary adds only
the candidate, freeze and review hashes and a synthetic qualification label.

## Reproduce

Use the [four-wheel snapshot](https://github.com/malsabbagh/manager-sensei/actions/runs/50272687800)
for generation. The source revisions are Manager `2834c9d26de5c5425e52712e0d3e9c4b701f805a`,
Code `f4a47d6753ae105fa1b7b78fcd7e3b9f8a440e4b`, QA `b8392d9fe8a99eb2f841d75fcfa80b1b7b0a8903`
and published Review 0.9.5 from `22f452ee1e934cd95a8ac61278a4f54dbf48da32`.
The QA reader and its tests ship in this source distribution. They add
no runtime dependency. Build and install the same QA and Manager wheels
in a second, clean Python environment for replay.

Set `MANAGER_SOURCE` and `CODE_SENSEI_FIXTURE_SOURCE` to the two pinned,
trusted checkouts. Set `READER` to the second Python executable and
`QA_SOURCE` to the unpacked QA source containing the reader. From a private
temporary directory with the four-tool environment active, run the
[installed transfer control](https://github.com/malsabbagh/manager-sensei/blob/2834c9d26de5c5425e52712e0d3e9c4b701f805a/tests/qualify_transfer.py)
and copy its closed journal before the test removes it.

```sh
set -eu
: "${MANAGER_SOURCE:?Set MANAGER_SOURCE to the pinned Manager checkout}"
: "${CODE_SENSEI_FIXTURE_SOURCE:?Set CODE_SENSEI_FIXTURE_SOURCE to the pinned Code checkout}"
: "${QA_SOURCE:?Set QA_SOURCE to the unpacked QA source}"
: "${READER:?Set READER to the isolated reader Python}"
export MANAGER_CLI="$(command -v manager-sensei)"
export MANAGER_REQUIRE_PILOT=1
export CODE_SENSEI_FIXTURE_SOURCE MANAGER_SOURCE
python -I -B - <<'PY'
import os, shutil, sys
from pathlib import Path
sys.path.insert(0, str(Path(os.environ["MANAGER_SOURCE"]) / "tests"))
from qualify_transfer import InstalledTransfer
case = InstalledTransfer("test_original_review_settles_only_the_original_run")
case.setUp()
try:
    case.test_original_review_settles_only_the_original_run()
    for suffix in ("-wal", "-journal"):
        if Path(str(case.db) + suffix).exists():
            raise RuntimeError("Need a closed journal")
    with case.db.open("rb") as original, open("keyed.db", "xb") as target:
        shutil.copyfileobj(original, target)
finally:
    case.doCleanups()
PY
"$READER" -I -B "$QA_SOURCE/tests/qualify_manager.py" --require-keyed keyed.db
```

Use ordinary closed addition journals without `--require-keyed`. Requiring
a freeze on those journals must fail. A successful comparison concerns
only this synthetic subject. Live behavior, provider accounting and
native GitHub approval need separately authenticated evidence. Keep
the journal and raw captures private.
