# Install, update and remove

The skill is this one folder. Copy it from a reviewed revision of QA-Sensei into the target
repository; nothing is installed globally and no settings change. Install the `qa-sensei` tool
separately, in an environment you choose.

Choose a reviewed commit (for example one merged to `main` with passing checks) and record its
full SHA, for instance in the commit message that adds the folder. Set `QA_SRC` (a QA-Sensei Git
checkout), `PROJECT` (your repository) and `REV` (that SHA).

## Install

```sh
: "${QA_SRC:?}" "${PROJECT:?}" "${REV:?}"
SKILL=qa-sensei-verify
git -C "$QA_SRC" cat-file -e "$REV:.agents/skills/$SKILL/SKILL.md"
if [ -e "$PROJECT/.agents/skills/$SKILL" ]; then
  echo "exists: compare it before changing anything" >&2
else
  git -C "$QA_SRC" archive "$REV" ".agents/skills/$SKILL" | tar -x -C "$PROJECT"
  echo "installed $SKILL at $REV"
fi
```

An existing folder is never overwritten.

## Detect a custom copy and update

Set `PREV` to the SHA recorded for the installed copy. A copy that differs from that revision is
custom: keep it and merge upstream changes by hand (`git -C "$QA_SRC" diff "$PREV" "$REV" --
.agents/skills/qa-sensei-verify`).

```sh
: "${QA_SRC:?}" "${PROJECT:?}" "${PREV:?}" "${REV:?}"
SKILL=qa-sensei-verify
pristine=$(mktemp -d "${TMPDIR:-/tmp}/qa-skill.XXXXXX")
git -C "$QA_SRC" archive "$PREV" ".agents/skills/$SKILL" | tar -x -C "$pristine"
if diff -r "$pristine/.agents/skills/$SKILL" "$PROJECT/.agents/skills/$SKILL"; then
  git -C "$QA_SRC" cat-file -e "$REV:.agents/skills/$SKILL/SKILL.md"
  rm -r "$PROJECT/.agents/skills/$SKILL"
  git -C "$QA_SRC" archive "$REV" ".agents/skills/$SKILL" | tar -x -C "$PROJECT"
  echo "updated to $REV"
else
  echo "custom copy: not updated" >&2
fi
```

## Remove

```sh
: "${QA_SRC:?}" "${PROJECT:?}" "${PREV:?}"
SKILL=qa-sensei-verify
pristine=$(mktemp -d "${TMPDIR:-/tmp}/qa-skill.XXXXXX")
git -C "$QA_SRC" archive "$PREV" ".agents/skills/$SKILL" | tar -x -C "$pristine"
if diff -r "$pristine/.agents/skills/$SKILL" "$PROJECT/.agents/skills/$SKILL"; then
  rm -r "$PROJECT/.agents/skills/$SKILL"
  echo "removed"
else
  echo "custom copy: kept" >&2
fi
```

The `mktemp` directories hold only the pristine copies and can be deleted afterwards.
