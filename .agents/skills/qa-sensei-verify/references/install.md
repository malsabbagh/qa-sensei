# Install, update and remove

The skill is this one folder. Copy it from a reviewed revision of QA-Sensei into the target
repository; nothing is installed globally and no settings change. Install the `qa-sensei` tool
separately, in an environment you choose.

Choose a reviewed commit (for example one merged to `main` with passing checks) and record its
full SHA, for instance in the commit message that adds the folder. Set `QA_SRC` (a QA-Sensei Git
checkout), `PROJECT` (your repository) and `REV` (that SHA).

All three scripts work safely under both plain `/bin/sh` (without `set -eu`) and `set -eu`: they
validate inputs, stage archives into temporary directories without unchecked pipes, refuse symlinks
and custom edits, guard against concurrent edits, and verify readback before reporting success.

## Install

```sh
: "${QA_SRC:?}" "${PROJECT:?}" "${REV:?}"
SKILL=qa-sensei-verify
case "$SKILL" in
  qa-sensei-plan|qa-sensei-run|qa-sensei-verify) ;;
  *) echo "refused: unsupported SKILL" >&2; exit 1 ;;
esac
case "$QA_SRC" in
  ""|*[[:cntrl:]]*|..|../*|*/../*|*/..) echo "refused: unsafe QA_SRC" >&2; exit 1 ;;
esac
case "$PROJECT" in
  ""|*[[:cntrl:]]*|..|../*|*/../*|*/..) echo "refused: unsafe PROJECT" >&2; exit 1 ;;
esac
case "$REV" in
  ""|-*|*[[:space:]]*|*..*) echo "refused: unsafe REV" >&2; exit 1 ;;
esac
if [ ! -d "$QA_SRC" ] || [ -L "$QA_SRC" ]; then
  echo "refused: QA_SRC must be a real directory" >&2; exit 1
fi
if [ ! -d "$PROJECT" ] || [ -L "$PROJECT" ]; then
  echo "refused: PROJECT must be a real directory" >&2; exit 1
fi
agents="$PROJECT/.agents"
parent="$agents/skills"
dest="$parent/$SKILL"
if [ -L "$agents" ] || { [ -e "$agents" ] && [ ! -d "$agents" ]; }; then
  echo "refused: unsafe $agents" >&2; exit 1
fi
if [ -L "$parent" ] || { [ -e "$parent" ] && [ ! -d "$parent" ]; }; then
  echo "refused: unsafe $parent" >&2; exit 1
fi
if [ -e "$dest" ] || [ -L "$dest" ]; then
  echo "exists: compare it before changing anything" >&2; exit 1
fi
if ! git -C "$QA_SRC" rev-parse --verify "$REV^{commit}" >/dev/null 2>&1; then
  echo "refused: REV is not a valid commit" >&2; exit 1
fi
if ! git -C "$QA_SRC" cat-file -e "$REV:.agents/skills/$SKILL/SKILL.md" 2>/dev/null; then
  echo "refused: missing .agents/skills/$SKILL/SKILL.md at $REV" >&2; exit 1
fi
stage=$(mktemp -d "${TMPDIR:-/tmp}/qa-skill.XXXXXX") || exit 1
work=""
cleanup() {
  if [ -n "$work" ] && [ -d "$work" ]; then rm -rf "$work"; fi
  if [ -n "$stage" ] && [ -d "$stage" ]; then rm -rf "$stage"; fi
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
if ! git -C "$QA_SRC" archive --format=tar -o "$stage/skill.tar" "$REV" -- ".agents/skills/$SKILL"; then
  echo "refused: git archive failed for $REV" >&2; exit 1
fi
mkdir "$stage/extract" || exit 1
if ! tar -xf "$stage/skill.tar" -C "$stage/extract"; then
  echo "refused: tar extraction failed for $REV" >&2; exit 1
fi
src_tree="$stage/extract/.agents/skills/$SKILL"
if [ ! -d "$src_tree" ] || [ -L "$src_tree" ] || [ ! -f "$src_tree/SKILL.md" ] || [ -L "$src_tree/SKILL.md" ]; then
  echo "refused: staged skill is incomplete or symlinked" >&2; exit 1
fi
links=$(find "$src_tree" -type l) || { echo "refused: could not inspect staged skill" >&2; exit 1; }
if [ -n "$links" ]; then
  echo "refused: archive contains symlinks" >&2; exit 1
fi
mkdir -p "$parent" || exit 1
if [ ! -d "$parent" ] || [ -L "$parent" ]; then
  echo "refused: unsafe $parent" >&2; exit 1
fi
work=$(mktemp -d "$parent/.${SKILL}.new.XXXXXX") || exit 1
if ! cp -R "$src_tree" "$work/new"; then
  echo "refused: failed to stage copy" >&2; exit 1
fi
if ! diff -r "$src_tree" "$work/new" >/dev/null; then
  echo "refused: staged copy readback mismatch" >&2; exit 1
fi
if [ -e "$dest" ] || [ -L "$dest" ]; then
  echo "exists: destination appeared concurrently" >&2; exit 1
fi
if ! mv "$work/new" "$dest"; then
  echo "refused: failed to move staged copy into place" >&2; exit 1
fi
if ! diff -r "$src_tree" "$dest" >/dev/null; then
  rm -rf "$dest"
  echo "refused: installed readback mismatch" >&2; exit 1
fi
rm -rf "$work" || exit 1
work=""
echo "installed $SKILL at $REV"
```

An existing folder is never overwritten.

## Detect a custom copy and update

Set `PREV` to the SHA recorded for the installed copy. A copy that differs from that revision is
custom: keep it and merge upstream changes by hand (`git -C "$QA_SRC" diff "$PREV" "$REV" --
.agents/skills/qa-sensei-verify`).

```sh
: "${QA_SRC:?}" "${PROJECT:?}" "${PREV:?}" "${REV:?}"
SKILL=qa-sensei-verify
case "$SKILL" in
  qa-sensei-plan|qa-sensei-run|qa-sensei-verify) ;;
  *) echo "refused: unsupported SKILL" >&2; exit 1 ;;
esac
case "$QA_SRC" in
  ""|*[[:cntrl:]]*|..|../*|*/../*|*/..) echo "refused: unsafe QA_SRC" >&2; exit 1 ;;
esac
case "$PROJECT" in
  ""|*[[:cntrl:]]*|..|../*|*/../*|*/..) echo "refused: unsafe PROJECT" >&2; exit 1 ;;
esac
case "$PREV" in
  ""|-*|*[[:space:]]*|*..*) echo "refused: unsafe PREV" >&2; exit 1 ;;
esac
case "$REV" in
  ""|-*|*[[:space:]]*|*..*) echo "refused: unsafe REV" >&2; exit 1 ;;
esac
if [ ! -d "$QA_SRC" ] || [ -L "$QA_SRC" ]; then
  echo "refused: QA_SRC must be a real directory" >&2; exit 1
fi
if [ ! -d "$PROJECT" ] || [ -L "$PROJECT" ]; then
  echo "refused: PROJECT must be a real directory" >&2; exit 1
fi
agents="$PROJECT/.agents"
parent="$agents/skills"
dest="$parent/$SKILL"
if [ -L "$agents" ] || [ -L "$parent" ]; then
  echo "refused: symlinked parent directory" >&2; exit 1
fi
if [ ! -d "$dest" ] || [ -L "$dest" ]; then
  echo "refused: destination must be an existing real directory" >&2; exit 1
fi
dest_links=$(find "$dest" -type l) || { echo "refused: could not inspect destination" >&2; exit 1; }
if [ -n "$dest_links" ]; then
  echo "refused: destination contains symlinks" >&2; exit 1
fi
if ! git -C "$QA_SRC" rev-parse --verify "$PREV^{commit}" >/dev/null 2>&1; then
  echo "refused: PREV is not a valid commit" >&2; exit 1
fi
if ! git -C "$QA_SRC" cat-file -e "$PREV:.agents/skills/$SKILL/SKILL.md" 2>/dev/null; then
  echo "refused: missing .agents/skills/$SKILL/SKILL.md at $PREV" >&2; exit 1
fi
if ! git -C "$QA_SRC" rev-parse --verify "$REV^{commit}" >/dev/null 2>&1; then
  echo "refused: REV is not a valid commit" >&2; exit 1
fi
if ! git -C "$QA_SRC" cat-file -e "$REV:.agents/skills/$SKILL/SKILL.md" 2>/dev/null; then
  echo "refused: missing .agents/skills/$SKILL/SKILL.md at $REV" >&2; exit 1
fi
stage=$(mktemp -d "${TMPDIR:-/tmp}/qa-skill.XXXXXX") || exit 1
work=""
keep_work=0
cleanup() {
  if [ "$keep_work" -eq 0 ] && [ -n "$work" ] && [ -d "$work" ]; then rm -rf "$work"; fi
  if [ -n "$stage" ] && [ -d "$stage" ]; then rm -rf "$stage"; fi
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
if ! git -C "$QA_SRC" archive --format=tar -o "$stage/prev.tar" "$PREV" -- ".agents/skills/$SKILL"; then
  echo "refused: git archive failed for $PREV" >&2; exit 1
fi
mkdir "$stage/prev" || exit 1
if ! tar -xf "$stage/prev.tar" -C "$stage/prev"; then
  echo "refused: tar extraction failed for $PREV" >&2; exit 1
fi
prev_tree="$stage/prev/.agents/skills/$SKILL"
if [ ! -d "$prev_tree" ] || [ -L "$prev_tree" ] || [ ! -f "$prev_tree/SKILL.md" ] || [ -L "$prev_tree/SKILL.md" ]; then
  echo "refused: staged PREV skill is incomplete or symlinked" >&2; exit 1
fi
prev_links=$(find "$prev_tree" -type l) || { echo "refused: could not inspect PREV archive" >&2; exit 1; }
if [ -n "$prev_links" ]; then
  echo "refused: PREV archive contains symlinks" >&2; exit 1
fi
diff_rc=0
diff -r "$prev_tree" "$dest" >/dev/null || diff_rc=$?
if [ "$diff_rc" -eq 1 ]; then
  echo "custom copy: not updated" >&2; exit 1
elif [ "$diff_rc" -ne 0 ]; then
  echo "refused: diff failed comparing destination against $PREV" >&2; exit 1
fi
if ! git -C "$QA_SRC" archive --format=tar -o "$stage/next.tar" "$REV" -- ".agents/skills/$SKILL"; then
  echo "refused: git archive failed for $REV" >&2; exit 1
fi
mkdir "$stage/next" || exit 1
if ! tar -xf "$stage/next.tar" -C "$stage/next"; then
  echo "refused: tar extraction failed for $REV" >&2; exit 1
fi
next_tree="$stage/next/.agents/skills/$SKILL"
if [ ! -d "$next_tree" ] || [ -L "$next_tree" ] || [ ! -f "$next_tree/SKILL.md" ] || [ -L "$next_tree/SKILL.md" ]; then
  echo "refused: staged REV skill is incomplete or symlinked" >&2; exit 1
fi
next_links=$(find "$next_tree" -type l) || { echo "refused: could not inspect REV archive" >&2; exit 1; }
if [ -n "$next_links" ]; then
  echo "refused: REV archive contains symlinks" >&2; exit 1
fi
work=$(mktemp -d "$parent/.${SKILL}.swap.XXXXXX") || exit 1
if ! cp -R "$next_tree" "$work/new"; then
  echo "refused: failed to stage update copy" >&2; exit 1
fi
if ! diff -r "$next_tree" "$work/new" >/dev/null; then
  echo "refused: staged update readback mismatch" >&2; exit 1
fi
if [ ! -d "$dest" ] || [ -L "$dest" ]; then
  echo "concurrent edit: not updated" >&2; exit 1
fi
dest_links=$(find "$dest" -type l) || { echo "refused: could not re-inspect destination" >&2; exit 1; }
if [ -n "$dest_links" ]; then
  echo "concurrent edit: symlink appeared; not updated" >&2; exit 1
fi
diff_rc=0
diff -r "$prev_tree" "$dest" >/dev/null || diff_rc=$?
if [ "$diff_rc" -ne 0 ]; then
  echo "concurrent edit: not updated" >&2; exit 1
fi
if ! mv "$dest" "$work/backup"; then
  echo "refused: could not move original to backup; not updated" >&2; exit 1
fi
if ! mv "$work/new" "$dest"; then
  if mv "$work/backup" "$dest"; then
    echo "update interrupted: restored original $SKILL" >&2
  else
    keep_work=1
    echo "update interrupted: restore failed; backup kept at $work/backup" >&2
  fi
  exit 1
fi
if ! diff -r "$next_tree" "$dest" >/dev/null; then
  rm -rf "$dest"
  if mv "$work/backup" "$dest"; then
    echo "readback mismatch: restored original $SKILL" >&2
  else
    keep_work=1
    echo "readback mismatch: restore failed; backup kept at $work/backup" >&2
  fi
  exit 1
fi
rm -rf "$work" || exit 1
work=""
echo "updated to $REV"
```

## Remove

```sh
: "${QA_SRC:?}" "${PROJECT:?}" "${PREV:?}"
SKILL=qa-sensei-verify
case "$SKILL" in
  qa-sensei-plan|qa-sensei-run|qa-sensei-verify) ;;
  *) echo "refused: unsupported SKILL" >&2; exit 1 ;;
esac
case "$QA_SRC" in
  ""|*[[:cntrl:]]*|..|../*|*/../*|*/..) echo "refused: unsafe QA_SRC" >&2; exit 1 ;;
esac
case "$PROJECT" in
  ""|*[[:cntrl:]]*|..|../*|*/../*|*/..) echo "refused: unsafe PROJECT" >&2; exit 1 ;;
esac
case "$PREV" in
  ""|-*|*[[:space:]]*|*..*) echo "refused: unsafe PREV" >&2; exit 1 ;;
esac
if [ ! -d "$QA_SRC" ] || [ -L "$QA_SRC" ]; then
  echo "refused: QA_SRC must be a real directory" >&2; exit 1
fi
if [ ! -d "$PROJECT" ] || [ -L "$PROJECT" ]; then
  echo "refused: PROJECT must be a real directory" >&2; exit 1
fi
agents="$PROJECT/.agents"
parent="$agents/skills"
dest="$parent/$SKILL"
if [ -L "$agents" ] || [ -L "$parent" ]; then
  echo "refused: symlinked parent directory" >&2; exit 1
fi
if [ ! -d "$dest" ] || [ -L "$dest" ]; then
  echo "refused: destination must be an existing real directory" >&2; exit 1
fi
dest_links=$(find "$dest" -type l) || { echo "refused: could not inspect destination" >&2; exit 1; }
if [ -n "$dest_links" ]; then
  echo "refused: destination contains symlinks" >&2; exit 1
fi
if ! git -C "$QA_SRC" rev-parse --verify "$PREV^{commit}" >/dev/null 2>&1; then
  echo "refused: PREV is not a valid commit" >&2; exit 1
fi
if ! git -C "$QA_SRC" cat-file -e "$PREV:.agents/skills/$SKILL/SKILL.md" 2>/dev/null; then
  echo "refused: missing .agents/skills/$SKILL/SKILL.md at $PREV" >&2; exit 1
fi
stage=$(mktemp -d "${TMPDIR:-/tmp}/qa-skill.XXXXXX") || exit 1
cleanup() {
  if [ -n "$stage" ] && [ -d "$stage" ]; then rm -rf "$stage"; fi
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
if ! git -C "$QA_SRC" archive --format=tar -o "$stage/prev.tar" "$PREV" -- ".agents/skills/$SKILL"; then
  echo "refused: git archive failed for $PREV" >&2; exit 1
fi
mkdir "$stage/prev" || exit 1
if ! tar -xf "$stage/prev.tar" -C "$stage/prev"; then
  echo "refused: tar extraction failed for $PREV" >&2; exit 1
fi
prev_tree="$stage/prev/.agents/skills/$SKILL"
if [ ! -d "$prev_tree" ] || [ -L "$prev_tree" ] || [ ! -f "$prev_tree/SKILL.md" ] || [ -L "$prev_tree/SKILL.md" ]; then
  echo "refused: staged PREV skill is incomplete or symlinked" >&2; exit 1
fi
prev_links=$(find "$prev_tree" -type l) || { echo "refused: could not inspect PREV archive" >&2; exit 1; }
if [ -n "$prev_links" ]; then
  echo "refused: PREV archive contains symlinks" >&2; exit 1
fi
diff_rc=0
diff -r "$prev_tree" "$dest" >/dev/null || diff_rc=$?
if [ "$diff_rc" -eq 1 ]; then
  echo "custom copy: kept" >&2; exit 1
elif [ "$diff_rc" -ne 0 ]; then
  echo "refused: diff failed comparing destination against $PREV" >&2; exit 1
fi
if [ ! -d "$dest" ] || [ -L "$dest" ]; then
  echo "concurrent edit: kept" >&2; exit 1
fi
diff_rc=0
diff -r "$prev_tree" "$dest" >/dev/null || diff_rc=$?
if [ "$diff_rc" -ne 0 ]; then
  echo "concurrent edit: kept" >&2; exit 1
fi
if ! rm -r "$dest"; then
  echo "refused: failed to remove $dest" >&2; exit 1
fi
if [ -e "$dest" ] || [ -L "$dest" ]; then
  echo "refused: $dest still exists after removal" >&2; exit 1
fi
echo "removed"
```

The temporary staging directories are cleaned up automatically on exit unless a failed update
cannot restore its backup (in which case the backup path is printed and preserved).
