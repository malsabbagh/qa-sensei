# QA-Sensei agent skills

Three independent skill folders under [`.agents/skills/`](../.agents/skills) guide an agent
through jobs done with the installed `qa-sensei` CLI. Each folder is complete on its own: its
instructions, synthetic inputs and helpers need no other skill, Sensei product or source checkout.

## Jobs

| Skill | Job | Example prompt | Needs |
| --- | --- | --- | --- |
| [`qa-sensei-plan`](../.agents/skills/qa-sensei-plan/SKILL.md) | turn a requirement into checks; freeze and bind when approved; stop before execution | "How will we know the saved note survives a restart?" | `qa-sensei`, Git, Python |
| [`qa-sensei-run`](../.agents/skills/qa-sensei-run/SKILL.md) | execute a reviewed plan once; report; recover owned resources | "Run these approved checks against this exact build." | `qa-sensei`, the plan and its digest, profile prerequisites |
| [`qa-sensei-verify`](../.agents/skills/qa-sensei-verify/SKILL.md) | verify and gate transferred evidence offline, without executing anything | "Does this evidence prove the change passed, and what is still blocked?" | `qa-sensei`, the evidence and independently retained pins |

A workflow usually plans, runs, then verifies, but each job can start from its own inputs.
Requests for code review or implementation belong to none of them.

## Prerequisites

- `qa-sensei` installed from a reviewed revision in an environment you choose. The skills were
  written against `0.1.0a2`; each one checks `capabilities` before acting.
- Python 3.11 or newer. Git for v1 plans and candidates.
- The offline examples run on `darwin` and `linux` without network, Docker, a browser,
  credentials or provider calls. `container-service/1` (local Docker, `linux/amd64`) and
  `browser-journey/1` are explicit opt-ins described in the run skill.

A skill adds guidance only. Installing it grants no permission to execute, delete, approve, merge,
publish or deploy, and changes no settings.

## Install from a reviewed revision

Choose a reviewed commit (for example one merged to `main` with passing checks) and record its
full SHA with the copy, for instance in the commit message that adds it. Set `QA_SRC` to a
QA-Sensei Git checkout, `PROJECT` to your repository, `REV` to the SHA and `SKILL` to
`qa-sensei-plan`, `qa-sensei-run` or `qa-sensei-verify`. Repeat per skill you want.

```sh
: "${QA_SRC:?}" "${PROJECT:?}" "${REV:?}" "${SKILL:?}"
git -C "$QA_SRC" cat-file -e "$REV:.agents/skills/$SKILL/SKILL.md"
if [ -e "$PROJECT/.agents/skills/$SKILL" ]; then
  echo "exists: compare it before changing anything" >&2
else
  git -C "$QA_SRC" archive "$REV" ".agents/skills/$SKILL" | tar -x -C "$PROJECT"
  echo "installed $SKILL at $REV"
fi
```

## Detect custom copies and update

Set `PREV` to the SHA recorded for the installed copy. A copy that differs from that revision is
custom: keep it and merge upstream changes by hand.

```sh
: "${QA_SRC:?}" "${PROJECT:?}" "${PREV:?}" "${REV:?}" "${SKILL:?}"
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
: "${QA_SRC:?}" "${PROJECT:?}" "${PREV:?}" "${SKILL:?}"
pristine=$(mktemp -d "${TMPDIR:-/tmp}/qa-skill.XXXXXX")
git -C "$QA_SRC" archive "$PREV" ".agents/skills/$SKILL" | tar -x -C "$pristine"
if diff -r "$pristine/.agents/skills/$SKILL" "$PROJECT/.agents/skills/$SKILL"; then
  rm -r "$PROJECT/.agents/skills/$SKILL"
  echo "removed"
else
  echo "custom copy: kept" >&2
fi
```

Each folder's `references/install.md` carries the same steps for that skill alone.

## What is verified

`tests/test_skills.py` copies one folder at a time into an empty project with an empty `HOME`,
runs the documented commands against the installed wheel and checks exit codes, outputs, writes
and execution counts. CI runs it from the extracted source distribution. These command tests do
not show that an agent selects the right skill for a request; that is observed separately.
