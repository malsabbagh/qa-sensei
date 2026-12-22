# Contributing

Keep changes small and link them to a tracked acceptance criterion. Record the
exact source commit and commands used for validation. Update PROGRESS.md when a
milestone changes and ROADMAP.md when scope changes. Implemented, locally tested,
hosted-qualified and released are distinct states.

Open an implementation issue before overlapping changes to a shared runtime seam.
Use draft pull requests for work in progress. Do not imply that a passing command
proves acceptance unless the explicit gate and required evidence pass.

Never commit credentials, account configuration, raw provider captures, private
workflow databases, real user fixtures, private repository source or private chat
links. Share sanitized examples and bounded summaries. Before publication, review
the complete tracked tree, history and source distribution, not only the diff.

## Local validation

Run `python3 -m unittest discover -s . -p test_qasensei.py -v`.
Run `python3 -m build --no-isolation --sdist --wheel` and inspect both archives.
Install the wheel in a fresh environment and smoke-test its documented CLI.

## Reviewing changes to main

Every ready pull request needs green required CI and a fresh, native
`reviewsensei[bot]` approval on its exact head. A pull request authored by
anyone other than `@malsabbagh` (including a bot or co-authored commit) also
needs a separate, fresh approval from `@malsabbagh`. Use the PR author, not
the branch owner, commit author, or person clicking Merge.

From a **trusted** checkout, read GitHub's current PR metadata without
checking out or executing the PR:

```sh
python3 -I tools/verify_merge_approvals.py --repo malsabbagh/qa-sensei --pr NUMBER --head FULL_HEAD_SHA
```

A nonzero exit means hold. A zero exit records the exact approval IDs and
the ReviewSensei App check, **not** CI status or permission to merge.
CODEOWNERS requests Mo's review; it does not itself implement the conditional
exception. A green Apps check is not a native approval. The preflight does
not publish a required check and is not a replacement for branch protection.
If the live gate cannot distinguish the reviewers or validate the current
head, leave the PR unmerged. Do not count skipped jobs, lower the existing
review threshold, or enable a bypass to bootstrap this policy.

## License

Contributions are distributed under this repository's MIT license.
