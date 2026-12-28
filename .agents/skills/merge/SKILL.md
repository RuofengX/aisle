---
name: merge
description: >-
  Land explicitly requested changes in the aisle repository by committing,
  verifying, and pushing them to GitHub's main branch. Use only when the user
  has requested merging, such as through Merge Change or /merge; never use for
  review, preparation, passing checks, or skill installation alone.
disable-model-invocation: true
metadata:
  delta-action: land
---

# Merge aisle changes

Land the requested change on `main` in `RuofengX/aisle`. The current repository
practice is a direct, non-forced push to `origin/main`, without a pull request.
The repository currently contains documentation only and defines no build,
test, or CI commands. These are observed settings, not permanent rules: verify
the destination and applicable checks on every run.

An explicit merge request has already authorized this workflow. A `/merge`
invocation is such a request. Proceed without asking again whether to merge or
claiming to wait for an explicit merge request. Stop only for a genuine blocker
or unresolved scope, and then state clearly that the changes have not merged.

## 1. Inspect and scope the change

Run from the aisle worktree:

```sh
git rev-parse --show-toplevel
git remote -v
git status --short --branch
git diff
git diff --cached
git ls-files --others --exclude-standard
```

Confirm that `origin` is the GitHub repository `RuofengX/aisle`; do not publish
to the Delta-managed `local` remote. Review tracked, staged, and untracked
changes. Identify exactly which paths and any existing local commits belong to
the requested change. Preserve unrelated work and never discard, overwrite, or
include it in the merge commit. If ownership or scope is ambiguous, stop and
ask a focused question.

Fetch the current destination and inspect work that is not yet published:

```sh
git fetch origin main
git log --oneline origin/main..HEAD
git diff origin/main...HEAD
```

If intended changes are uncommitted, stage only their explicit paths and create
a non-interactive commit with a concise subject describing the actual change:

```sh
git add -- <intended-path>...
GIT_EDITOR=true git commit -m "<concise-subject>"
```

Do not use broad staging when unrelated files are present. Review the staged
diff before committing. If there are no intended changes or unpublished
commits, report that there is nothing to merge rather than claiming success.

## 2. Verify the destination and the exact change

Confirm that the repository still uses `main`, that the authenticated user can
push, and that direct pushes remain allowed:

```sh
gh repo view RuofengX/aisle --json defaultBranchRef,viewerPermission
gh api repos/RuofengX/aisle/branches/main --jq '{name: .name, protected: .protected}'
gh api repos/RuofengX/aisle/rules/branches/main
gh api repos/RuofengX/aisle/actions/workflows --jq '.total_count'
```

At setup, `main` is the default branch, it is unprotected, its repository rules
list is empty, and there are no Actions workflows. If branch protection,
repository rules, required reviews, or a pull-request requirement now blocks
direct publication, stop and report the blocker; do not bypass it or silently
switch to another merge process.

Every required check must be verified as passed for the exact `HEAD` being
landed. Pending, failing, missing, or unverifiable required checks are blockers,
not success. Starting a check or observing an earlier commit pass is
insufficient.

Run local validation proportionate to the final diff:

```sh
git diff --check origin/main...HEAD
```

For documentation-only changes, review the final content and this whitespace
check; there are currently no repository-defined build or test commands to
run. If code, manifests, test configuration, or CI workflows have since been
added, inspect their current definitions and run the applicable checks they
define. Do not invent commands from stale documentation. Any failure must be
fixed and the affected checks rerun before publication.

## 3. Integrate remote updates and resolve conflicts

Rebase only the unpublished local commits onto the fetched destination, without
opening an editor:

```sh
GIT_EDITOR=true git rebase origin/main
```

Automatically resolve conflicts when the intended result is clear. Preserve
both the requested change and unrelated remote work, make the smallest coherent
edits, stage only resolved files, and continue non-interactively:

```sh
GIT_EDITOR=true git rebase --continue
```

After any conflict resolution, review the resulting diff and rerun all
applicable checks against the new `HEAD`. If intent is ambiguous, unrelated
work would be overwritten, or resolution cannot be verified safely, abort with
`git rebase --abort`, report the conflict, and wait for the user's decision.

## 4. Publish and confirm

Push without force:

```sh
git push origin HEAD:main
```

If the push is rejected because `main` advanced, do not force-push. Fetch and
rebase again, repeat verification, and retry only when safe.

Confirm the destination after publication:

```sh
git fetch origin main
git rev-parse HEAD
git rev-parse origin/main
```

Report success only when the two revisions match and all required checks for
that revision have passed. Include the landed commit and note any unrelated
local changes intentionally left untouched. If publication or verification
fails, state clearly that the changes have not merged and explain what remains.
