---

name: commit
description: Create git commits using Conventional Commits, ending in a Decisions section that records the choices behind each change. Use whenever you are about to run `git commit`, write a commit message, or split work into commits.
---

# Commit

Write every commit as a small, self-contained change with a
[Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) message.

## Before committing

1. Run `git status` and `git diff` to see exactly what changed.
2. **One logical change per commit.** If the diff mixes concerns (a feature
   plus an unrelated refactor, a fix plus formatting), split it: stage
   specific paths with `git add <path>...` and commit each piece separately.
   Each commit should build and pass tests on its own.
3. Review the staged diff with `git diff --staged`. Check for secrets, tokens,
   keys, private hostnames, debug leftovers and stray files. Never commit
   `.env` files or credentials.
4. Follow any repo-specific rules (AGENTS.md / CLAUDE.md), such as required
   trailers, scopes, or sign-off.

## Message format

```
<type>(<optional scope>)<optional !>: <description>

<body>

Decisions:
- <decision, why, and what it rules out>

<optional footer(s)>
```

### Types

| Type       | Use for                                                 |
| ---------- | ------------------------------------------------------- |
| `feat`     | A new user-facing feature                               |
| `fix`      | A bug fix                                               |
| `docs`     | Documentation only                                      |
| `style`    | Formatting, whitespace; no code meaning change          |
| `refactor` | Code change that neither fixes a bug nor adds a feature |
| `perf`     | Performance improvement                                 |
| `test`     | Adding or fixing tests                                  |
| `build`    | Build system, dependencies, packaging                   |
| `ci`       | CI configuration and scripts                            |
| `chore`    | Maintenance that doesn't touch src or tests             |
| `revert`   | Reverts a previous commit                               |

### Rules

- **Description:** imperative mood ("add", not "added"/"adds"), lowercase
  first letter, no trailing period, whole subject line ≤ 72 characters.
- **Scope:** optional; a short noun for the area touched, e.g. `feat(skills):`.
  Use scopes already present in `git log` when they fit.
- **Body:** separated by a blank line, wrapped at ~72 columns. Explain
  _what_ and _why_, not _how_. The diff shows how. Only trivial commits
  (a typo, formatting) may skip it.
- **Decisions:** always last before the footers; see below.
- **Breaking changes:** add `!` after the type/scope _and_ a
  `BREAKING CHANGE: <what breaks and how to migrate>` footer.
- **Footers:** `Refs: #123`, `Closes: #123`, `Co-Authored-By: ...`, one per
  line, after a blank line.

### The Decisions section

Every commit ends with a `Decisions:` section, after the body and before
any footers. It records the critical decisions behind the change, made by
you or by the person you're working with, so that anyone who later debugs
this code (a person or an agent, with only `git log` and no record of the
conversation) knows what was deliberate and why. Include:

- **Choices between alternatives:** what was picked, what was rejected, and
  why ("used the official installer, not Homebrew: brew built it from
  source").
- **Trade-offs and limits accepted on purpose:** what the change doesn't do
  or handle, and why that's acceptable for now.
- **Assumptions and verified facts** the code relies on, and how they were
  checked ("pinned 1.8.1: the latest was under two weeks old"; "checked
  against Ghostty's source: later config-file lines win").
- **Requirements from the user** that look arbitrary in the code, so nobody
  "fixes" them: say it was their call ("the user chose the account
  email, not the noreply address").

One bullet per decision, each with its reason. Leave out steps that follow
from the diff and choices with no real alternative. If a commit truly had
no decisions (a typo fix), write `- none`.

### Examples

```
feat(skills): link skills into ~/.claude/skills
```

```
fix: back up existing dotfiles instead of overwriting them

Running install on a machine with a hand-written ~/.zshrc silently
replaced it. Move the original to ~/.zshrc.cstack-backup-<timestamp>
before linking.

Decisions:
- Back up and replace rather than refuse to run: install has to work
  unattended on a fresh machine.
- Timestamped backup names, so a second run never overwrites the first
  backup.
- Only files cstack would replace are backed up; others are untouched.
```

```
refactor!: rename `cstack setup` to `cstack install`

Decisions:
- No `setup` alias: the user asked for a clean break while there are no
  other users.

BREAKING CHANGE: `cstack setup` no longer exists; use `cstack install`.
```

## Writing the commit

Pass multi-line messages with a heredoc so formatting survives:

```sh
git commit -F - <<'MSG'
feat(cli): add --dry-run flag

Print what install would change without touching the filesystem.

Decisions:
- Dry runs still read state (installed packages, existing files), so the
  preview matches what a real run would do.
MSG
```

Don't use `--no-verify` to skip hooks. If a hook fails, fix the cause.
Don't amend or force-push commits that have already been pushed unless asked.
