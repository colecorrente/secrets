---
title: The local store
description: Where secrets are kept by default, how they expire, and managing them with secrets add, list and remove.
---

The local store is the default store: files on this computer that only your
user account can open, each usable for up to the time you chose. It is not a
vault: any command you approve, and an agent with its own shell, can read
every secret in it. Read
[what it protects, and what it does not](../what-it-protects.md#the-local-store-is-the-weaker-store)
before you put anything valuable in it; for credentials that would do real
harm if leaked, use [1Password](./1password.md).

## Where secrets are kept

One file per secret, readable and writable only by your user account, in a
private directory of `secrets`' own:

| System | Directory |
|---|---|
| Linux, normally | `secrets/store` in your runtime directory: `$XDG_RUNTIME_DIR`, or `/run/user/<uid>` |
| Linux without a runtime directory (some containers and minimal systems) | `~/.local/state/secrets/store` |
| macOS | `~/Library/Application Support/secrets/store` |

**On Linux a secret can be gone before its time.** The system usually clears
the runtime directory when you log out of your last session (an SSH session
counts) or restart, whatever lifetime you chose. In the other two
directories, secrets are kept until they expire. A `secrets` server that is still
running after a logout, in tmux for example, finds the local store unavailable,
and empty once you have logged in again.

**Do not count on a logout to delete one.** With another session still open,
with lingering turned on (`loginctl enable-linger`), or with
`XDG_RUNTIME_DIR` set to a directory of your own, the secret stays. To be
sure it is deleted, use
[`secrets remove`](#managing-the-local-store-from-a-terminal).

The location cannot be changed, but it follows `XDG_RUNTIME_DIR`, also on
macOS if you set it: a program started with a different value uses a
different store. Files are not encrypted.

## Expiry

**Every entry expires**: you choose 1 hour, 24 hours or 7 days when you save
it in the form (24 hours is preselected), or any lifetime from 1 minute to
7 days with `secrets add --ttl`. That is the longest it can be used: on Linux
the system may [delete it earlier](#where-secrets-are-kept), when you log out
or restart.

**When a local secret expires** it can no longer be used and disappears from
`secrets_list`. When it was saved, the agent was told until when it is kept
and that you would have to store it again after that. A run that names it
afterwards is refused; if it expires while the approval prompt is open, the
agent is told it has expired and to ask you to store it again. There is no
way to extend a secret's life without typing it again.

Its file is not deleted at that moment but at the next clean-up: when
`secrets mcp` starts, every 10 minutes while it runs, and whenever you run
`secrets add`, `list` or `remove`. The store holds at most 256 secrets.

## Managing the local store from a terminal

```sh
secrets add NAME [--field FIELD]... [--ttl 30m|8h|1d] [--multiline]
secrets list
secrets remove NAME
```

- **`secrets add NAME`** asks, for each field, whether it is secret (default
  yes), then for the value at a hidden prompt: nothing you type is shown, not
  even its length. Answer the first question before you paste the value: a `y` or
  `n` in what you paste would answer it. One field `value` unless you give `--field` (repeatable,
  e.g. `--field username --field password`). `--ttl` sets the lifetime, from
  `1m` to `7d` (default 24 hours, or `SECRETS_LOCAL_TTL_SECONDS`). If the
  name is already in the local store, it asks before replacing it (default
  No); if it is in 1Password, it refuses. It prints the name, the fields and
  until when it is kept:
  `Stored NPM_TOKEN (field value) in the local store until 2026-12-08 14:05 UTC (in 1 day). The system may delete it earlier, when you log out or restart.`
  The last sentence appears only where
  [that can happen](#where-secrets-are-kept).
- **`secrets add NAME --multiline`** takes values of several lines, such as
  a private key: paste it (or type it) at the prompt and finish with
  **Ctrl-D**. Nothing is shown while you do, not even the number of lines.
  See [Values of several lines](#values-of-several-lines).
- **`secrets list`** prints every secret of every enabled store (the local
  store, 1Password, or both), never a value:

  ```
  Stores: local store, 1Password (vault "Agents")
  NAME        STORE        EXPIRES                                    FIELDS
  GITHUB      1Password    never                                      value (secret)
  NPM_TOKEN   local store  2026-12-08 14:05 UTC (in 23 hours 59 min)  value (secret)
  STAGING_DB  local store  2026-12-07 15:05 UTC (in 1 hour)           password (secret), username
  ```

  If 1Password can't be read, it prints the local store's secrets, then why
  on a line of its own (on stderr), and exits with 1. The first line names
  the stores that were read.

- **`secrets remove NAME`** deletes a secret from the local store, after you
  confirm (default No). It never touches 1Password, and works while 1Password
  is locked.

Rules: values are only ever read at the hidden prompt, never from an
argument, the environment or a pipe, so `secrets add` and `secrets remove`
need a terminal and refuse otherwise. Wait for the prompt before you type:
`secrets add` never uses what you typed earlier as an answer, but what you
type in the first moments after starting it can still be shown by the
terminal, and an early `y` does answer `secrets remove`'s question. A value
cannot contain control characters (an arrow key, an escape sequence, or a
tab without `--multiline`). Without `--multiline`, if you paste something of
more than one line, `secrets add` stores nothing and tells you to use
`--multiline`. It notices the extra lines by their arriving within a
quarter of a second after the line break, so after pressing Enter, wait for
the next question before you type.

While an approved command runs, the store is in use: `secrets add`, `list` and
`remove` say that they wait for it, and go on when it has finished. Ctrl-C
stops the wait.

The commands read their settings from your terminal's environment, not from
your MCP client's configuration: give the terminal the same
`SECRETS_PROVIDERS` (and the same `XDG_RUNTIME_DIR`) as the client's
configuration, or you work on another store. `secrets add` and
`secrets remove` work only while the local store is enabled there;
`secrets list` works with whichever stores are.

Exit codes: 0 done, 1 refused or failed, 64 wrong arguments or no terminal,
78 a settings problem, 130 cancelled at a prompt.

## Values of several lines

A private key, a JSON key file or a certificate chain can be stored with
`secrets add NAME --multiline`, or pasted into the
[form](./intake-form.md#a-value-of-several-lines). Either way it is stored
with LF line endings and one line break at the end (OpenSSH refuses a key
file without one); nothing else is changed.

A command gets a value of several lines in its environment variable, line
breaks included. To hand a private key to `ssh-agent`, for example, approve
`sh -c 'printf "%s" "$DEPLOY_KEY" | ssh-add -'` with `DEPLOY_KEY` bound to
the secret (`ssh-add` also needs `SSH_AUTH_SOCK` in `SECRETS_PASS_ENV`).
Masking covers such a value line by line, but a line shorter than 16 bytes
printed on its own is not masked (the `-----END ... -----` line of a key is
long enough; a short line of a JSON file may not be).
