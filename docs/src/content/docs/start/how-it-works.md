---
title: How it works
description: The agent's tools, the two stores, and the approval prompt every command goes through.
---

The agent names a secret, you approve the exact command, and the value goes
only into that command's environment. The agent never sees a value.

## The agent's tools

`secrets mcp` gives the agent three tools:

| Tool | What it does |
|---|---|
| `secrets_list` | Names of your secrets, the store each is in, their field names, whether each field is sensitive, and when a local one expires. Never values. |
| `run` | Runs one command with the secrets you approve as environment variables. You see the exact command first and must approve it. Output comes back with each injected value, and its common encodings, replaced by `[secret:NAME]`. |
| `secret_request` | Asks you to type a new secret into a form. The value goes straight to the store you choose there; the agent learns only whether it was stored. |

A fourth tool, `secret_submit`, is how the in-chat form sends what you typed;
clients hide it from the agent, and it needs the form's one-time token. What
you type is encrypted before it leaves the form, so the chat app that passes
it on can't read it from its messages or logs. Only the reference of a
[1Password link](../guides/1password.md#linking-to-an-existing-item) is shown
to it, in the prompt that asks you to approve the link.

## Where secrets are kept

There are two stores. You enable them with `SECRETS_PROVIDERS`
([Configuration](../reference/configuration.md)); with no setting, only the local store
is on.

- **The local store** (the default). One file per secret, readable and
  writable only by your user account, in a private directory of `secrets`'
  own. Files are not encrypted. **Every entry expires**: you choose 1 hour,
  24 hours or 7 days when you save it. On Linux the system may delete it
  earlier, when you log out or restart. Details, including where the directory
  is, in [The local store](../guides/local-store.md).
- **1Password**, opt-in. One item per secret, in one vault you choose. Items
  do not expire. See [1Password](../guides/1password.md).

**You choose, not the agent.** The agent cannot pick the store or the
lifetime: the form shows the stores you enabled, with your default selected,
and you choose there. The form says what each choice means.

## Approving a command

Every `run` asks you first, through your MCP client's approval form. Nothing
is read from a store before you accept, and each call asks again (there is
no "always allow"). A request for `npm publish` with an npm token from the
local store:

````
Run this command with your secrets?
4 arguments, 1 secret. Approve only if you see "■ END OF REQUEST" below.

```
COMMAND (4 arguments)
 ▸ [0] "npm"
 ▸ [1] "publish"
 ▸ [2] "--access"
 ▸ [3] "public"
SECRETS (environment variable <- secret)
 ▸ NPM_TOKEN <- NPM from local store, expires 2026-12-08 14:05 UTC (in 23 h 59 min)
WORKING DIRECTORY
 ▸ "/home/me/src/my-lib"
TIMEOUT
 ▸ 120 seconds
■ END OF REQUEST
```

The command receives these secret values and could send them anywhere.
Like any program running as you, this command can read every secret in the local store, not only the ones listed under SECRETS.
The command runs without a shell, in a minimal environment: it gets the listed secrets and only these variables of the server's environment: PATH, HOME, USER, LOGNAME, SHELL, TMPDIR, TERM, TZ, LANG, LANGUAGE and the LC_ locale variables.
In quotes, \" is a quote, \\ a backslash, \n a newline, \r a carriage return, \t a tab, \s{N} N spaces in a row, and \u{...} any other character.

Approve only if you expect exactly this command.
To run it, tick "Run this command" and accept. Decline or cancel to refuse.
````

What to know:

- **Look for `■ END OF REQUEST`.** Some clients cut off a long form without
  saying so. If you do not see that line, you have not seen the whole
  request: decline it. The `■` is what counts: a command can contain similar
  words, but never that sign.
- **Each secret line names its store.** A local secret shows when it
  expires, in UTC, and how long it has left. A 1Password secret shows its
  vault: `GH_TOKEN <- GITHUB from 1Password "Agents"`.
- **The local-store sentence is on every prompt** while the local store is
  enabled, also for a command that gets no secret. It is true: see
  [What it protects](../what-it-protects.md#the-local-store-is-the-weaker-store).
- **No shell.** For pipes or `$VARIABLES` the agent must ask for
  `sh -c "..."`, and you see the whole script. Invisible or look-alike
  characters are shown as escapes. A request too long to show in full is
  refused: the agent can put a long script in a file you can read.
- **Read long lines to the end.** An argument, a working directory or a link's
  reference over 100 characters is named above the request, with its length.
  If your client cuts it off at the edge, so that you cannot see its closing
  quote, decline.
- **Minimal environment.** The command gets the listed secrets and the
  variables the prompt names, nothing else from your shell (not
  `GITHUB_TOKEN`, not `SSH_AUTH_SOCK`), and never an `OP_*` variable. To pass
  more, see `SECRETS_PASS_ENV` in [Configuration](../reference/configuration.md).
- **Only the listed secrets are masked.** Anything else the command prints
  reaches the agent, such as a new token it creates (`gh auth token`, a login
  response). See
  [What it does not protect against](../what-it-protects.md#what-it-does-not-protect-against).
- **No answer is no.** Declining, cancelling, closing the prompt or not
  answering within 10 minutes means the command does not run.
- **What you approved is what runs.** If a secret is replaced, or expires,
  while the prompt is open, the command does not run.
- **The working directory is shown as the agent wrote it.** If it is, or goes
  through, a symbolic link, the command runs where the link points.
- **Limits.** Output is capped at 16 KiB per stream. The command and the
  processes it started are killed after its timeout (120 seconds by default,
  at most 30 minutes).
- **One at a time.** A server shows one approval prompt at a time, and none
  while a command you approved is still running. One command runs at a time
  across all your `secrets` servers. Another request waits up to 60 seconds,
  then is refused.
