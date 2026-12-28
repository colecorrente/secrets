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
| `secrets_list` | Names of your secrets, the store each is in, their field names, whether each field is sensitive, and when a local one expires. If a store can't be read, which one and why. Never values. |
| `run` | Runs one command with the secrets you approve as environment variables. You see the exact command first and must approve it. Output comes back with each injected value, and its common encodings, replaced by `[secret:NAME]`. |
| `secret_request` | Asks you to type a new secret into a form. The value goes straight to the store you choose there; the agent learns only whether it was stored. |

A fourth tool, `secret_submit`, is how the in-chat form sends what you typed.
Only clients that can show that form get it; they hide it from the agent, and it
needs the form's one-time token. What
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

With both enabled, a name can be in only one of them. So while 1Password is
locked, the agent can still list your local secrets, but no command can use a
secret and no new one can be stored
([what to do](../guides/1password.md#when-1password-is-locked)).

**You choose, not the agent.** The agent cannot pick the store or the
lifetime: the form shows the stores you enabled, with your default selected,
and you choose there. The form says what each choice means.

## Approving a command

Every `run` asks you first, through your MCP client's approval form. Nothing
is read from a store before you accept, and each call asks again (there is
no "always allow"). A request for `npm publish` with an npm token from the
local store:

````
■ RUN `"npm" "publish" "--access" "public"`
■ SECRETS `NPM_TOKEN <- NPM` from local store (23h 59m left)
■ IN `"/home/me/src/my-lib"` for up to 120 s           ■ END
````

That is the whole request. The text beside the box you tick explains it:

````
Decline unless you see ■ RUN and ■ END above. The command gets these secrets
and could send them anywhere. It can read every secret in the local store,
listed or not. No shell, and only basic variables such as PATH and HOME. Only
if you expect exactly this, tick "Run this command" and accept.
````

If the parts need more than 4 lines, some share a line: each still starts with
`■`, and a line that starts with `▸` goes on from the one above.

A request that does not fit in 4 short lines even so looks different. It starts
with what is asked, how much the request holds, and what to do if you cannot
see all of it. Then comes the request, one argument per line, between the lines
`■ START OF REQUEST` and `■ END OF REQUEST`. The text beside the box repeats
the request if it fits there, and says so if it does not.

What to know:

- **Claude Code may ask first, and that is another question.** Depending on its
  permission mode, it asks whether the agent may use the tool `run` at all.
  "Don't ask again" there turns off only that question: `secrets` still asks
  before every command. Decide by the prompt of `secrets`. Only that one shows
  the command exactly as it will run, with its secrets, folder and timeout.
- **Look for both ends of the request.** Clients cut off long texts, some
  without saying so. In a short request the ends are `■ RUN` and `■ END`, in a
  long one the lines `■ START OF REQUEST` and `■ END OF REQUEST`. If you do not
  see both, you have not seen the whole request: decline it. The `■` is what
  counts: a command can contain similar words, but never that sign.
- **In Claude Code, ctrl+o shows a long command, and only the command.** Its
  approval dialog shows a short request in full, but of a long one often only
  the first lines, and no key scrolls it. ctrl+o leaves the dialog for the
  transcript, which shows the command and the names of the secrets as the agent
  sent them; ctrl+o again returns. The prompt offers the key only when that is
  enough. It does not when a secret is a link, when variables are passed
  through, or when the request holds a character shown as `\u{...}` (an
  invisible or look-alike one, but also a backtick) or more than 16 spaces in a
  row: the transcript does not show these, or not clearly. Then decline and ask
  the agent for a shorter request. The transcript also does not show which store
  a secret comes from, when it expires, or a working directory or timeout the
  agent left out. If the agent made several calls at once, it lists them all and
  does not say which one the open dialog belongs to: if you are not sure,
  decline.
- **Each secret names its store.** A local secret shows how long it has left,
  in a long request also when it expires, in UTC. A 1Password secret shows
  its vault: `GH_TOKEN <- GITHUB` from 1Password `"Agents"`.
- **The local-store sentence is in every prompt** while the local store is
  enabled, also for a command that gets no secret. It is true: see
  [What it protects](../what-it-protects.md#the-local-store-is-the-weaker-store).
  In a long prompt it comes after the request, where your client may cut it
  off.
- **No shell.** For pipes or `$VARIABLES` the agent must ask for
  `sh -c "..."`, and the request holds the whole script. Invisible or
  look-alike characters are shown as escapes: `\n` is a line break, `\s{4}`
  stands for 4 spaces. A request too long to show in full is refused: the agent
  can put a long script in a file you can read.
- **Read long lines to the end.** In a long prompt, an argument, a working
  directory or a link's reference over 100 characters is named above the
  request, with its length. If your client cuts it off at the edge, so that
  you cannot see its closing quote, decline.
- **Minimal environment.** The command gets the listed secrets and a few basic
  variables: `PATH`, `HOME`, `USER`, `LOGNAME`, `SHELL`, `TMPDIR`, `TERM`,
  `TZ`, `LANG`, `LANGUAGE`, `LC_*`. It gets nothing else from your shell (not
  `GITHUB_TOKEN`, not `SSH_AUTH_SOCK`), and never an `OP_*` variable. To pass
  more, see `SECRETS_PASS_ENV` in [Configuration](../reference/configuration.md):
  the prompt names those at `PASSED THROUGH`.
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
  at most 30 minutes), or when your client stops waiting for it
  ([clients with a time limit](../reference/troubleshooting.md#running-commands)).
  What a command leaves running in the background is stopped when it ends, and the
  agent is told so: a server it starts lives only as long as that one command.
- **One at a time.** A server shows one approval prompt at a time, and none
  while a command you approved is still running. One command runs at a time
  across all your `secrets` servers. Another request waits up to 45 seconds,
  then is refused. If your client uses MCP 2026-07-28, the request that has
  waited takes the place of a prompt you have not answered instead, once that
  has been open for 30 seconds. An answer to the old prompt then does nothing.
