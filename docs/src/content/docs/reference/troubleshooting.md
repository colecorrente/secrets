---
title: Troubleshooting
description: What to do when secrets does not connect, and what its messages mean.
---

Messages are quoted as `secrets` prints them; `...` stands for a part that
varies or is left out. Settings are in [Configuration](./configuration.md). If
something is not here, or this page does not help,
[report it](https://github.com/colecorrente/secrets/issues/new?template=bug_report.yml).

## "Failed to connect"

Claude Code says this in `claude mcp list` when the server did not start, and
`/mcp` marks it as failed. Neither shows the reason that `secrets` gave. To
see it, start the server yourself, in a terminal, with the same variables as
in your client's configuration (in Claude Code, `claude mcp get secrets` lists
their names):

```sh
SECRETS_PROVIDERS=local secrets mcp     # your variables, or none
```

Leave out `OP_SERVICE_ACCOUNT_TOKEN`: `secrets` starts without it, and a token
typed here stays in your shell's history.

- **It prints a line and ends.** The line is the reason: look for it on this
  page.
- **It prints `starting MCP server on stdio` and waits.** Then it works: end it
  with Ctrl-C. Your client must be starting it in another way: with other
  variables, or without finding it (next point).
- **"command not found"**, or in Claude Code `Executable not found in $PATH`.
  See [If the command is not found](../start/getting-started.md#if-the-command-is-not-found).
  Clients started from the desktop often have a shorter `PATH` than your
  terminal: give them the full path.

After a change, restart the client.

## Settings

**`secrets keeps secrets in a local store by default, and this
environment is set up for 1Password; set SECRETS_PROVIDERS to choose:
onepassword, local, or local,onepassword`** (exit code 78). See
[1Password variables without a store choice](../guides/1password.md#1password-variables-without-a-store-choice).
`secrets add`, `list` and `remove` say the same when any `OP_*` variable
(`OP_SERVICE_ACCOUNT_TOKEN`, `OP_ACCOUNT`, ...) is set in your terminal: set
`SECRETS_PROVIDERS` there to the value your MCP client uses.

**`SECRETS_PROVIDERS: entry N is not a store`**, **`... is empty`**,
**`... repeats an earlier entry`** or **`SECRETS_DEFAULT_PROVIDER must name
one of the stores enabled in SECRETS_PROVIDERS`** (exit code 78). Use
`local`, `onepassword` or `local,onepassword`, in lowercase.

**`SECRETS_VAULT is set but 1Password is not enabled; add onepassword to
SECRETS_PROVIDERS or unset SECRETS_VAULT`** (or the same for
`SECRETS_LINK_VAULTS`; exit code 78). These settings only mean something for
1Password.

**`1Password Connect is not supported: a Connect server cannot list or store
items; unset OP_CONNECT_HOST and OP_CONNECT_TOKEN and use a service account or
the desktop app`** (exit code 78). `op` uses a Connect server whenever these
variables are set. Leave them out of the server's environment, or
set them to nothing there, and sign in
[another way](../guides/1password.md#set-it-up).

**`secrets: the local store is not enabled (SECRETS_PROVIDERS does not
include local); secrets add and remove work only while it is`** (exit
code 78). The terminal's `SECRETS_PROVIDERS` leaves out `local`.
`secrets list` still works.

**`a SECRETS_ variable in the environment has a value of the wrong type`**
(exit code 78). One of the number settings
([Configuration](./configuration.md)) is not a whole number.

**`SECRETS_PASS_ENV: ...` or `SECRETS_PASS_ENV may list at most 32 names`
(exit code 78).** List at most 32 variable names (letters, digits, `_`, not
starting with a digit), comma-separated, without values or `OP_*` names.

**`SECRETS_LINK_VAULTS: entry N ...` or `SECRETS_LINK_VAULTS may list at
most 16 vaults` (exit code 78).** List at most 16 vault names, comma-separated
and each once. A name may hold letters, digits, spaces, `_`, `.` and `-`, and
may not start with `-` or a space or hold two spaces in a row (a vault named
otherwise cannot be linked to). Leave out the vault in `SECRETS_VAULT`: entry N `is the configured vault
(SECRETS_VAULT), which links may never point into`.

## `secrets add`, `list` and `remove`

**`secrets: this command reads its answers only from a terminal: stdin and
stdout must both be a terminal ...`** (exit code 64). You piped a value into
`secrets add`, or ran it where there is no terminal. Run it in a terminal and
type the value at the prompt. A value given as an argument is refused too
(exit code 64) and never printed back.

**`The value contained a control character (an arrow key, a tab, an escape
sequence)`** at the hidden prompt. What you typed was discarded; type it
again without arrow keys (or tabs, without `--multiline`). With
`--multiline` this shows when you press Ctrl-D.

**`secrets: the value had more than one line, so nothing was stored; to
store a value of several lines use: secrets add NAME --multiline`** (exit
code 1). You pasted text with a line break in it, or typed something right
after pressing Enter. Nothing was stored or changed, and the rest of what
you pasted was discarded, not passed to your shell. Run it again with
`--multiline` and finish the value with Ctrl-D.

## The local store

**`Secret NAME has expired; ask the user to store it again`**, or **`Secret
NAME was not found (see secrets_list)`** for a local secret you stored
earlier. Its lifetime ended, or the system cleared the local store's directory
(on Linux it may do that when you log out or restart). Store it again.

**``Secret NAME in the local store cannot be used: its file is damaged or has
the wrong owner or permissions; remove it with `secrets remove NAME` ``**. In
`secrets list` it shows as `unusable`. The file failed a check (for example
its permissions are not 0600, or it was edited). `secrets` never repairs it:
remove it with `secrets remove NAME` and store it again, or replace it
through the form. If its permissions let other users read it, treat the
value as exposed.

**`Secret NAME is ambiguous: local store and 1Password each hold a secret of
that name (letter case ignored), so neither is used`**. In `secrets list` the
name is marked `[more than one secret has this name: ...]`. Remove one copy:
the local one with `secrets remove NAME`, the 1Password one in 1Password.

**`The local store could not be read: ... Until it can be, no secret is used or
stored, since the local store may hold one of the same name. Fix that, or leave
local out of SECRETS_PROVIDERS and restart the server`**. You have both stores
enabled, and the local one failed while the server was running. The middle part
says why; the messages below explain it. Your 1Password secrets are listed but
cannot be used until it is fixed.

**`Local store unavailable (store-unavailable): the local store's directory
is missing or not private to you`**. `secrets mcp` then does not start
(exit code 78); `secrets add`, `list` and `remove` exit with 1. The store's
directory ([Where secrets are kept](../guides/local-store.md#where-secrets-are-kept)) or the
directory around it is not a real directory owned by you with mode 0700 (a
symbolic link, or readable by others). `secrets` never repairs it, because a loose directory
may already have been read. Do not delete it before you have looked at it
with `ls -ld`: every secret in it would be gone.

- If only its permissions are too open, `chmod 700` on it brings your secrets
  back. If other people use this computer, treat them as exposed and replace
  them.
- If it is a symbolic link or belongs to someone else, move it out of the
  way. `secrets` then makes a new, empty store.
- If a server that was running already says this after you logged out (Linux),
  the system has removed the directory and the secrets in it. Log in again and
  store them again.

**`... (store-unavailable): the local store could not open or create its
directory or a file in it; the secrets in it are left as they are`**. Nothing
is wrong with your secrets, so do not delete anything. The directory, or the
one around it, does not let you in or cannot be written to (`chmod 700`
helps), the disk is full, or your computer has too many files open. Fix that
and try again.

**`... (store-unavailable): the local store's directory holds too many
files`**. Something other than `secrets` filled it. Deleting the directory
helps, but it deletes every secret in it too, so you have to store them again.

**`Local store unavailable (store-full): the local store already holds its
maximum number of secrets`**. The limit is 256 secrets. Remove some with
`secrets remove`.

**`Local store unavailable (store-failed): the local store could not write
the change; nothing was changed`**. The disk may be full or read-only, or you
may not write to the store's directory.

**`... (store-failed): the local store wrote the change but could not
confirm that it is saved to disk; a crash now could undo it`** (or, for a
removal, **`... removed the secret but could not confirm that the removal
is saved to disk; a crash now could bring it back`**). The change was made;
the disk did not confirm it. Check the disk, then run `secrets list` to see
the current state.

**A secret I added with `secrets add` is not listed for the agent.** The
terminal and the MCP client must agree on two things: `SECRETS_PROVIDERS`
(the commands read it from the terminal) and `XDG_RUNTIME_DIR` (the store is
found through it). If your client starts the server with a different
`XDG_RUNTIME_DIR` (or none) than your terminal has, they use different
directories. Run `secrets list` with the client's settings, or add the
secret through the form instead.

## The form

**The link to the form does not open.** It is a page on `127.0.0.1`, so it
opens only in a browser on the computer where `secrets` runs. If that is
another one than your browser's (SSH, a container, some WSL setups), run
`secrets add NAME` in a terminal there, as the prompt with the link says, and
tell the agent when it is stored. With only 1Password enabled, create the item
in 1Password. If the browser is on the same computer, the form has expired (it
is valid for 10 minutes) or was already used: ask the agent for a new one.

**`This MCP client can show neither an in-chat form (MCP Apps) nor a link to a
local form (URL elicitation), so the secret cannot be entered through it`**.
Nothing was stored. Run `secrets add NAME` in a terminal instead (or, with
only 1Password enabled, create the item there). See
[Which clients work](../start/clients.md).

**`Too many secret requests are waiting for the user (at most 8)`**. The agent
asked for many secrets and the forms were not filled in. Finish or decline one,
or wait: each ends by itself within 10 minutes.

**This chat app can't encrypt what you type**. The form encrypts the values
you type so that the chat app can't read them from its messages or logs, and
this chat app shows it in a way that gives it no encryption (outside a secure
context) or passed on no usable key. So the form asks for nothing. Store the
secret the way it says: with `secrets add NAME` in a terminal, or in
1Password if that is your only store.

## Starting the server

**`refusing to start: process hardening failed` (exit code 78).** `secrets`
could not make its memory unreadable to other processes (some containers and
sandboxes block this), and will not run without it. Please
[report it](https://github.com/colecorrente/secrets/issues/new?template=bug_report.yml).

**`refusing to start: BUN_OPTIONS is set`** (or `BUN_INSPECT*`, `BUN_JSC_*`,
`BUN_RUNTIME_TRANSPILER_CACHE_PATH`, `NODE_PATH`; several as `... are set`).
They can load code into `secrets`. Unset them, or clear them in the client's
server configuration: `"env": { "NODE_PATH": "" }`.

**`refusing to start: no private per-user directory for the provider lock`.**
`secrets` needs `$XDG_RUNTIME_DIR` or `/run/user/<uid>` owned by you with mode
0700, or must be able to create `~/.local/state/secrets` (macOS:
`~/Library/Application Support/secrets`). The local store lives there too.

**`refusing to start: too many open files to open the provider lock`.** Close
some programs, or raise the limit (`ulimit -n`), and start it again.

**`Another secrets process of this user ... is still running a command or using
a store`.** All your `secrets` servers, and the `secrets add`, `list` and
`remove` commands, take turns. Wait for the other command, or restart that
session's server if it is stuck. `This secrets server is still running a command
or using a store` means the same for this chat's own server: wait for its
command to finish.

**`another secrets process is running a command or using a store; waiting for
it to finish (Ctrl-C to stop waiting)`.** `secrets add`, `list` or `remove` waits
for its turn, for example while a command you approved runs. It goes on by
itself, or gives up with the message above.

**`The private directory in which the secrets processes of this user take turns
is gone or cannot be used`**. On Linux the system removes your runtime directory
(`/run/user/<uid>`) when you log out, and this server is still running, in tmux
for example. Nothing was started. Log in again and try again, or restart the
server.

**`The command was stopped before its end: the directory in which the secrets
processes of this user take turns was replaced meanwhile`**. You logged out and in
again while the command ran, and another `secrets` server has started work
since. Two of them must not work at the same time, so the older one stopped.
Check what the command had done before you let it run again. `The call to the
store was stopped before its end` means the same for reading or saving a secret:
look with `secrets list` whether it is there.

**``--completions cannot be used with `secrets mcp` ``** (exit code 64). That
option prints to stdout, which carries the MCP connection. Leave out `mcp`.

## Running commands

**`This MCP client cannot show approval prompts (form elicitation)`.** Without
form elicitation no command can be approved. See
[Which clients work](../start/clients.md).

**`The server's working directory, which is the default, does not exist any more
or cannot be accessed`.** The folder in which your client started `secrets` was
deleted, for example a Git worktree. The agent can go on by naming another folder
(`cwd`). To get a default again, restart the client in a folder that exists.

**`Declined, by the user or by the client without asking them`**, or **`The
approval prompt was dismissed, by the user or by the client without asking
them`**, and you saw no prompt. Your MCP client answered for you, and `secrets`
cannot tell its answer from yours. Clients do that when they run with nobody
watching (a headless or scripted mode), when a hook or a setting answers
prompts, or when they cannot show this kind of prompt. Nothing was run. Use
the client interactively, and check its hooks and settings for one that
answers elicitations. For the form (`The form for the secret NAME was
declined, ...`) and for replacing a secret it is the same; there you can run
`secrets add NAME` in a terminal instead, for the local store.

**`Another approval is waiting for the user's answer, or a command is still
running in this server`.** `secrets` shows one approval prompt at a time, and
none while a command you approved is running. The request waited for up to 40
seconds and you were not asked. Answer the open prompt or let the command
finish, then have the agent try again.

**`Processes left behind by an earlier command could not be stopped, so the
user was not asked. Restart the secrets server`.** Something that an approved
command started is still running and could answer a prompt in your place. Nothing
was run. Restart the client, or in Claude Code reconnect the server in `/mcp`.

**The client says that the request timed out, and the command did not finish.**
Some MCP clients stop waiting for a tool after a time of their own, often 60
seconds, whatever timeout the prompt showed. `secrets` then stops the command
and everything it started. What the command had done by then stays done, and the
agent gets no output. The time you take to answer the prompt can count too.
Raise the client's timeout for tools if it has such a setting, or have the agent
split the work into shorter commands.

**`The question this call answers is no longer open: it was answered already,
its time ran out, another request took its place, or the server was
restarted`.** Your answer came too late, or your client sent it twice. It was
ignored. If you stored a secret in a form, look with `secrets list` first: it
may be there. Otherwise have the agent ask again. "Another request took its
place" happens to a prompt that was open for 30 seconds or more while another
request waited for 35
([one at a time](../start/how-it-works.md#approving-a-command)).

**`The answer came with another tool or other arguments than the call the user
was asked about`.** Your client sent your answer with a different request than
the one you saw. The answer was ignored and the request you saw was stopped:
no command was run. This should not happen, so please
[report it](https://github.com/colecorrente/secrets/issues/new?template=bug_report.yml)
with the name and version of the client.

**`Too many questions are waiting for the user's answer in this server (at
most 16), so the user was not asked`.** Your client opened forms or prompts
and did not come back for the results. They end by themselves within 10
minutes, or when you restart the server.

**`an environment variable name starts with ..., and all such names are
refused, harmless ones too`**, or the same with **`ends with`.** Programs read
many names such as `GIT_SSH_COMMAND` or `LD_PRELOAD` as a path, an option or
code, and a secret must not end up there. `secrets` refuses whole families of
them, so some harmless names too. The agent can try another name, as the
message says. Only the variable is meant; the secret keeps its name.

**`the request is too large to show the user in full`.** The approval prompt
always holds the whole request, and is at most 3,900 characters long: the
command as shown, with its escapes, the secrets, the working directory and the
explanations. The agent can put a long script in a file you can read and run
that file, or pass fewer secrets at once.

**I cannot see the whole request before I approve.** Your client cuts off long
prompts. Decline, and ask the agent for a shorter command, or to put a script
in a file you can read and run that file. In Claude Code, when the prompt says
so, you can read the command first: ctrl+o shows it, and ctrl+o again returns
to the dialog. It shows the command only, and when the agent made several calls
at once, all of them
([details](../start/how-it-works.md#approving-a-command)).

**`cannot create /dev/stderr: No such device or address`** (or `/dev/stdout`,
`/dev/fd/1`, from any program). On Linux an approved command can write to its
output but not open it by that name. Use `>&2` instead of `> /dev/stderr`, and
leave out `> /dev/stdout`. Where a program wants a file name, use `-` if it
accepts that (`curl -o -`), or let it print to its output without one.

**My command cannot find a program, profile or socket it finds in my
terminal.** Approved commands get a minimal environment. Fix `PATH` in the
client's configuration for the server; add other names to `SECRETS_PASS_ENV`
(`-e SECRETS_PASS_ENV=AWS_PROFILE,KUBECONTEXT`). If the variable is a
credential, store it as a secret instead, so it is masked. With
`SSH_AUTH_SOCK`, every approved command can sign with your SSH keys.

**`... is a sensitive value shorter than 8 characters; it cannot be masked`.**
Store the field as not secret if it is not secret (a username), or use a
longer value.

## 1Password

**`1Password could not be read: ... Until it can be, no secret is used or
stored, since 1Password may hold one of the same name. Fix that, or leave
onepassword out of SECRETS_PROVIDERS and restart the server`**. You have both
stores enabled, and 1Password did not answer. The middle part is one of the
messages below. Nothing was run or stored, also when the secret is in the local
store: see
[When 1Password is locked](../guides/1password.md#when-1password-is-locked).

With 1Password as the only store, and in the lists, the messages follow
`1Password unavailable (...):`. To see what `op` says, run `op vault list`
(which prints names only) in a terminal that has the `OP_*` variables of the
server.

**`the 1Password CLI (op) was not found on PATH; install it, or add its
directory to PATH`.** Set `PATH` in the client's configuration for the server:
clients started from a desktop launcher often have a shorter one than your
terminal.

**`the 1Password CLI (op) on PATH is older than 2.33.0 or does not say its
version; install 2.33.0 or newer`.**
[Update the CLI](https://developer.1password.com/docs/cli/get-started/) and
check with `op --version`. If your terminal shows a newer one, the server's
`PATH` finds another `op` first.

**`the 1Password CLI (op) has no account or is not signed in; turn on the CLI
integration in the 1Password app (Settings, Developer), or set
OP_SERVICE_ACCOUNT_TOKEN`.** The switch is called "Integrate with 1Password
CLI". The token goes into the server's environment
([Set it up](../guides/1password.md#set-it-up)).

**`the 1Password CLI (op) cannot reach the 1Password app; start and unlock the
app, and turn on its CLI integration (Settings, Developer)`.** The app must run
on the same computer and as the same user as your MCP client.

**`the request was not approved in the 1Password app; try again and approve it
there`.** 1Password asks for its own approval, besides the one of `secrets`.

**`OP_SERVICE_ACCOUNT_TOKEN is not a service account token; copy the whole token
again, or create a new one`.** The token starts with `ops_`, and is long: check
that nothing was cut off, and that there are no quotes in the value.

**`the 1Password CLI (op) did not answer in time; 1Password may be locked or
waiting for your approval; unlock the app, or approve there, and try again`.**
`secrets` waits 45 seconds at most. The app may show its request behind other
windows.

**`1Password did not confirm in time that the secret was stored; look in 1Password before you try again`.**
`op` was given the secret and then took too long or was stopped, so the item
may be there or not. The form says that secrets "didn't confirm" it. Look for
the item in 1Password. If it is not there, try again; if this happens every
time, check that `cat` is in the server's `PATH`.

**`the 1Password CLI (op) cannot reach exactly one vault with the name or ID in
SECRETS_VAULT (Agents if it is not set); create it, give the service account
access to it, or set SECRETS_VAULT to the vault's ID`.** The ID, in
`op vault list`, helps when two vaults have one name.

**`the 1Password CLI (op) listed another vault than the one it was asked for; in
SECRETS_VAULT and SECRETS_LINK_VAULTS, write each vault's name as 1Password
shows it`.** Nothing was used from that vault.

**`the 1Password CLI (op) printed something that secrets cannot read; update it
and try again`** or **`the 1Password CLI (op) printed more than secrets
reads`.** If it stays, please
[report it](https://github.com/colecorrente/secrets/issues/new?template=bug_report.yml)
with the output of `op --version`.

**``the 1Password CLI (op) failed with exit code 1; to see why, run
`op vault list` in a terminal that has the server's OP_ variables``** (the
number varies) or **`the 1Password CLI (op) could
not be run`.** Anything else, such as no connection to 1Password or a service
account that was deleted. `secrets` never shows what `op` printed, since it can
hold values.

**`Secret NAME changed after you approved`.** The item, or what a field of it
links to, was changed in 1Password while the prompt was open. Nothing was run;
ask the agent to try again, and look at the new prompt.
[More](../guides/1password.md#a-secret-that-changed-after-you-approved)

**`Secret NAME is ambiguous: 1Password holds more than one secret of that name, so none is used`.**
Two items in the vault have this title. Rename or delete one in 1Password.

**`Secret NAME is ambiguous: more than one item (or field) matches it`.** Two
fields of the item have this label. Rename or delete one in 1Password.

**`Secret NAME field FIELD is a link that cannot be used: its stored
reference is not valid or its vault is not allowed`.** The link points into
a vault `SECRETS_LINK_VAULTS` does not list, or its stored reference is
damaged (for example cut short, or edited in 1Password). Add the vault to the
setting, or store the secret again.

**A 1Password secret is missing from `secrets_list`.** Check that
`SECRETS_PROVIDERS` includes `onepassword`, that the item is in the
configured vault, and that its title is a valid name.
