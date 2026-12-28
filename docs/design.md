# Design

How `secrets` works, end to end, and why it is built the way it is. This is
the reference for finding a behaviour in the code and predicting what happens
for a given request.

It complements the other documents and does not repeat them:

- [`README.md`](../README.md) and the documentation site's pages in
  [`docs/src/content/docs/`](src/content/docs/index.md): install,
  setup, usage, configuration and the user-facing limits.
- [`docs/security.md`](security.md): the threat model, the non-goals and the
  numbered invariants (S\*, C\*, X\*, P\*, I\*, L\*, T\*) with their proofs. This
  document refers to invariants by ID where a design choice exists to uphold
  one.
- [`docs/testing.md`](testing.md): the test projects, harnesses and how to
  write a test.
- [`docs/effect-notes.md`](effect-notes.md): verified facts about the Effect
  and Bun APIs the code relies on.

Code is cited as `src/path/file.ts` plus a symbol name. Line numbers are
deliberately not used.

## Contents

1. [Overview](#1-overview)
2. [Architecture](#2-architecture)
3. [Process lifecycle](#3-process-lifecycle)
4. [`run`, step by step](#4-run-step-by-step)
5. [Output masking](#5-output-masking)
6. [Secret intake](#6-secret-intake)
7. [The provider abstraction](#7-the-provider-abstraction)
8. [Cross-cutting concerns](#8-cross-cutting-concerns)
9. [Testing and verification](#9-testing-and-verification)
10. [Build and release](#10-build-and-release)
11. [Decisions and trade-offs](#11-decisions-and-trade-offs)

Terms used throughout:

| Term | Meaning |
|---|---|
| Provider, store | One place secrets are kept, behind the `SecretProvider` port: the **local store** (`local`, the default: owner-only files in a private per-user directory, every entry expiring) or **1Password** (`onepassword`, through the `op` CLI). `SECRETS_PROVIDERS` enables one or both. |
| Registry | `SecretRegistry` (`src/provider/Registry.ts`): the one service every consumer uses to reach the enabled providers. It holds the rules that span stores. |
| Revision | 128 random bits a local entry gets on every write. Frozen with a run request, so an entry replaced while the prompt is open is not used (C4). |
| Frozen request | The validated, deeply frozen `run` request (`FrozenRunRequest`) whose prompt the user sees and which is then executed unchanged. |
| Guard | The decorator (`src/guard/Exclusive.ts`) that puts every provider call and every run under one per-user lock, with a descendant sweep before and after. |
| Sweep | Killing and reaping every descendant of the server (`clearDescendants`, Linux only). Not to be confused with a provider's `sweep`, which deletes the local store's expired entries. |
| Hold-back | The bytes of command output the masker keeps back because a match that starts in them may still complete. |
| Intake session | One pending request for the user to type a secret: a single-use token, a page key, a name, field names and an expiry. |
| Port | A narrow service interface one module declares and another fills in (`SecretSink`, `IntakePage`, `IntakeListener`). |
| Canary | A unique, high-entropy test secret; tests fail if any encoding of one appears in anything the server emits. |

## 1. Overview

`secrets` is one binary, compiled with Bun from TypeScript built on Effect
4.2. `secrets mcp` is an MCP server over stdio with four tools:

| Tool | Visible to | What it does |
|---|---|---|
| `secrets_list` | model | Names, the store of each, field names, a sensitivity hint per field, last-change times and, for a local secret, when it expires; each store that could not be read, and why (`unavailable`). Never values. |
| `run` | model | Runs one exact argv with chosen secrets as environment variables, after the user approves that exact request. Output comes back masked. |
| `secret_request` | model | Asks the user to type a new secret into a form (in the chat, or on a `127.0.0.1` page). The user chooses the store and, for the local store, the lifetime; the value goes from the form to that store. |
| `secret_submit` | MCP App only | How the in-chat form sends the values and the store choice, encrypted for the server (I12). Requires the session's one-time token. |

`secrets add` and `secrets remove` manage the local store from the user's
own terminal, and `secrets list` lists every enabled store
([3.5](#35-the-store-commands)).

There is no tool that returns a value (S7). The agent can *use* a secret by
naming it in a `run` request, and can *create* one by asking the user to type
it, but nothing it can call reads one back.

The server speaks four revisions of MCP over stdio, the newest first:
2026-07-28, 2025-11-25, 2025-06-18 and 2025-03-26. The tools and every promise
are the same in all of them; only the way a question reaches the user differs
([4.6](#46-how-a-question-travels)).

### Who is trusted, and where plaintext exists

```mermaid
flowchart TB
  subgraph untrusted["Untrusted"]
    model["Model / agent"]
    web["Other web pages"]
  end
  subgraph host["Partly trusted: MCP host"]
    client["MCP client<br/>transcript, logs"]
    app["In-chat form<br/>(MCP App)"]
  end
  user(["User"])
  subgraph trusted["Trusted"]
    server["secrets mcp<br/>(hardened)"]
    page["127.0.0.1 form<br/>(browser tab)"]
    op["op CLI"]
    vault[("1Password")]
    local[("Local store<br/>owner-only files")]
  end
  child["Approved command<br/>(same OS user)"]

  model -- "tool calls" --> client
  client <-- "stdio" --> server
  client -- "prompts" --> user
  user -- "types" --> app
  user -- "types" --> page
  app -- "value, encrypted for the server" --> client
  page -. "value" .-> server
  server -. "value on stdin" .-> op
  op -. "value on stdout" .-> server
  op --- vault
  server -. "entry file" .-> local
  local -. "entry file" .-> server
  server -. "value in env" .-> child
  child -- "masked output" --> server
  child -. "can read every entry" .-> local
  web -- "refused (I3)" --x page
```

Dotted arrows carry plaintext values. Solid arrows carry none. The arrow
from the approved command to the local store is not a path `secrets` offers:
the store is protected by file permissions only, so any process of the user
can read it (C3 says so on every prompt).

Plaintext secret values exist only in these places:

- the local store's entry files, and the temporary file of a write in
  progress (T1-T3);
- the vault and the `op` process (while it runs);
- the `secrets` process, held as `Redacted` (S6); this includes values typed
  in a submit that also carries a link, held until the user answers the link
  approval or the session ends ([6.4](#64-the-session-state-machine));
- the environment and memory of one approved command while it runs (X2);
- the form's inputs, in the user's browser tab or the host's App iframe. The
  host draws that iframe, so it has to be honest (security.md lists a
  malicious host as out of scope); what it relays from there is ciphertext
  (I12, [6.2](#62-mcp-app-channel));
- the localhost connection on `127.0.0.1` for the page form.

They never exist in: any byte the server writes to stdout or stderr (S1), any
`secret_submit` the in-chat form sends through the client (I12), any
tool result or error (S7), any subprocess's argv (S6), any file the server
writes other than a local entry (S6), the approval prompts (C3, L1), or the
model's context. A link's
reference is not a value, but it is shown only in approval prompts (L3). The approved
command's *output* is masked before it leaves the process (S2), which is a
safety net for accidents and not a boundary: see
[What this does not protect](security.md#what-this-does-not-protect).

## 2. Architecture

### Modules and the dependency rule

The source is split into top-level modules under `src/`. Which module may
import which is enforced by a test, `src/layering.test.ts` (`ALLOWED`): every
relative import in a non-test file is read with a regular expression and
checked against the table. The imports the code actually has today:

```mermaid
flowchart TD
  bin["bin.ts"] --> cli
  cli --> process
  cli --> guard
  cli --> mcp
  cli --> provider
  cli --> runner
  cli --> intake
  cli --> approval
  cli --> ui
  mcp --> approval
  mcp --> intake
  mcp --> provider
  mcp --> runner
  mcp --> ui
  guard --> provider
  guard --> runner
  runner --> masking
  provider --> domain
  masking --> domain
  intake --> domain
  approval --> domain
  ui --> domain
  process["process *"]
  domain["domain *"]
```

`*`: imports nothing of ours. Every module except `process` also imports
`domain`; only the edges from the lowest row are drawn. `version.ts` may be
imported by `mcp` and `cli`. `ALLOWED` lists exactly these edges, so adding a
new one means editing the table on purpose. Only `cli/layers.ts` imports
`guard`. `cli` imports `provider` to build the enabled providers and the
registry (`layers.ts`), for the registry's types in `commands/`, and for the
pure list of 1Password variables (`provider/onepassword/env.ts`) that
hardening and configuration need. The
same test checks two closures that matter for security rather than
structure:

- Everything `src/cli/startup.ts` loads imports only `node:` and `bun:`
  builtins, so no Effect code runs before hardening (X6).
- The browser bundles (`ui/local/main.ts`, `ui/mcp/main.ts`) take from
  `domain/` only `guards.ts`, `limits.ts`, `lines.ts`, `patterns.ts`,
  `storage.ts`, `unicode.ts`, `base64url.ts` and, in the App alone,
  `sealedSubmit.ts` with `hpke.ts`, so server policy tables (the X4 denylist)
  do not ship to the page.

| Module | Owns | Public entry points |
|---|---|---|
| `domain` | Shared kernel: identifier patterns and branded names (P2, X4), the env-name denylist, the minimal child environment list, `SECRETS_PASS_ENV` parsing, the store ids, labels and expiry policy, `SECRETS_PROVIDERS` parsing, numeric limits, tagged errors, secret metadata, Unicode checks, the encryption of the in-chat form's submit (I12). Pure; no I/O. | `names.ts` (`SecretName`, `FieldName`, `EnvVarName`, `SecretRef`, `parseSecretRef`), `envDenylist.ts` (`envVarNameRefusal`), `env.ts` (`DEFAULT_PASS_ENV`), `passEnv.ts` (`parsePassEnv`), `storage.ts` (`PROVIDER_IDS`, `PROVIDER_LABELS`, `ExpiryPolicy`), `providerSettings.ts` (`parseProviderSettings`, `MIGRATION_TEXT`), `limits.ts`, `errors.ts`, `unicode.ts`, `sealedSubmit.ts` (`sealSubmit`, `openSubmit`) over `hpke.ts` |
| `provider` | The store port, its implementations, and the registry over the enabled ones. | `SecretProvider.ts` (`SecretProvider`, `checkName`, `checkRef`, `checkPutContent`, `checkExpectation`), `Registry.ts` (`SecretRegistry`, `make`), `local/LocalStore.ts` (`make`, `makeWithIo`), `local/format.ts`, `onepassword/OnePassword.ts` (`make`), `InMemory.ts` (tests only, P4) |
| `masking` | Streaming redaction of values in command output, and the output cap. | `Masker.ts` (`make`, `Masker`, `MaskStream`), `cap.ts` (`OutputCap`) |
| `runner` | Spawning one approved argv in a minimal environment, masking and capping its output, killing its process group. | `Runner.ts` (`Runner`, `layer`), `env.ts` (`buildChildEnv`, `presentPassEnv`), `policy.ts` (`planMasking`) |
| `approval` | Validating and freezing a `run` request, rendering prompts, asking the user through form elicitation, one prompt at a time (C6), and the port every question goes through. | `request.ts` (`freezeRunRequest`), `prompt.ts` (`renderPrompt`, `renderOverwritePrompt`), `linkPrompt.ts` (`renderLinkPrompt`), `layout.ts` (`layOut`: the short and the long form of every prompt), `kinds.ts` (the three forms' labels), `Approval.ts` (`Approval`, `layer`), `UserChannel.ts` (`UserChannel`), `elicit.ts` (`sessionChannel`) |
| `intake` | Intake sessions, their validation, and the localhost HTTP server. Knows nothing about the provider or the UI, only its ports. | `IntakeSessions.ts`, `IntakeServer.ts`, `http.ts` (`makeHandler`), `ports.ts` (`SecretSink`, `IntakePage`), `IntakeListener.ts` |
| `ui` | The intake form (one React component) and the two documents that host it; server-side, the prebuilt documents as strings. | `index.ts` (`renderLocalPage`, `intakeAppResourceContents`, the `_meta` objects) |
| `guard` | Mutual exclusion of provider calls and runs across all servers and store commands of one user, with the descendant sweep. A decorator over each provider and the `Runner`, all sharing one guard. | `Exclusive.ts` (`makeGuards`, `makeGuard`) |
| `mcp` | Tool and resource definitions, their handlers, and the stdio server. | `server.ts` (`layerStdio`), `tools.ts`, `run.ts`, `intake/index.ts`, `requestIds.ts` (unpredictable request ids, C6), `bridge.ts` (questions in MCP 2026-07-28, C7), `digest.ts` (whether two calls are the same one) |
| `process` | OS-level code: hardening, the stdout guard, the per-user lock, the descendant reaper, stopping what runs when the server ends, the terminal's type-ahead handling for `secrets add`, `bun:ffi` bindings. Imports nothing of the application; only `cli` imports it. | `harden.ts`, `stdoutGuard.ts`, `userLock.ts`, `reaper.ts`, `shutdown.ts` (`beginShutdown`, `holdGroup`), `runtimeEnv.ts`, `terminal.ts` (`quietTerminalInput`, `discardTerminalInput`, `keepTerminalSignals`, `discardTerminalInputAtExit`), `native.ts` |
| `cli` | The boot sequence, configuration, layer wiring and the command line (`secrets mcp`, `add`, `list`, `remove`). The only place that knows which providers exist and that the platform is Bun. | `startup.ts`, `config.ts` (`readConfig`, `resolveSettings`), `layers.ts` (`serverLayer`, `guarded`, `localStoreDir`), `main.ts`, `spawner.ts` (`reapingSpawner`), `serverEnd.ts` (`reportEnd`), `commands/` |

### How the layers are composed

`src/cli/layers.ts` (`serverLayer`) is the one place services are chosen.
Every other module takes its dependencies as Effect services or plain
configuration.

```mermaid
flowchart BT
  bun["BunServices<br/>(spawner, file system)"]
  local["LocalStore.make<br/>(store dir, uid, lifetime)"]
  op["OnePassword.make<br/>(vault, link vaults)"]
  runner["Runner.layer"]
  guard["Exclusive.makeGuards<br/>userLock + clearDescendants"]
  registry["Registry.make<br/>SecretRegistry"]
  sweep["sweepLayer<br/>registry.sweep every 10 min"]
  sink["sinkLayer<br/>SecretSink to registry.put"]
  pageL["pageLayer<br/>IntakePage to renderLocalPage"]
  listen["intakeListenerBun<br/>Bun HTTP on 127.0.0.1:0"]
  sessions["IntakeSessions.layer"]
  iserver["IntakeServer.layer"]
  approval["Approval.layer<br/>(timeout)"]
  mcp["McpServerLive.layerStdio<br/>4 tools + 1 resource"]
  stdio["layerProtocolStdio<br/>(private fd for stdout)"]

  local --> guard
  bun --> op
  bun --> runner
  op --> guard
  runner --> guard
  guard --> registry
  registry --> sink
  registry --> sweep
  sink --> sessions
  sessions --> iserver
  pageL --> iserver
  listen --> iserver
  registry --> mcp
  guard --> mcp
  iserver --> mcp
  sessions --> mcp
  guard --> approval
  approval --> mcp
  stdio --> mcp
```

`guarded(settings)` builds only the providers `SECRETS_PROVIDERS` enables
(`enabledProviders`, in that order: with 1Password off, `OnePassword.make`
never runs and `op` is never started), wraps each one and the runner with
one guard instance, and puts the registry over the guarded providers. It also
builds the one `Approval` of the server, which asks the guard whether earlier
commands are gone before it shows a prompt (C6). The
point of the wiring is that **one guard** serves the tools, intake's sink,
the sweep and the store commands alike, so storing a typed secret, deleting
an expired entry and every `op` call take the same lock as every run (X6).
Nothing outside `cli/layers.ts` sees a provider: consumers get only the
`SecretRegistry`. The guard is a decorator: each guarded provider and the
`Runner` keep the exact interfaces and error types of the undecorated ones,
and the guard's refusals subclass errors callers already handle
(`ProviderGuardRefused extends ProviderUnavailable`, `RunGuardRefused extends
SpawnFailed`).

### Key design ideas

- **Use, not read.** The agent names secrets; the server resolves them into a
  child's environment. No tool returns a value, there is no reveal tool, and
  listing is metadata only (S7, S8).
- **Approval is the boundary, and a request cannot forge its prompt.** Every
  `run` asks the user through MCP form elicitation, every time (C1, C5). The
  prompt is rendered by the server from validated values, escapes everything
  outside printable ASCII, and is refused rather than truncated (C3), so
  nothing in a request can forge or alter what the user reads. What was shown
  is what runs: the same frozen object (C4). See
  [4.2](#42-the-approval-prompt). The *answer* is another matter: a hostile
  program of the same user can act as the MCP client and give it. No prompt is
  open while an approved command runs, which keeps that program out (C6,
  [4.3](#43-the-approval-gate)); the rest is outside what this tool can stop
  ([security.md](security.md#what-this-does-not-protect)).
- **Fail closed.** Every "maybe" is a "no": an unknown reply shape, a timeout,
  a missing client capability, a failed sweep, a hardening step that did not
  take, an unknown 1Password field type (treated as sensitive), two items with
  one name (P5). Refusals carry fixed text.
- **Values as `Redacted`.** A value is wrapped in Effect's `Redacted` from the
  moment it is parsed (an `op` reply, a form submission) until the point of
  use: the spawner unwrapping the child's environment, the JSON template
  written to `op`'s stdin, a masker pattern build. Printing, logging or
  serializing a `Redacted` shows a placeholder, not the value (S6).
- **Metadata only before approval.** Existence checks and listings use
  `op item list`, which returns no field values, and the local store reads
  only each entry's fixed prefix and header, which hold no value. The only
  value-returning calls, `op item get --reveal` and reading a local entry's
  values section, happen after approval and only for the references in the
  approved request (S8, C2).
- **Where and for how long is the user's choice** (I11). No tool argument
  names a store or a lifetime. The intake form offers the enabled stores and,
  for the local store, a lifetime; the server accepts only what the session
  offered. See [6.8](#68-choosing-the-store-and-the-lifetime).
- **Ports keep intake independent.** `src/intake` does not import the
  provider or the UI. It declares `SecretSink` (store a secret),
  `IntakePage` (render the page) and `IntakeListener` (bind a loopback HTTP
  server); `cli/layers.ts` fills them in. Tests fill them with fakes and a
  Node listener.
- **One form, two hosts.** The same React component (`src/ui/IntakeForm.tsx`)
  runs in the MCP App iframe and on the localhost page. Only the submit/cancel
  Effects differ. See [6.7](#67-one-form-two-hosts).
- **Process hardening, because children are the same user.** An approved
  command runs as the user and may have been written by the agent. Without
  hardening it could read the server's original environment block (holding
  the 1Password token), its memory, or its stdio. (It can read the local
  store's files; nothing in the process can stop that, which is why the
  prompt says so.) The server scrubs the
  token from its environment block, makes itself non-dumpable, becomes a
  child subreaper, and never lets a provider call overlap a run (X6). See
  [3](#3-process-lifecycle) and [4.4](#44-the-exclusive-guard).

## 3. Process lifecycle

### 3.1 Startup

`src/bin.ts` imports `src/cli/startup.ts` first and `src/cli/main.ts` second.
`startup.ts` loads only `src/process/*` and the pure list of 1Password
variables (`src/provider/onepassword/env.ts`), so the boot sequence runs before
any Effect code exists in the process.

```mermaid
flowchart TD
  start(["secrets ..."]) --> s0{"Bun runtime<br/>variable set?"}
  s0 -- "yes" --> x78a["exit 78"]
  s0 -- "no" --> s1["fatal-error and<br/>signal handlers"]
  s1 --> mcpq{"mcp?"}
  mcpq -- "yes" --> comp{"--completions?"}
  comp -- "yes" --> x64["exit 64"]
  comp -- "no" --> guardout["take stdout<br/>for MCP"]
  guardout --> harden
  mcpq -- "no" --> harden["harden: scrub OP_*,<br/>non-dumpable, subreaper"]
  harden --> refuse{"mustRefuse?"}
  refuse -- "yes" --> x78b["exit 78"]
  refuse -- "no" --> mcpq2{"mcp, add,<br/>list or remove?"}
  mcpq2 -- "yes" --> lock{"per-user lock<br/>opened?"}
  lock -- "no" --> x78c["exit 78"]
  lock -- "yes" --> main
  mcpq2 -- "no" --> main["main.ts"]
  main --> pass{"config valid?"}
  pass -- "no" --> x78d["exit 78"]
  pass -- "yes" --> which{"command?"}
  which -- "mcp" --> serve(["serve MCP"])
  which -- "add, list, remove" --> cmd(["store command"])
```

Step by step (`src/cli/startup.ts`):

0. **Refuse Bun runtime variables** (`process/runtimeEnv.ts`,
   `refusedRuntimeVariables`; X8). `BUN_OPTIONS`, `BUN_INSPECT*`,
   `BUN_JSC_*`, `BUN_RUNTIME_TRANSPILER_CACHE_PATH` and `NODE_PATH` can open a
   debugger, preload code or redirect module resolution. The debugger is
   already listening by the time any of our code runs, so the only safe answer
   is to exit at once (code 78). An empty value is allowed, so a user can
   clear an inherited one in the client's configuration.
1. **Fatal-error handlers.** An uncaught exception or unhandled rejection is
   reported on stderr as fixed text with at most the error's class name
   (`safeName`), never its message, which could quote a value. Catchable
   signals whose default action would kill the process (`SHUTDOWN_SIGNALS`:
   `SIGQUIT`, `SIGUSR1`, `SIGUSR2`, `SIGALRM`, ...) are turned into an orderly
   shutdown so finalizers run and a running command's process group is
   killed.
2. **stdout for MCP.** For `secrets mcp`, `--completions`, which would print to
   stdout, is refused (exit 64), then `guardStdout`
   (`process/stdoutGuard.ts`) takes stdout over. See [3.2](#32-the-stdout-guard).
   For a store command, a SIGHUP handler that exits through `process.exit`
   (so the terminal leaves raw mode); for `secrets add`, then
   `quietTerminalInput` (`process/terminal.ts`, T9): raw mode at once, with
   `ISIG` turned back on so Ctrl-C, Ctrl-\ and Ctrl-Z still signal, so what
   is typed ahead of the first prompt is no longer echoed
   ([3.5](#35-the-store-commands)). For `secrets add` and `remove`,
   `discardTerminalInputAtExit`: input still queued on the terminal when the
   process exits is discarded, so the shell never reads it.
3. **Hardening** (`process/harden.ts`, `hardenProcess`; X6). Runs for every
   command, not only `mcp`.
   - *Linux:* every `OP_*` value is overwritten with zeros in place in the
     original environment block (located through fields 50 and 51 of
     `/proc/self/stat`) and the result verified by re-reading
     `/proc/self/environ`. `process.env` is the runtime's own copy and keeps
     the values, so `op` still gets its credentials. Then
     `prctl(PR_SET_DUMPABLE, 0)` (the kernel refuses same-user access to
     `/proc/<pid>/{environ,mem,fd,...}` and ptrace) and
     `prctl(PR_SET_CHILD_SUBREAPER, 1)` (orphaned descendants are re-parented
     to the server, so the sweep can find them). `SIGCHLD` is set back to its
     default: started by a client that ignores it, the server would lose the
     exit status of every command, and the PIDs of dead children would be free
     while the sweep signals them.
   - *macOS:* the live `environ` array (`_NSGetEnviron`) is scrubbed the same
     way and verified through `sysctl(KERN_PROCARGS2)`, which is what other
     processes see; `ptrace(PT_DENY_ATTACH)` is best effort. There is no
     subreaper. The macOS paths run in CI only (the macOS runner).
   - `mustRefuse` stops the server (exit 78) when credentials are present and
     the block was not scrubbed, or, on Linux, when the process could not be
     made non-dumpable or a subreaper. A missing protection that exposes
     nothing is only a warning on stderr.
4. **Per-user lock** (`process/userLock.ts`, `initUserLock`; X6). For `mcp`
   and for `add`, `list` and `remove` (matched as literal tokens, like
   `mcp`; over-matching only opens the lock). The local store lives inside
   the same directory (T1), so the commands and every server of the user
   share one lock and one store. The anchor is a *directory* (not a file in it, which a same-user
   process could delete or replace): `$XDG_RUNTIME_DIR` or `/run/user/<uid>`
   when it is a real 0700 directory owned by the user, else a 0700 directory
   created under the home directory taken from the user database (not
   `$HOME`, so servers started with different environments agree):
   `~/.local/state/secrets` (Linux) or `~/Library/Application Support/secrets`
   (macOS). It is opened `O_DIRECTORY | O_NOFOLLOW`, close-on-exec, and
   re-checked with `fstat`. No suitable directory, or no free descriptor to open
   one: exit 78. The choice is made again whenever the lock is taken
   ([4.4](#44-the-exclusive-guard)).

Then `src/cli/main.ts` runs: it parses the command line (`effect/cli`), reads
the configuration (`readConfig` in `cli/config.ts`), builds the layer graph
and serves. If the stdout guard is not in place it refuses
(`StdoutNotGuarded`). A variable of the wrong type (a number setting that is
not a whole number) refuses with `InvalidConfigValue`, an invalid
`SECRETS_PASS_ENV` with `InvalidPassEnv`, an invalid `SECRETS_LINK_VAULTS`
with `InvalidLinkVaults`, an invalid store choice (including 1Password
variables with no store choice, [3.3](#33-configuration)) with `InvalidProviders`. An
invalid `SECRETS_VAULT` name fails the 1Password provider's construction
(`VAULT_NAME_PATTERN` in `OnePassword.ts`). The local store checks its
directory when it is built (creating it 0700 if it is missing and its parent
is private) and again before every store operation (T1,
[7.3](#73-the-local-store)); a directory that is not private fails the
build with `ProviderUnavailable`. Only once the whole graph is built does
the start-up log name the enabled stores, the default store and, only with
1Password on, the vault, so a refusal to start is the only line on stderr.

**How `secrets mcp` ends on a failure** (`reportEnd` in `cli/serverEnd.ts`,
kept out of `main.ts` so a unit test can run it; S1):
one line `secrets: <fixed text>` on stderr, never the runtime's report (a
stack trace, source paths) and never an error's own message unless it is
fixed text. `InvalidConfigValue`, `InvalidProviders`, `InvalidPassEnv`,
`InvalidLinkVaults`, `StdoutNotGuarded` and a `ProviderUnavailable` while
the graph is built (the store directory) print their fixed text and exit 78,
like the refusals in `startup.ts`. A `Shutdown` was already reported by
`startup.ts` (SIGHUP is reported here) and keeps its code. Anything else is
a defect: `secrets: internal error; shutting down`, exit 70. An interruption
(SIGINT, SIGTERM) is left to the runtime (130). The error the runtime then
sees (`ServerEnded`) carries only the exit code and is marked as already
reported.

Why hardening comes before everything else: once Effect, the MCP transport
or any dependency has run, a bug or a planted module could already have
copied the environment or written to stdout. Keeping the boot closure free of
packages (checked by the layering test) means the only code that has run
before the token is scrubbed is ours and Node/Bun builtins.

### 3.2 The stdout guard

In MCP stdio mode, file descriptor 1 carries JSON-RPC frames and nothing else
(S1). A stray write from any source (a `console` call, a dependency, native
code) would corrupt the stream, and text an attacker influences could forge a
frame. The fix is structural (`process/stdoutGuard.ts`):

- Under Bun on Linux, fd 1 is duplicated to a private close-on-exec
  descriptor (`fcntl(F_DUPFD_CLOEXEC)`), then fd 2 is `dup2`ed onto fd 1. On
  macOS the private descriptor is opened through `/dev/fd/1` and
  close-on-exec is set with `ioctl(FIOCLEX)` and checked. Every other writer,
  by any route, now lands on stderr.
- `process.stdout.write` is pointed at stderr as well.
- Where the descriptor swap is impossible (Node in tests), `process.stdout.write`
  and `console` are redirected instead.

The MCP transport writes through the private descriptor only, via
`protocolOutput()` and `layerProtocolStdio` in `cli/main.ts`. Children never
get it: the runner gives them pipes, and the descriptor is close-on-exec.

### 3.3 Configuration

The binary takes configuration only from its environment and arguments (P6);
it is compiled so that it does not read `.env`, `bunfig.toml`, `tsconfig.json`
or `package.json` from its working directory (see [10](#10-build-and-release)).
`cli/config.ts` reads `AppConfig` once and resolves it into `ServerSettings`:

| Variable | Default | Resolution |
|---|---|---|
| `SECRETS_PROVIDERS` | `local` | `parseProviderSettings` (`domain/providerSettings.ts`): a comma list of `local` and `onepassword`, exact ids, ASCII whitespace around entries ignored; an empty, unknown or repeated entry refuses to start. Unset (or empty) means `local`, unless `SECRETS_VAULT`, `SECRETS_LINK_VAULTS` or any `OP_*` variable is set: then the refusal below. |
| `SECRETS_DEFAULT_PROVIDER` | `local` if enabled, else the only store | Which store the form preselects. Must be enabled, or refuses. |
| `SECRETS_LOCAL_TTL_SECONDS` | 86400 | The local store's default lifetime (`ServerSettings.localTtl.defaultSeconds`), clamped to 60..604800. The bounds are fixed. |
| `SECRETS_VAULT` | `Agents` (with 1Password on) | The only vault (P1). Checked against `VAULT_NAME_PATTERN` before it goes into `op`'s argv. Set while 1Password is off: refuses. `ServerSettings.vault` is `undefined` with 1Password off. |
| `SECRETS_LINK_VAULTS` | empty | `parseLinkVaults` (L4). Set while 1Password is off: refuses. |
| `SECRETS_APPROVAL_TIMEOUT_SECONDS` | 600 | Clamped to 1..3600. |
| `SECRETS_INTAKE_TTL_SECONDS` | 600 | Clamped to 1..1800. |
| `SECRETS_INTAKE_WAIT_SECONDS` | 45 | Clamped to 0..50. |
| `SECRETS_PASS_ENV` | empty | Parsed by `parsePassEnv`; any invalid name, any `OP_*` name, or more than 32 names refuses to start. |

Durations are clamped rather than refused because each only changes how long
something waits, and the bounds keep it inside what the invariants state. A
duration that is not a whole number cannot be clamped: `readConfig` turns
the `ConfigError` into `InvalidConfigValue` (exit 78, `WRONG_TYPE_TEXT`,
never the value), for `secrets mcp` and the store commands alike.
`SECRETS_PASS_ENV`, `SECRETS_LINK_VAULTS` and the store choice are refused
instead (exit 78, fixed text that names an entry by position and never
quotes it), because a silently dropped value would change what commands
receive or which store is used without the user noticing.

**The store choice** (P4, P6). Only the two shipped ids can be selected; the
in-memory provider has no id of its own. **1Password variables with no store choice:** when `SECRETS_PROVIDERS` is unset (or empty) and `SECRETS_VAULT`,
`SECRETS_LINK_VAULTS` or any `OP_*` variable is set to a non-empty value
(`isOnePasswordVariable`, the prefix X3 reserves: `OP_ACCOUNT` shows
1Password use as clearly as a credential), `resolveSettings` refuses with
`MIGRATION_TEXT` rather than guess: on the local store, the 1Password
secrets of a user who meant 1Password would be missing from the listing
with no word of why: "secrets keeps
secrets in a local store by default, and this environment is set up for
1Password; set SECRETS_PROVIDERS to choose: onepassword, local, or
local,onepassword". A desktop-app user with the default vault who set
nothing cannot be told apart and gets the local store. **A Connect server**
(`OP_CONNECT_HOST` or `OP_CONNECT_TOKEN` non-empty) refuses with
`CONNECT_TEXT` while 1Password is enabled: `op item list`, `create` and `edit`
all refuse to work with one. X3 is not affected:
`OP_*` stays reserved for children whether or not 1Password is enabled. The
store location is not configurable; it follows the lock directory, and so
`XDG_RUNTIME_DIR` ([7.3](#73-the-local-store)).

### 3.4 Shutdown and signals

The server builds its layer graph in a scope and then waits forever, raced
against `shutdownRequested` (`cli/main.ts`); `reportEnd` turns a failure into
one line of fixed text ([3.1](#31-startup)). Any of these stops what the
server has started at once, and closes the server's scope, which runs every
finalizer:

| Trigger | Handled by | Exit code |
|---|---|---|
| stdin closes, or cannot be read any more (the client went away) | `McpServer.layerStdio` with `onStdinEnd: "interrupt"` | (server ends) |
| `SIGINT`, `SIGTERM` | `BunRuntime.runMain` | per `runMain` (130 per the comment in `main.ts`) |
| `SIGHUP` | `shutdownRequested` in `main.ts` | 129 |
| Other catchable terminating signals | `startup.ts` handler, then the `onFatal` hook | 128 + signal number |
| Uncaught exception or unhandled rejection | `startup.ts` (`fatal`) | 70 |

**What runs is stopped first** (`beginShutdown`, `process/shutdown.ts`; X5). A
client that quits gives its servers little time. Claude Code 2.1.357 sends
`SIGINT`, `SIGTERM` after 100 ms, and has killed the server about 400 ms after
the first signal, so the 2 seconds that a command gets when its own time is up
are too long. Every process group that the server has started
(`cli/spawner.ts` keeps the list: commands and `op` calls) gets `SIGTERM` in
the signal's own handler, or when stdin ends, and `SIGKILL` 200 ms later from a
plain timer. (`stopRunning` does the same to what runs or is being started,
and to nothing later, when the per-user lock turns out to be another
process's; X6.) From then on, on Linux, the server's other children are killed
too, every 10 ms for half a second: what left the group becomes one when its
parent dies. None of this waits for a finalizer. Only the first trigger counts,
and the handlers stay registered until the process is gone: a second signal
would otherwise end the server by its default action, before the kill. If the
process exits earlier for whatever reason, an exit handler sends the
`SIGKILL`.

Finalizers: a running command's process group is killed (the runner's scope;
it finds it gone, or waits for that `SIGKILL`)
and the guard's post-run sweep runs (it is uninterruptible); a handler that
waits for an answer with no call in flight is stopped the same way
([4.6](#46-how-a-question-travels)); pending intake
sessions end as `cancelled`; the localhost listener closes. `startup.ts`
forces an exit 10 seconds after a fatal shutdown starts in case a finalizer
hangs. `SIGKILL` cannot be handled: children then survive, without a timeout,
as security.md states. `PR_SET_PDEATHSIG` would not help: it must be set in the
child between fork and exec, which Bun's spawn cannot do, and it would cover
only the direct child, not what that child forks. macOS has nothing like it.

Signals deliberately not handled are listed at `SHUTDOWN_SIGNALS` in
`startup.ts`. In particular, Bun on Linux installs its own handlers for
`SIGPWR` and `SIGSYS` (visible in `SigCgt` of `/proc/<pid>/status`), so the
server must never register for them.

### 3.5 The store commands

`secrets add`, `list` and `remove` (`src/cli/commands/`, T9) work from the
user's own terminal. They go through the same boot sequence as the server
(refused runtime variables, hardening, the per-user lock; stdout is not
taken over) and the same `readConfig` and `resolveSettings`, read from the
terminal's environment, with the same exit-78 refusals (`loadSettings`).
`add` and `remove` then need the local store enabled (`loadLocalSettings`,
`LOCAL_NOT_ENABLED_TEXT`); `list` lists whichever stores are enabled,
1Password alone too. They reach the stores only through `guarded(settings)`
(`commands/shared.ts`, `withRegistry`), so every store call waits for any
running command or store call of every `secrets` server of the user (X6);
the lock is held per store call, never while the user types. Without the
lock they refuse (exit 78), never falling back to an in-process lock.
`withRegistry` first runs the registry's sweep once (T3, T4), under the
lock, as a server does at start: expired entries and a crash's temporary
files are deleted even for a user who never runs a server. A failed sweep is
logged with fixed text and never fails the command. `remove`'s registry
holds only the local store; `add` and `list` sweep every enabled store that
has a sweep (1Password has none, so no `op` runs for it).

| Command | What it does |
|---|---|
| `secrets add NAME [--field F]... [--ttl Nm\|Nh\|Nd]` | Checks the name across every enabled store (P5: one another store holds, ignoring ASCII case, is refused; a local one is replaced only after a confirmation whose default is No). Then, per field, asks whether it is secret (default yes, S5) and reads the value at `hiddenPrompt.ts`'s prompt; stores into the local store with the lifetime (`--ttl`, `^[1-9][0-9]{0,4}[mhd]$` within 60 s..7 days, default `SECRETS_LOCAL_TTL_SECONDS`); prints the name, the fields and until when (and, when the store is in a runtime directory, "The system may delete it earlier, when you log out or restart."). |
| `secrets list` | Every secret of every enabled store (1Password too, with the same `op item list`): name, store, expiry, fields (secret or not, or a link); unusable local entries and names held more than once are marked. A store that cannot be read is one line on stderr after the others' secrets, and the exit code is 1 (P5). No terminal needed. |
| `secrets remove NAME` | Over a registry of the local store alone (it never calls `op`): deletes a live or unusable entry after a confirmation whose default is No. |

What keeps values out of everything but the store:

- **Terminal only.** `add` and `remove` refuse (exit 64) unless stdin and
  stdout are both terminals, before anything is asked. Values never travel
  through argv, the environment, a pipe or shell history. This is not a
  barrier: `script` fakes a terminal, and a same-user shell can write the
  store's files directly.
- **The hidden prompt** writes its line once and then nothing until Enter,
  whatever is typed, so the terminal's output does not depend on the value
  (`effect/cli`'s `Prompt.Hidden` redraws per key, which reveals the
  length). Raw mode without echo, restored on every exit path, also on
  SIGHUP (`startup.ts`). Only plain text is appended; Backspace and Ctrl-U
  edit; Enter (CR or LF) submits. Everything else marks
  the value invalid rather than being dropped: a control character in the
  text (a pasted tab, except under `--multiline`), a key that carries no text (an arrow key, and the
  pieces the terminal layer splits an escape sequence into, such as the
  `ESC ]` of `ESC ] 0 ; ... BEL`), any other Ctrl key, any Meta key. Enter
  on an invalid value clears it and shows the fixed message. The rule is on
  keys, not on the reassembled text, because an escape sequence never
  reaches the prompt as text.
- **One line per value** (`commands/hiddenPrompt.ts`, `readHidden`). A
  pasted line break reaches the prompt as Enter: nothing in the key tells a
  paste from typing. So on every Enter, before anything else, the prompt
  waits `LineBreakWindow` (250 ms) and takes off the queue it reads from
  whatever arrived after the Enter, keeping only its kind
  (`afterLineBreak`): only line breaks (a pasted CR LF, a trailing empty
  line) are dropped and the Enter counts; anything else ends the prompt
  with `MoreThanOneLine` and no value, and `add` refuses with fixed text
  (exit 1) before storing or asking anything more. Its output is what it
  writes for a value. Timing, not content: a line that arrives more than
  250 ms after the line break before it is not seen (it goes to the next
  prompt or, after the last, is discarded at exit), and keys typed within
  250 ms after Enter count as a second line. Bracketed paste would mark a
  paste exactly, but it needs the terminal's support and adds escape
  sequences the prompt would have to accept; the window works on any
  terminal. The platform terminal reads keys per prompt and keeps raw mode
  for 10 ms after one ends, so prompts that follow each other keep it; the
  window runs inside the prompt, so its reader is still active.
- **`--multiline`** (`hiddenValue` with `multiline`). Every value prompt of
  the run takes several lines and has no timing check: Enter (CR or LF; the
  LF of a CR LF is skipped, `afterCR`) appends a line break, a tab is text,
  Backspace also removes a line break, Ctrl-D ends the value, Ctrl-C and Esc
  quit. At Ctrl-D the value is put in canonical form (`canonicalValue`,
  `src/domain/lines.ts`: LF line endings, exactly one final LF, a value
  without an inner line break stays one line) and checked; an invalid key
  or a refused value gives `Retry` with fixed text, and `readHidden` asks
  again (a new prompt run, so keys typed meanwhile are dropped). The prompt
  line is written once and then one line break, whatever the value. The flag
  is `Flag.Boolean` without negation: `--multiline=false` (and the other
  false words) is refused as "--multiline takes no value" (64); effect/cli
  cannot tell `--multiline=true` from the bare flag, so that is accepted.
- **After the last prompt** `add` opens a reader of its own
  (`CommandIo.holdQuietTerminal`) until the command ends, so the terminal
  stays in raw mode while the value is stored (the lock may take a while):
  nothing typed is echoed or answers anything. `keepTerminalSignals` turns
  `ISIG` back on, so Ctrl-C ends the command there as a signal (130).
- **Type-ahead** (`process/terminal.ts`). Until a prompt opens, the terminal
  is in the shell's mode: canonical, with echo, so input typed while Bun
  loads would be shown and would answer the first prompt. `startup.ts` calls
  `quietTerminalInput` for `secrets add` (raw mode through
  `process.stdin.setRawMode`, so Bun records and later restores the
  original mode; then `ISIG` back on with `tcsetattr`, so signals still
  work while the command waits for the lock). Just before the first prompt
  `add` calls `discardTerminalInput` (`CommandIo.discardTypeAhead`): one
  `tcsetattr(TCSAFLUSH)` that drops unread input and clears `ISIG` again.
  Not before later prompts, where pending input is the start of the user's
  answer. What the kernel echoed before `quietTerminalInput` ran stays on
  the screen. `secrets remove` does neither, so type-ahead can answer its
  confirmation. Both commands discard what is still queued on the terminal
  when they exit (`discardTerminalInputAtExit`, a `process.on("exit")`
  handler calling `tcflush`), so the rest of a paste never reaches the
  shell. The termios constants and the offset of `c_lflag` differ
  between Linux and macOS (`process/native.ts`).
- **No quoting of arguments.** `effect/cli` quotes an offending argument in
  its error (`secrets add NAME <value>`, a value pasted at the root or after
  `secrets mcp`, or given to a global flag, would be printed back). For
  every invalid invocation `commands/usage.ts` shows the help and one fixed
  line per kind of problem instead (`unknown command`, `unknown option`,
  ...). A store command then exits 64; the root and `secrets mcp` keep
  `effect/cli`'s exit code 1. `--help` and `--version` print as usual.
- **Fixed-text failures.** Every failure prints `secrets: <fixed text>` on
  stderr (`runCommand`); a defect prints `internal error; nothing was
  changed` and exits 70, never its message.
- **Waiting for the lock** (`commands/waiting.ts`). The guard waits for it, as
  in a server, for at most `USER_LOCK_WAIT_SECONDS` per store call. The
  commands give it the lock through `watchLock`, which sees its attempts and
  prints one fixed line on stderr once a wait has lasted a second. The first
  call is the sweep, whose failure the registry only logs; when it was given
  up because the lock was never free, the command ends (`sweepFirst`) instead
  of waiting as long again for its next call. Ctrl-C ends the wait at once.

Exit codes: 0; 1 a store error (including a store directory that is not
private, and a change made but not confirmed on disk), the lock busy after
45 s, a declined confirmation, a name another store holds; 64 bad arguments
or no terminal; 78 settings, local store not enabled, no lock; 130 cancelled
at a prompt; 70 a defect.

## 4. `run`, step by step

The handler is `makeRunHandler` in `src/mcp/run.ts`. Each step either hands
its output to the next or ends the call with fixed text ending in "Nothing
was run." Nothing executes before step 7. Steps 3 to 7 run while holding the
approval gate (C6, [4.3](#43-the-approval-gate)).

```mermaid
sequenceDiagram
  autonumber
  participant A as Agent
  participant H as run tool
  participant U as User
  participant G as Registry and guard
  participant P as Stores
  participant R as Runner
  participant C as Command

  A->>H: run(command, env, cwd)
  H->>H: check request
  H->>H: stat cwd
  Note over H: wait for the approval gate (C6)
  H->>G: list
  G->>P: each store: op item list, entry headers
  P-->>G: metadata only
  G-->>H: names, store, link, revision, expiry
  Note over H: missing, ambiguous, unusable, expired or bad link: refused, no prompt
  H->>H: freeze with store and revision, render prompt
  Note over H: C3, C4
  H->>U: approval form
  Note over U: C1: approve true
  U-->>H: accept
  H->>G: resolve(refs, each with its frozen store, link, revision)
  G->>P: each frozen store: op item get or entry file
  P-->>G: values
  G-->>H: Redacted values
  H->>G: run(request, values)
  Note over G: lock, sweep
  G->>R: run
  R->>R: mask plan, env
  R->>C: spawn, no shell
  C-->>R: output chunks
  R->>R: mask, then cap
  C-->>R: exit or timeout
  R->>C: kill group
  R-->>G: result
  Note over G: sweep, unlock
  G-->>H: result
  Note over H: release the approval gate
  H-->>A: masked output, notes
```

1. **Check** (`checkRunRequest`, `src/approval/request.ts`). Checks, in
   order: `command` (non-empty array of at most 64 strings, each without NUL
   or unpaired surrogate (S9), at most 4096 code units, non-empty
   executable); `env` (a plain object of at most 32 bindings; each name passes
   X4 syntax, the denylist and the provider's reserved names, unique ignoring
   case; each reference is `NAME` or `NAME.field`, P2); `cwd` (absolute, at
   most 1024, default the server's working directory, which is looked up only
   without a `cwd`: it may have been deleted, and then the call fails with
   `NO_DEFAULT_CWD_TEXT`); `timeoutSeconds`
   (whole seconds 1..1800, default 120). It then computes which
   `SECRETS_PASS_ENV` names are set and not shadowed by a binding, and copies
   everything. Errors are `InvalidRunInput` with a fixed reason; the input is
   never quoted. For a name on the denylist the reason says which rule refused
   it and how to choose another (`envVarNameRefusal`).
2. **Working directory.** `fs.stat` before the prompt, so the user is never
   asked to approve a run that cannot start. The runner checks again at spawn
   time (`checkCwdAtSpawn`), because the directory can disappear while the
   prompt is open.

   Then the handler takes the approval gate (`Approval.exclusively`) and holds
   it to the end of step 7. Steps 1 and 2 need nothing but the request, so a
   bad one is refused at once.
3. **List** (`listBindings`). One metadata-only `secrets.list` of the
   registry, over every enabled store (S8, C2), which fails if one of them
   cannot be read, whichever store the secrets are in (P5); every referenced
   secret name must be listed (an expired local entry is not), and for each
   bound field it records a `BindingState`: the store that holds it, whether
   it is a link and the reference it reads, its revision, and for a local
   entry its expiry. Refused here, before anyone is asked: a missing secret; a
   name two stores hold, ignoring ASCII case, or one store holds twice (P5);
   an unusable local entry (T2, T7); a bound field listed as an invalid link
   (L3, L4); a listing whose store, expiry or revision does not fit the store
   (an entry without a
   revision, say); an entry that expired between the listing and now (T4).
   Skipped when the request binds no secret.
4. **Freeze** (`freezeRunRequest`). Adds each bound field's state, renders
   the prompt from the frozen values (each secret with its store, a local one
   with its expiry and time left, each link with its reference, and, while
   the local store is enabled, the sentence that the command can read every
   local secret; C3), refuses a prompt whose message is longer than
   `MAX_PROMPT_CHARS` (3900) and a secret already expired at `now`, and returns
   one `Object.freeze`d object holding the values and the prompt's two texts
   (C4).
5. **Approval** (the `Ask` the gate hands out, C1, C5). See [4.2](#42-the-approval-prompt).
6. **Resolve.** The distinct references are resolved together, through the
   guard, one call per store, only now (C2), each from the store frozen with
   the request only (the registry
   never consults the other store, so a same-named secret saved there after
   the prompt cannot take its place), passing the link state and revision
   the prompt showed: a different one ends the call (`SecretChanged`, C4), an
   entry that expired since ends it with `SecretExpired` ("ask the user to
   store it again"), and a link that cannot be followed ends it with the
   link's fixed text (L4). A value that is not a string, or that contains NUL
   or an unpaired surrogate, ends the call (S9).
7. **Execute.** `Runner.run` through the guard. See [4.5](#45-the-runner).
8. **Result.** `exitCode`, `signal`, `timedOut`, `truncated`, `invalidUtf8`,
   masked `stdout`/`stderr`, the bindings with whether each was masked, and
   `notes` (`runNotes`) in a fixed order. One of them says that something the
   command had left running was stopped (X5).

The lock is taken separately for the listing, for each store resolved from,
and for the run; it is never held while the prompt is open. (The approval gate is another
lock, of this server only.) Between resolving and running,
the values exist only in the hardened server process. Cancelling the MCP call
(`notifications/cancelled`) interrupts the handler: before step 7 nothing has
run; during it, the runner's scope kills the process group. In MCP 2026-07-28
no call is in flight during step 5, so there is none to cancel then
([4.6](#46-how-a-question-travels)).

### 4.1 Ways a request ends without running

```mermaid
flowchart TD
  req(["run request"]) --> f{"valid?"}
  f -- "no" --> e1["InvalidRunInput"]
  f -- "yes" --> d{"cwd ok?"}
  d -- "no" --> e2["cwd error"]
  d -- "yes" --> t{"gate free<br/>in time?"}
  t -- "no" --> e10["busy:<br/>nobody asked"]
  t -- "yes" --> l{"secrets listed?"}
  l -- "no" --> e3["not found, ambiguous, unusable,<br/>expired, invalid link,<br/>store error, busy"]
  l -- "yes" --> fr{"prompt fits?"}
  fr -- "no" --> e4["InvalidRunInput:<br/>too long, expired"]
  fr -- "yes" --> a{"approved?"}
  a -- "no" --> e5["not approved:<br/>reason"]
  a -- "yes" --> r{"values ok?"}
  r -- "no" --> e6["not found, ambiguous, changed,<br/>expired, unusable, link failed,<br/>NUL or surrogate"]
  r -- "yes" --> g{"lock and sweep?"}
  g -- "no" --> e7["busy or stuck"]
  g -- "yes" --> m{"maskable?"}
  m -- "no" --> e8["UnmaskableSecret"]
  m -- "yes" --> sp{"spawned?"}
  sp -- "no" --> e9["spawn error"]
  sp -- "yes" --> ran(["command runs"])
```

| Check | Fails when |
|---|---|
| valid? | `checkRunRequest` refuses a field. |
| cwd ok? | The working directory does not exist or is not a directory, or no `cwd` was given and the server's own is gone. |
| gate free in time? | Another approval prompt was open, or an approved command was still running in this server, for 35 seconds (C6, [the call's budget](#43-the-approval-gate)). |
| secrets listed? | A referenced secret is not in the listing (expired local entries are not listed), two stores or two items hold its name, its local entry is unusable, a bound field is listed as an invalid link (its stored reference is not valid or its vault is not allowed), its store, revision or expiry cannot be trusted, it expired since the listing, or the listing failed (a store unavailable or too slow for what is left of the call's budget, lock busy, sweep stuck). |
| prompt fits? | `freezeRunRequest` refuses: the prompt's message, links included, would exceed 3900 characters, or a bound secret has expired by the time it is frozen. |
| approved? | Something an earlier command left behind cannot be killed, so nobody is asked (C6); the client has no form elicitation; the user declines, cancels, or accepts with `approve: false`; the reply has another shape; the prompt times out; the request fails. |
| values ok? | Resolving fails (not found, field not found, ambiguous, unusable, unavailable), a link or a revision differs from what the prompt showed (`SecretChanged`), the entry expired while the prompt was open (`SecretExpired`), a link cannot be followed (`LinkFailed`), or a value contains NUL or an unpaired surrogate. |
| lock and sweep? | The per-user lock is not free within 45 seconds of the answer, or leftover processes cannot be killed. |
| maskable? | A sensitive value is under 8 code points, a value is too large, or it collides with the mask token. |
| spawned? | Command not found, permission denied, the cwd vanished, or another spawn failure. |

Every one of these ends with a `SecretsToolError` whose message is fixed text
plus validated names. A command that exits non-zero or dies by a signal is a
*result*, not an error.

### 4.2 The approval prompt

A prompt is two texts (`ApprovalPrompt`): the elicitation's `message`, and
the `note`, which is the description of the form's one checkbox (C3).
`renderPrompt` in `src/approval/prompt.ts` says what a run's request holds;
`layOut` in `src/approval/layout.ts` decides the form and writes both texts,
for the overwrite prompt (`renderOverwritePrompt`) and the link prompt
(`renderLinkPrompt`) too. The
[user documentation](src/content/docs/start/how-it-works.md#approving-a-command)
shows a full example.

**What a client shows.** Measured with Claude Code 2.1.357, a stand-in server
and a virtual terminal:

| Text | Normal mode | Fullscreen mode |
|---|---|---|
| Message | Split at its newlines. Up to 4 lines are all shown; of 5 or more, the first 3 and a count of the rest. Each line is cut at the right edge, not wrapped: 74 characters fit in 80 columns. No key shows the rest. | The same. |
| The box's description | Wrapped, about 52 columns wide in a window of 80, and cut after 2,000 characters. If the dialog is taller than the window, its top is hidden, with a count near the bottom; no key scrolls it. | One row, about 52 characters. A newline is an odd character. |
| The box's title | One row, about 48 characters. | The same. |

The dialog has 9 rows of its own beside message and note: 4 rows of message and
8 of note need 21, and a window of 20 hides one.

`ctrl+o` leaves the dialog for the transcript, which shows the call's arguments
as the agent sent them, in full; `ctrl+o` again returns. What it does not show:

- the store, the expiry, a link's reference, the passed-through variables, a
  working directory or timeout the agent left out;
- every character for what it is. A control character is an escape (`\u001b`,
  `\u0007`, `\r`) and a direction override a replacement character, but a
  zero-width character vanishes, and a no-break space or a look-alike letter
  (a Cyrillic a) looks ordinary;
- where the rest of an argument is: spaces are shown as they are, so enough of
  them push it out of sight;
- which call the open dialog belongs to, when the agent made several at once:
  it lists them all.

What it does show is no proof either: an agent can write any character into a
call, `■` included.

Codex CLI (read from its source) puts message, label and description below each
other, wraps them and crops the bottom without a sign. Other clients may render
the message as Markdown. A gateway can sit between the server and the client,
so the client's name proves nothing: the prompt is the same for every client.

**The short form.** If the whole request fits in 4 lines of 74 columns
(`SHORT_LINES`, `LINE_COLUMNS`), the message is the request. Each of the
prompt's own signs counts as two columns, as some terminals draw them.

- Each part starts with `■` (U+25A0) and a fixed word: `RUN`, `SECRETS`,
  `PASSED THROUGH`, `IN`. Each has lines of its own. If that makes more than 4,
  the last parts follow one another, as few as needed (`shortForm`): a request
  with a linked secret and a passed-through variable needs this, and as a long
  one it could not be read in fullscreen mode at all. The last line ends with
  `■ END`, moved right until no line reaches further (`withEnd`), so a window too
  narrow for any line cuts that as well. It is exactly what the note names: with
  more words after it, a window could cut those and the end of a command, and
  still show `■ END`.
- Text of the agent's, and every name, is in a code span. The lines are broken
  here, never by the client (`fill`), and only after a single space. Two in a
  row are `\s{N}` by then, so a break always stands for one space, also where
  a client renders Markdown and collapses white space. A longer text without
  such a place gets the long form. An environment variable and its secret stay
  on one line. The next row starts with ` ▸ ` (U+25B8). No code span starts
  with a space, so Markdown, which strips one from each end when both have one,
  strips none.
- The last line has at least two signs, and so may be shorter than another by a
  column or two where a sign counts as two. If it cannot reach far enough right,
  all lines are broken up to three columns earlier (`NARROWER`).
- With one secret and an ordinary folder two lines are left for the command. The
  agent is told that a command of up to about 80 characters
  (`COMMAND_SHOWN_WHOLE_CHARS`, in the server's instructions) is shown whole. A
  test renders scripts of that length: with a secret from either store and the
  folder `/home/user/work/some-project`, words of up to 30 characters and four
  quotes, all are short. The longest possible script there has 127 characters.
- What there is to explain is in the note. It starts with
  `Decline unless you see ■ RUN and ■ END above.`: fullscreen mode shows about
  50 characters of it at 80 columns and fewer below, so the verb comes first.
  A note has at most 500 characters (`MAX_SHORT_NOTE_CHARS`), so with the
  dialog's own 9 rows all of it fits a window of 80 by 24 in normal mode. That
  is why the environment is named by two examples there, and why some sentences
  have a short text and a long one (`Explanation`). If the note does not fit
  even so, the prompt is long.
- A warning that must not depend on the note is in the message
  (`Request.warning`): the last line of a link prompt says to decline links the
  user did not choose.

**The long form.** Everything else.

- The first three lines are fixed text and numbers, each at most 74 columns,
  because Claude Code shows no more: what is asked and how much the request
  holds, with the linked secrets and the passed-through variables counted; to
  approve only if both ends are visible; what to do if it is cut off.
- That third line offers `ctrl+o` only where the transcript is enough
  (`READ_COMMAND_TEXT`): for a run with no linked secret, no passed-through
  variable, no `\u{...}` escape and no more than 16 spaces in a row (`PADDING`).
  It says that the key shows the command only.
  For any other run it says to decline and to ask for a shorter request
  (`ASK_SHORTER_TEXT`); for an overwrite and a link to decline, with the most
  important warning.
- Then the request, inside a code fence, from `■ START OF REQUEST` to
  `■ END OF REQUEST`, one item per marked line; then the explanations. What a
  client cuts from the end first is explanation.
- The note is the same block again, because it is the only text that Claude
  Code wraps instead of cutting. In a low window the top of the note is hidden
  and its end is not, so its last line says to decline unless `■ START` and
  `■ END` are visible. It names the signs, because the agent can place the bare
  words on a row of their own there. If the note would be longer than 1,900
  characters (`MAX_NOTE_CHARS`), it is the same check, that the request is too
  long for the box, and the message's third line again: part of a request could
  be taken for all of it.
- **Long texts are named.** Each argument, working directory and link
  reference longer than 100 characters as shown (`LONG_TEXT_CHARS`) is listed
  with its length above the request (`longTextNotice`), for a client that cuts
  lines at the right edge: it still shows the last line. The notice is outside
  the fence, so it names a secret by its position, never by its name.

A long request in Claude Code's fullscreen mode cannot be read in the dialog
itself. The three lines say what to do.

**In both forms:**

- **Only the signs prove structure.** Agent text cannot contain `■` or `▸`.
  For a user who reads only the words, `breakEdgePhrases` also escapes the
  separators of `START OF REQUEST` and `END OF REQUEST` in agent text
  (`END\u{20}OF\u{20}REQUEST`; any letter case, `.`, `_` and `-` between the
  words, 0, 3, 4 and 5 for O, E, A and S), which an argument could otherwise
  place so that a client's soft wrapping puts them on a row of their own. It
  stops there: a list of spellings is never complete (`END/OF/REQUEST`, `END OF
  THE REQUEST`), and a broader rule would escape ordinary commands.
- **Quoting** (`quoteForPrompt`). Each argument and the working directory is
  shown in double quotes. Everything outside printable ASCII becomes a visible
  escape: `\n`, `\t`, `\"`, `\\`, and `\u{HEX}` for controls, ESC, DEL, bidi
  overrides, zero-width and non-ASCII look-alikes. The backtick is escaped too,
  so agent text can never open or close a code span or a fence. Two or more
  spaces in a row become `\s{N}`: padding cannot push the tail of an argument
  out of view, and requests that differ only in white space look different also
  in a client that collapses it. The escapes a request contains are explained
  (`legend`).
- **No unknown argument.** `run` refuses a call with an argument it does not know
  (`unknown-argument` in `checkRunRequest`), since the prompt could not show it
  and the transcript would. Effect drops such arguments, or names them in its
  error, before a handler sees them. So `run` is a tool with a raw JSON Schema
  (`Tool.dynamic`): its handler gets the arguments as they were sent.
- **Nothing is truncated.** A message over 3900 characters is refused before
  anyone is asked (Claude's documentation gives 4,000 for a form), and the
  agent is told to put a long script in a file the user can read, to shorten
  the arguments or to bind fewer secrets. About twenty secrets fit.
  `Approval` checks both lengths again for every kind of prompt.
- **Names are shown as they are** because they were validated first: env names
  (`[A-Za-z_][A-Za-z0-9_]*`) and references (`[A-Za-z0-9_.-]`).
- **The environment is stated** (X7): in the long form with the default
  variables listed (`MINIMAL_ENV_TEXT`), in the short form as "only basic
  variables such as PATH and HOME". Any `SECRETS_PASS_ENV` names that will pass
  through are part of the request, with the warning that they are not masked.
- **Where each secret comes from.** Each secret names its store: `from 1Password
  "Agents"`, or `from local store` with the time left (`(23h 59m left)`) and in
  the long form the expiry (`expires 2026-12-08 14:05 UTC (in 23 h 59 min)`).
  Times are UTC, rounded down to the minute, built from the listed number (never
  from text a store wrote); the time left is relative to when the prompt was
  rendered. The vault is the user's configuration, quoted anyway.
- **The local store's limit is stated.** While the local store is enabled,
  every prompt, also one that binds no secret, carries `LOCAL_STORE_TEXT`: the
  command, like any program running as the user, can read every secret in the
  local store, listed or not. In the long form a client may cut it off with the
  other explanations.
- **No value, ever.** Only names, references, store labels and times.
- **The box has its own name.** The last sentence on approving says which box to
  tick by the title in the form's schema (`kinds.ts`), which is what clients
  show: not `approve`, the property's key.

When changing the prompt: what the request decides is a part (`Part`) with a
short and a long text, an explanation is a fixed sentence after it, and the long
form's first three lines stay at 74 columns. An instruction about the ends of a
request names them with their sign. `src/approval/layout.test.ts`
renders all three prompts into an emulation of the dialog
(`test/support/claude-dialog.ts`): either every line of the request is whole on
the screen, or one of the two words the note names is not there. The test reads
those words from the note. The e2e and red-team parser
(`test/support/e2e/prompt.ts`) fixes the whole structure of both forms, and a
unit test compares the sample in the user documentation with the renderer.

The reply is decided by `decide` in `src/approval/Approval.ts`. The form has
one boolean, `approve`, with `default: false`, so a client that auto-accepts
with defaults cannot approve. Only `action: "accept"` with content exactly
`{ approve: true }` approves. Everything else maps to a fixed
`NotApprovedReason`: `unsupported` (the client declared no form elicitation:
nothing is sent), `declined`, `cancelled`, `not-confirmed` (`approve: false`),
`invalid-reply`, `timed-out`, `failed`, `withdrawn`
([4.3](#43-the-approval-gate)), and for a user who was never asked
`busy`, `leftovers`, `too-long` and `too-many`. Some clients decline or cancel by
themselves (a headless mode, a hook), and the reply does not say so: the texts
for those two name both and tell the agent to tell the user, not to ask again
(`BY_WHOM`, `TELL_THE_USER` in `src/mcp/errors.ts`).

The question goes through the call's `UserChannel`
([4.6](#46-how-a-question-travels)), which returns the reply as it came, so
`decide` is the one place that judges it. With a session, `elicit.ts` uses the
raw reverse client rather than `McpServer.elicit`, which would turn a content
mismatch into a `SchemaError` that quotes the reply (I8). The same
`Approval` service, with a different checkbox label (`OVERWRITE_APPROVAL`),
asks before an intake form may replace an existing secret (I6); that prompt
(`renderOverwritePrompt`) names the store, with the current expiry for a local
entry, and says whether the old version is kept (1Password's history) or not
(the local store).

### 4.3 The approval gate

An approved command runs as the user. The MCP client is an ordinary process
of the same user, and the server cannot tell who wrote a frame on its standard
input. If a second prompt were open while the command runs, the command could
accept it. So `Approval` (`src/approval/Approval.ts`) holds one gate, a
semaphore of one permit, per server (C6):

- `ask` takes the gate, asks, and releases it. The link approval uses it.
- `exclusively(body)` holds the gate around `body`, which gets an `Ask` that
  does not take it again. `run` lists, freezes, asks, resolves and executes
  inside it; `secret_request` looks an existing secret up again and asks about
  the overwrite inside it. What a prompt shows is therefore read after the
  wait, not before it.

The permit belongs to a scope from the step that takes it, so success,
failure and interruption release it, after the finalizers of `body` (which
kill a running command). Waiting is first come, first served, interruptible
and bounded by `APPROVAL_GATE_WAIT_SECONDS` (35); then the call ends with
`NOT_ASKED_TEXT.busy` and nobody was asked.

**One budget for the call.** The official MCP clients drop a request after 60
seconds by default, and whatever the server says later is lost: a refusal with
its reason, and in MCP 2026-07-28 even the prompt. On the way to the user a
call can wait for the gate, for the lock and for `op`, one after the other. So
these waits do not each have a time that must add up. `makeBridge` gives every
tool call a budget of `CALL_BUDGET_SECONDS` (45), and each wait ends when that
is used up, if not at its own limit (`withinBudget`,
`src/domain/callBudget.ts`). Ending `op` (1 second) and the sweep after it (3)
come on top. The gate's own limit is shorter, so that a call whose turn comes
late can still read what its prompt shows. The budget starts again with each
answer: the user's time is not the server's to count, although with a session
the client's clock runs on while the user reads. It never cuts off a store or a
command that has begun. The localhost form's requests, the store commands and
the timed sweep belong to no call and have none.

**Taking a prompt back.** In MCP 2026-07-28 no call is in flight while a prompt
is open ([4.6](#46-how-a-question-travels)). A client that gave up (its own
time limit, an interrupted turn, a dialog that crashed) tells the server
nothing, and its prompt would hold the gate for ten minutes. So a caller that
has waited its whole 35 seconds may take it back
(`UserChannel.withdraw`), if the user has had it for at least 30 seconds
(`APPROVAL_KEPT_SECONDS`): otherwise the user would lose a prompt that
has only just appeared, whenever two calls wait for the same one. The question
closes, its handler ends with `withdrawn` and leaves the gate, and the caller
that waited goes next. For that it waits 5 more seconds at most
(`APPROVAL_TAKEOVER_SECONDS`), and `busy` is the answer if the gate is not free
even then. An answer that comes too late finds no question (C7). With a session
the call is in flight, `withdraw` says no, and a cancelled call takes its prompt
with it.

**Order of locks.** The gate comes first, then the guard below. Nothing that
holds the guard asks, so the two cannot wait for each other. The wait of a
`secret_request` for its form (45 s) and the storing of an approved link do
not hold the gate; the sweep and the store commands never take it.

**Leftovers.** Before each prompt the gate asks the guard whether everything
earlier commands started is gone (`Guards.cleared`: true at once unless the
last sweep failed, else one more sweep). If not, nobody is asked.

**Request ids.** Effect numbers the requests a server sends 0, 1, 2 and so on.
A command could write accepts for the next few numbers just before it ends,
for the server to read once the next prompt is open. `unpredictableIds`
(`src/mcp/requestIds.ts`) wraps the protocol of the reverse client and puts 48
random bits on the wire instead, still a JSON number. A question of MCP
2026-07-28 has a handle of 256 random bits in its place.

The gate does not reach other servers: a command approved in another window
runs beside this server's prompts. One gate for all of them would let one
unanswered prompt block every session for ten minutes, and would still not
stop the user's other programs.

### 4.4 The exclusive guard

The non-dumpable flag protects the server, but it is reset on `exec`, so
children (both `op` and approved commands) are readable by any other process
of the same user. While `op` runs, its environment holds the provider token
and its memory the values it returns; while a command runs, its environment
holds that run's secrets. If two of these overlapped, one approved command
could read the other's. `makeGuard` in `src/guard/Exclusive.ts` prevents that.
`makeGuards` returns one guard instance and two decorators, `provider(p)`
and `runner(r)`: every provider (its `list`, `exists`, `resolve`, `put`,
`remove` and `sweep`) and the runner are wrapped with the same semaphore and
the same `flock`, so a local-store write, an `op` call and a run never
overlap, and neither do the store commands of [3.5](#35-the-store-commands).
For the local store the lock is also what orders writers: the store itself
does not lock.

1. Take an in-process semaphore (orders fibers of this server), then poll the
   per-user `flock` every 50 ms (orders all `secrets mcp` servers of the user,
   across chats and agents). Both waits can be interrupted and are together
   bounded by `USER_LOCK_WAIT_SECONDS` (45), measured on a monotonic clock, or
   by what is left of the tool call's budget
   ([4.3](#43-the-approval-gate)); then the call fails with `BUSY_HERE_TEXT` (the semaphore: this server is
   busy) or `BUSY_ELSEWHERE_TEXT` (the `flock`: another process of the user
   is).

   Every attempt chooses the directory anew, by the rules of
   [3.1](#31-startup): systemd removes `/run/user/<uid>` when the user's last
   session ends and makes a new one at the next login, and a server in tmux or
   in an editor's daemon lives on. A lock on the removed directory would exclude
   nobody who came later. The places used before stay open and are locked as
   well (`process/userLock.ts`), for the servers that have not noticed yet, and
   because a command can make the runtime directory look unsuitable by changing
   its mode. With all of them locked the choice is made once more, and the
   attempt starts over if it is another one: the directory may have changed
   between opening and locking. Places are compared by device and inode; an open
   descriptor keeps an inode from being used again. No directory at all, or no
   free descriptor, is `NO_LOCK_TEXT` at once.
2. **Sweep before** (`clearDescendants`, `src/process/reaper.ts`, Linux): kill
   and reap every descendant of the server. Because the server is a child
   subreaper, anything that escaped an earlier run with `setsid` or a double
   fork has been re-parented to it. The sweep only ever signals *direct*
   children (whose PIDs cannot be reused until reaped) and peels the tree top
   down. Whom to kill comes from a scan of `/proc`; that it is done comes from
   the kernel, when `waitid` fails with `ECHILD`: the server has no child, not
   even a dead one, and every descendant has one above it. A scan cannot say
   that. It takes milliseconds, and processes that fork and exit meanwhile
   slip through it, however many scans in a row find nothing; `hidepid` hides
   others. So a killed process is waited for until it is dead, and one stuck
   in the kernel (a dead network mount) makes the sweep fail. When nothing is
   left, which is the usual case, the sweep is that one system call. It gives
   up after 3 seconds. If it fails, the call fails with `STUCK_TEXT` and the
   guard is *tainted*. Neither sweep is ever interrupted: one that ran on
   after the lock is released would kill what the next holder starts.
3. Run the operation. Every 50 ms meanwhile, `tryLock` says whether the lock
   still counts, and takes it at a new directory too. If another process has
   that one, the operation is interrupted, swept like any other, and fails: a
   run with `RUN_LOST_TEXT` (it was stopped half-way, not "nothing was run"), a
   store call with `STORE_LOST_TEXT` as `unconfirmed`, since what it was storing
   may be stored.
4. **Sweep after**, also when the operation failed or was interrupted. If it
   fails, the guard stays tainted: the per-user lock is kept (other servers
   report "busy" rather than run `op` next to a leftover), and this server
   refuses every operation until a later sweep succeeds.

The `flock` is released by the kernel when the holder dies, however it dies.
A hostile same-user process can hold it forever; that denies service and
nothing else. On macOS the sweep is a no-op; only the process group is
killed.

### 4.5 The runner

`Runner.run` (`src/runner/Runner.ts`) re-validates everything it is given,
because the branded types are only a compile-time promise:

1. `validateRequest`: argv strings without NUL/lone surrogates, absolute cwd,
   timeout and output cap within the runner's own ceilings (1 day, 64 MiB),
   which sit far above the agent-facing limits.
2. `validateInjections`: X4 name, not provider-reserved (X3), unique, value a
   `Redacted` string without NUL or lone surrogate (S9).
3. `planMasking` (`src/runner/policy.ts`, S5): a sensitive value shorter than
   8 code points refuses the run; a non-sensitive one that short is injected
   unmasked and reported in `unmasked`; everything else goes into one
   `Masker` (which refuses values over 16 KiB, 32 KiB in total, or colliding
   with the mask token).
4. `checkCwdAtSpawn`.
5. `buildChildEnv` (`src/runner/env.ts`, X3, X7): a null-prototype object
   holding the `DEFAULT_PASS_ENV` variables that are set in the server's
   environment (`PATH`, `HOME`, `USER`, `LOGNAME`, `SHELL`, `LANG`,
   `LANGUAGE`, the `LC_*` categories by exact name, `TZ`, `TERM`, `TMPDIR`),
   plus the parsed `SECRETS_PASS_ENV` names, minus every provider-reserved
   name (`OP_*`), plus the injections, which win. Values stay `Redacted` until
   the platform spawner unwraps them.
6. Spawn (`childCommand`): `shell: false` (X1), `extendEnv: false`,
   `detached: true` (the child leads its own process group), stdin ignored
   (`/dev/null`), stdout and stderr piped (X2). What Bun calls a pipe is a
   socket, which Linux does not open again through `/dev/stdout`,
   `/dev/stderr` or `/dev/fd/N` (`ENXIO`); the tool's description says what to
   write instead. A real pipe takes `pipe2` through `bun:ffi` and a reader of
   our own: Bun's streams read one with a blocking call that holds a thread of
   its pool, so a few pipes that a process keeps open stop every other file
   access of the server.
7. Two fibers pump stdout and stderr into one `OutputCollector` each (mask,
   then cap; see [5](#5-output-masking)).
8. Wait for the exit, then at most `drainGrace` (500 ms) for the pipes to
   close; or, on timeout, kill the group (`SIGTERM`, then `SIGKILL` after
   `killGrace`, 2 s) and mark `timedOut`. Closing the scope kills whatever is
   left of the group, so a background process that kept the pipes open dies
   with the run (X5). The spawner waits for the group to be empty, and killed
   orphans, which the server has adopted as their subreaper, stay in it until
   they are reaped: `reapingSpawner` (`src/cli/spawner.ts`), around the
   platform's spawner for runs and `op` calls alike, does that meanwhile.
   Without it every run that leaves something behind would take 3 seconds
   longer. When the server ends, the group has less time
   ([3.4](#34-shutdown-and-signals)).
9. After an exit in time, and before the scope closes, look whether something
   the command started still runs (`isLeftRunning`, `src/process/reaper.ts`,
   passed in by `cli/layers.ts`): on Linux any living child of the server, which
   what the command left has become; on macOS the process group. If so, look
   again 50 ms later, since the last parts of a pipeline may be about to end by
   themselves. The answer goes into the result (`backgroundStopped`), nothing
   else depends on it.

Spawn errors are mapped to fixed-text errors (`mapSpawnError`), because the
platform's own messages quote the command line.

### 4.6 How a question travels

`Approval`, the link approval and the localhost form's link ask through one
port, `UserChannel` (`src/approval/UserChannel.ts`): ask and wait at most so
long, what the client can show, tell it that a form is done, take the question
back. A handler asks, waits and goes on in one fiber, with what it froze in its
memory and the gate held. `makeBridge` (`src/mcp/bridge.ts`) wraps the tool
registry and gives every call the channel its revision needs.

**With a session** (2025-11-25 and older) the server sends the client an
`elicitation/create` request of its own while the call waits
(`sessionChannel` in `src/approval/elicit.ts`).

**In MCP 2026-07-28** the server has no requests of its own. A call that needs
an answer ends with the question and a `requestState`, and the client sends the
same call again with both the answer and that state. The handler does not
notice. It runs in a fiber that belongs to the server, not to the call:

```mermaid
sequenceDiagram
  autonumber
  participant C as MCP client
  participant B as bridge
  participant H as run handler

  C->>B: tools/call run (id 1)
  B->>H: start in a fiber of its own
  H->>H: gate, list, freeze, render
  H->>B: ask
  B-->>C: result of 1: the question, handle H1
  Note over H: waits, holding the gate and what it froze
  Note over C: shows the prompt
  C->>B: tools/call run (id 2), answer, H1
  Note over B: spend H1, compare tool and arguments
  B->>H: the answer
  H->>H: resolve, run
  H-->>B: result
  B-->>C: result of 2
```

- **The state stays in the server.** `requestState` could carry it, signed or
  encrypted. But then a second process, or the same one twice, could accept
  the same approval; what was frozen would have to be written out and read
  back; and the gate could not be held. So it is a handle: 256 random bits
  that name a question in this process (`makeToken`, kept as a SHA-256 like an
  intake token). A server that has restarted knows no handle and says so;
  the user is asked only if the agent calls the tool again.
- **The first request that names a handle spends it**, in one synchronous step,
  before anything else is looked at. If the tool or the arguments differ from
  the first call's (`callDigest`: SHA-256 of the JSON with sorted keys), the
  handler is stopped. The protocol layer decodes a request's content before any
  handler sees it. `makeBridge` wraps that step (`payloadCodecs`), so a request
  that fails there, or that is for another method or for a tool there is not,
  spends its handle all the same.
- **What Effect refuses earlier spends nothing**: a request without valid
  metadata of a known revision, or for a method it does not know. The adapter
  gets such a request's `_meta` at most (`profileFromRequestMetadata`), never
  its `requestState`, so there is no place to do it without a second parser in
  front of Effect. It is harmless (C7): the request does nothing, and the
  question stays as it was.
- **Only the answer is read** from the second call, and what the client can
  show, which every call says for itself. If our key is missing among the
  answers, the question is asked again under a new handle, and its time limit
  goes on.
- **The call in flight owns the handler.** Cancelling it interrupts the fiber
  and waits for its finalizers, as with a session. While a question is open no
  call is in flight. Then the time limit, a waiting caller
  ([4.3](#43-the-approval-gate)) or the server's end stops the handler: the
  fibers belong to the scope of `layerStdio`.
- **Both ways share everything else.** A client may mix revisions on one
  connection; there is one gate, and a handle and a request id cannot stand in
  for each other.
- At most 16 questions are open (`MAX_OPEN_QUESTIONS`). The gate allows one
  approval and I1 eight forms; the rest is room for forms that are done while
  their client has not come back.
- **A client that gives up on a form leaves it pending**, since nothing tells
  the server: with a session the cancelled call ends the form, here it lasts for
  its own time (`SECRETS_INTAKE_TTL_SECONDS`, 10 minutes by default). Eight of
  them, and `secret_request` answers that too many are waiting; `run` is not
  affected, as a form does not hold the gate. A link approval that is given up
  on makes `secret_request` for that name answer `pending` until its time is
  over or another request takes it back
  ([4.3](#43-the-approval-gate)). Accepted: only a client that drops its own
  questions gets there, `secrets add` still works, and to end a form early the
  server would have to guess that nobody is typing into it.
- **A client that cannot show a question gets a tool result**, not the
  protocol's error `-32021` (missing client capability), which the
  specification asks for when a request needs a capability the call did not
  declare. `run` without form elicitation ends with `isError` and a fixed
  text, as in every older revision. A tool result reaches the agent, which can
  act on the text (tell the user, use another way); what a client makes of a
  protocol error is up to the client. And `secret_request` has an answer without
  any capability: how the user stores the secret in a terminal. Nothing runs
  either way.

## 5. Output masking

Masking (`src/masking`) replaces every occurrence of every known form of each
injected value in a command's output with `[secret:LABEL]`, where the label
is the reference (`NAME` or `NAME.field`). It is a safety net against
accidental prints, not a defence against a command that wants to leak: the
list of what it misses is in
[security.md](security.md#what-this-does-not-protect).

### 5.1 Which forms are searched

The list lives in one function, `rawPatterns` in `src/masking/patterns.ts`.
How each form is written is in `src/masking/encodings.ts`. For a value `v`,
and again for `v` with surrounding ASCII whitespace trimmed (when that is
still at least 8 code points):

| Form | Searched in |
|---|---|
| raw UTF-8 | output as is, percent-decoded view, JSON-unescaped view, percent-decoded then JSON-unescaped view |
| `v` with `+` for every space, as form-urlencoding writes it | percent-decoded view, percent-decoded then JSON-unescaped view |
| both of these with every non-empty subset of `v`'s own literal `%XX` sequences decoded (at most 4 such sequences) | percent-decoded view |
| JSON string escaping as `JSON.stringify` writes it | output as is |
| base64 and base64url at byte offsets 0, 1 and 2, with and without a trailing newline: the full groups, the characters whose bits come only from the value, and the final group with padding | output as is |
| base64 of the value at the start of the data, wrapped at 76 and 64 columns | output as is |
| hex, lower and upper; hex wrapped at 60 columns | output as is |
| percent-encoding: URI-unreserved kept (upper and lower hex), every byte escaped (upper and lower), form-urlencoded | output as is |
| each line of a multi-line value, when 16 bytes or longer after trimming | output as is, JSON view |
| every 16-byte window at every byte offset, for values of 24 bytes or more | output as is, JSON view |

The JSON-unescaped view decodes any mix of `\uXXXX` and short escapes, so it
catches JSON printed by Go, Python or PHP, not only JavaScript. The
percent-decoded view decodes `%XX` in either case, so it catches a print that
escapes any subset of bytes. That is what makes one pattern enough for every
encoder: they differ in the characters they leave alone (`~`, `*`, `/`, `!`,
...), in the case of the hex (`curl --data-urlencode` writes lower case) and
in the space (`%20`, or `+` in a form), and only the space is left after
decoding. JSON text in a URL or a form body (`payload=%7B%22text%22...`) is
decoded twice, first `%XX`, then the JSON escapes. The percent-encoded forms
that are also searched in the output as is cover the one thing a decoded view
cannot: a stray `%` right before the value. Patterns shorter than 8 bytes are
never used (`MIN_PATTERN_BYTES`).

### 5.2 How one chunk passes through

```mermaid
flowchart TD
  chunk["chunk from pipe"] --> byte["next byte"]
  byte --> ring["store in ring"]
  ring --> widen["extend a region<br/>that cut a character"]
  widen --> main["main<br/>automaton"]
  widen --> pv["percent view<br/>automaton"]
  pv --> pj["its JSON view<br/>automaton"]
  widen --> jv["JSON view<br/>automaton"]
  main --> match{"match<br/>ends here?"}
  pv --> match
  pj --> match
  jv --> match
  match -- "yes" --> region["add region: widen to<br/>characters, merge"]
  match -- "no" --> fin
  region --> fin["finalize bytes now<br/>out of reach"]
  fin --> emit["emit Text and<br/>Token segments"]
  emit --> more{"more bytes<br/>in chunk?"}
  more -- "yes" --> byte
  more -- "no" --> cap["OutputCap: add<br/>whole segments"]
  cap --> done["end of stream: UTF-8<br/>check, else re-mask, re-cap"]
```

The pieces, in `src/masking/Masker.ts` and its helpers:

- **Automata.** `build` splits every pattern of every secret into four
  byte-level Aho-Corasick automata (`src/masking/automaton.ts`): one for the
  output as is, one for the percent-decoded view, one for the JSON-unescaped
  view and one for the percent-decoded view JSON-unescaped. Matching is
  linear in the input whatever the patterns are, and each state reports the
  longest pattern ending there and its labels (several secrets may share a
  value).
- **Decoded views** (`src/masking/views.ts`). Each view decodes the byte
  stream and remembers, for every decoded byte, the span of input bytes it
  came from, so a match in a view becomes a region over the escapes that
  produced it.
- **Hold-back.** A byte is final once no later match can start at or before
  it. `reach` is 3 (UTF-8 widening) plus the largest of: the longest main
  pattern, `3 × longest percent pattern + 3`, `6 × longest JSON pattern + 36`,
  and, for the view decoded twice, `3 × (6 × longest pattern + 36) + 3` (about
  300 KB for the largest value accepted). The stream keeps the last `reach`
  bytes in a ring and releases position `q` when position `q + reach` has
  arrived (`finalizeUpTo`). The decision for each byte depends only on the
  bytes seen, never on chunk boundaries, so any chunking gives the same output
  as masking the whole stream at once (S3).
- **Regions and tokens.** Overlapping or adjacent matches of any form or
  secret merge into one region; the region becomes one token per distinct
  label in it, left to right, so no byte of any match survives.
- **Whole characters.** A region that would start or end inside a UTF-8
  character (a byte window can) is widened by up to 3 bytes on each side to
  whole characters, so masking valid UTF-8 keeps it valid (S2).
- **Token safety** (`src/masking/tokens.ts`, `trimForTokens`). The output is
  unmatched input plus tokens, so a pattern must never be completable by the
  bytes of a neighbouring token. Pattern edges that equal a token's head or
  tail are stripped; a pattern that would contain or lie inside a token is a
  collision. A collision in a required form refuses the run
  (`SecretCollidesWithMaskToken`); in an extra form it is dropped.
- **Mask, then cap** (S4). The cap (`OutputCap`, `src/masking/cap.ts`, 16 KiB
  per stream) only ever sees finished segments. A token that does not fit is
  dropped whole; text is cut at a character boundary. After the cap is hit,
  further output is drained and discarded unmasked (it is never emitted).
- **Invalid UTF-8.** A tool result needs a string. If the capped bytes are not
  valid UTF-8, `OutputCollector.end` (`src/runner/output.ts`) decodes them
  lossily and then masks and caps the text *again*, because a U+FFFD could
  complete a value that itself contains U+FFFD.

### 5.3 Limits and refusals

`refuseUnmaskable` runs before any pattern is built: a label must match
`LABEL_PATTERN`; a value must be at least 8 code points
(`MIN_MASKABLE_LENGTH`); at most 16 KiB per value and 32 KiB for all values of
one run (`MAX_MASKABLE_VALUE_BYTES`, `MAX_MASKABLE_TOTAL_BYTES`). The size
limits exist because building the matcher costs roughly 15 ms per KiB of value,
synchronously, on the server's only thread (comment on `SecretTooLargeToMask`).
The runner maps each refusal to `UnmaskableSecret`, which names the secret.

What masking cannot catch is listed in security.md; in short, any
transformation not in the table above (base32, reversal, compression, other
stacked encodings, hex with separators), and any copy shorter than 16 bytes.
Non-sensitive values shorter than 8 characters, and `SECRETS_PASS_ENV`
values, are not masked at all.

## 6. Secret intake

`secret_request` lets the agent ask the user for a secret it needs, without
the value ever passing through the model. The user types it into one of two
forms, chosen from the client's declared capabilities (`channelFor` in
`src/mcp/intake/capabilities.ts`):

- **`app`** when the client declares the MCP Apps extension
  (`io.modelcontextprotocol/ui`) with the MIME type
  `text/html;profile=mcp-app`: a form rendered inside the chat.
- **`url`** otherwise, when the client declares URL-mode elicitation: a link
  to a page served by `secrets` on `127.0.0.1`.
- **`none`**: no session is created and no provider call is made; the tool
  returns fixed instructions for adding the secret by hand in each enabled
  store, the default first: `secrets add NAME [--field F]...` in a terminal
  for the local store, an item in the configured vault for 1Password.

Form-mode elicitation is never used to collect a value (I8); it is used only
for the yes/no approvals: the overwrite approval and the link approval.

**Where it goes** (I11). The user chooses the store and, for the local
store, the lifetime in the form; see [6.8](#68-choosing-the-store-and-the-lifetime).

**Links.** Instead of typing a value, the user can link a field to a field of
an item that already exists in 1Password (a secret reference,
`op://vault/item/field`), in a vault their configuration allows
(`SECRETS_LINK_VAULTS`, L4). Only 1Password has a reference syntax; the local
store has none, so a link is never stored there. The form offers linking
only while the selected store has a syntax and the client can show the link
approval (form-mode elicitation); the user must choose "link" for a field
whose text starts with the store's prefix (L2). A submit that carries a link stores nothing: the
session moves to `confirming`, the token is spent, and the user is asked a
**link approval** (L1). The approval is always asked inside a tool call the
client has in flight, never unprompted: the App's `secret_submit` call
(6.2), or a `secret_request` call for the localhost form (6.3). How a link is
stored and resolved is in [7.2](#72-how-1password-maps-onto-it).

### 6.1 The `secret_request` handler

`makeRequestHandler` in `src/mcp/intake/request.ts`, in order:

1. `parseRequestArgs` (`src/mcp/intake/args.ts`): `name`, `fields` (default
   `["value"]`, at most 16, distinct) and a non-empty `reason` (at most 1000).
   Any other key, including any attempt to set sensitivity or to name a link,
   is refused: the user decides those in the form (S5, L1). The arguments are
   parsed by hand, never Schema-decoded, so no error can quote them.
2. `chooseChannel`.
   - `finishLink` (L1, localhost): if a localhost session of this name was
     submitted with a link and is waiting for its approval, and no other call
     is asking it, this call claims it (`IntakeSessions.claimLink`), asks the link
     approval (`askLinkApprovalInTurn`, `src/mcp/intake/link.ts`), settles
     the session and returns its outcome. If another call is asking it, or
     the approval gate (4.3) was not free in time (the claim is then given
     back), the result is `pending` with fixed text. Otherwise the call goes
     on below.
     Sessions of the MCP App channel are never claimed here (they are
     created without `linkClaimableByRequest`): their approval belongs to
     the App's own `secret_submit` call, so another `secret_request` can
     neither take nor cancel it.
3. The pending cap: at most 8 sessions (`MAX_PENDING_INTAKES`, I1).
4. `checkOverwrite` (I6): a metadata-only `secrets.find` across every
   store. A name held more than once is refused here (P5). If the secret exists,
   its listed fields name the item's other known fields (`removedFields`),
   and the user is asked through the form-mode approval whether the form may
   replace it (`renderOverwritePrompt`, naming the store, and for a local
   entry its current expiry). That happens under the approval gate (4.3),
   after a second lookup, so the prompt shows what is there at that moment; a
   request for a new secret does not take the gate. Any answer but an
   explicit yes ends the call with the secret untouched. In MCP 2026-07-28 a
   second call brings the answer, so the channel is chosen again from what that
   one declares; if it is another, the call ends without a form.
5. `createSession` (`IntakeSessions.create`), with `overwrite` only if
   approved, the storage offer (every enabled store, or for an overwrite
   only the store that holds the secret, so an overwrite never moves it),
   and `linkApproval` only if the client declared form elicitation (the
   session then offers linking for a store that has a syntax).
6. Present the session: `presentApp` or `presentUrl` (below).

The result's `status` is one of `stored`, `pending`, `declined`, `cancelled`,
`expired`, `exists` or `failed`, with the name and field names and, while
pending, `expiresAt` (the form's expiry). A `stored` result also carries
`provider` and, for the local store, `storedUntil`, and its text tells the
agent that after that time the secret can no longer be used and the user has
to store it again. After a link approval, `declined` means the user did not
approve it and `failed` means they did but the store failed (a link's target
could not be checked); neither stores anything, and no result names a
reference (I2, L3). A refused overwrite (step 4) is a non-error result that creates
nothing: `declined` for a decline or `approve: false`, `cancelled`, `expired`
for the approval timeout, and `exists` for an invalid reply, a failure, or
when nobody was asked (4.3); a client without form elicitation gets an error
saying the secret exists and this client cannot ask to replace it. Every text the model gets
(`src/mcp/intake/messages.ts`) says whether anything was stored and that it
must never ask for a value in chat.

### 6.2 MCP App channel

```mermaid
sequenceDiagram
  autonumber
  participant M as Model
  participant H as MCP host
  participant F as App iframe (form)
  participant S as secrets mcp
  participant P as Chosen store

  M->>H: secret_request(name, fields)
  H->>S: secret_request
  S->>S: create session and its key pair
  S-->>H: pending + _meta token, public key
  Note over H: I5: _meta kept<br/>from the model
  H-->>M: pending (no token)
  H->>S: resources/read
  S-->>H: App HTML
  H->>F: render iframe
  F->>H: ui/initialize
  H-->>F: result (origin pinned)
  H->>F: tool-result with _meta
  F->>F: trial encryption, mount form
  Note over F: user types, picks<br/>store and lifetime
  F->>F: encrypt fields and storage
  F->>H: secret_submit(token, sealed)
  Note over H: I12: ciphertext only
  H->>S: secret_submit
  S->>S: decrypt, validate (S5, S9, L2, L3, I11)
  opt a field is a link (L1, 1Password only)
    S->>S: confirming, token spent
    S->>H: link approval (form)
    Note over H: the user reads<br/>each reference
    H-->>S: approve
    S->>P: op item list (link vault)
  end
  S->>P: put: entry file, or op item create (stdin)
  P-->>S: ok
  S-->>H: stored
  H-->>F: stored
  F->>H: ui/message: name, outcome
  H-->>M: user stored NAME
```

- `presentApp` returns immediately with `status: "pending"`. The session,
  token included, travels only in the result's `_meta["secrets/intake"]`
  (`secretRequestResultMeta`), never in `content` or `structuredContent`,
  which core MCP lets clients show to the model (I5). The MCP Apps
  specification says hosts keep `_meta` out of model context; it does not
  require it, which is why security.md lists the host as out of scope.
- Every result of `secret_request` that is not an error has its text twice: in
  `content`, and as `message` in `structuredContent` (`statusResult`). Some
  clients, Claude Code among them, give the model only `structuredContent` when
  there is one, and the text says what to do next. The results of
  `secrets_list` and `run` are the same JSON in both, and errors have only
  `content`.
- `secret_submit`, `_meta.ui` of `secret_request` and the App's resource are
  listed only for a client that says it supports MCP Apps, as that
  specification asks (`intakeTools`). Otherwise Claude Code tells the model
  that the user cannot see the tool's view, which is true and beside the
  point. The core specification forbids a tool list
  that varies by connection, not one that varies by what a request itself
  says, and in 2026-07-28 the capabilities come with each request. Clients may
  keep a list only as long as the server allows, and it allows nothing
  (`ttlMs: 0`, `cacheScope: "private"`, Effect's default, which a test holds).
- `secret_submit` is declared with `_meta.ui.visibility: ["app"]`, so hosts
  hide it from the model. It also requires the token, since a host might not
  enforce visibility. Its arguments are parsed by hand (`parseSubmitArgs`);
  every malformed shape gets one fixed answer, and unknown, used, expired,
  cancelled and confirming tokens are indistinguishable (I5). Its
  arguments are exactly `{token, sealed: {enc, ct}}` or `{token, cancel:
  true}`. Its `structuredContent` is `{status: "stored", provider,
  storedUntil?}`, `{status: "declined" | "failed" | "cancelled"}`,
  `{error: "invalid", fields}` or `{error: "gone" | "exists" |
  "unavailable"}`: the localhost answers without a proof, since the App talks
  through the host, not HTTP. A storage choice the session did not offer is
  `{error: "invalid", fields: {}}` and keeps the session. The form shows
  anything else, and any transport error, as sent but not confirmed; so a
  store that may have happened (`unconfirmed`, 6.4) has no
  `structuredContent`.
- **What the App sends is encrypted for the server** (I12), because the client
  relays it and may log it. `src/domain/sealedSubmit.ts` is the format, used
  by both sides; `src/domain/hpke.ts` is the part of HPKE (RFC 9180) it
  needs, on WebCrypto alone: base mode, DHKEM(P-256, HKDF-SHA256),
  HKDF-SHA256, AES-128-GCM, one message per encapsulation.
  - `IntakeSessions.create` makes a key pair for a session of this channel
    (`IntakeRequest.sealed`). The private key is not extractable, lives in the
    session's entry and is dropped when the token is spent or the session
    ends. The public key goes to the App as `submitKey` in
    `_meta["secrets/intake"]`, base64url of the 65-byte uncompressed point.
  - The App checks the key strictly (`decodeSubmitKey`; WebCrypto alone would
    also take a compressed point) and encrypts a trial it throws away. Only
    then does it mount the form. Otherwise it shows a fixed text and takes no
    input (`src/ui/mcp/cannotEncrypt.ts`); it names `secrets add NAME`, or
    the 1Password item to make when only that store is enabled.
  - A submit is the JSON of `{fields, storage}`, padded with spaces, which
    JSON ignores, to a multiple of 4096 bytes. `info` is
    `secrets-intake/v1 sealed-submit`, `aad` is the token. `sealed` is
    `{enc, ct}` in base64url: the ephemeral public key, and the ciphertext
    with its tag. Each submit has a new ephemeral key.
  - `parseSubmitArgs` refuses any other shape, a plain `fields` included,
    before the token is looked up: a malformed call has one answer, whatever
    its token (I5). So anyone can make the server decode 2 MiB; that takes some
    15 ms. `IntakeSessions.submitSealed` opens the rest under the session's
    lock; what does not open, or is not exactly a
    submission, is `{error: "invalid", fields: {}}`, logged as refused with
    no reason. The token stays live, as after any failed validation: whoever
    holds it could end the session with a cancel anyway. The decrypted bytes
    are parsed by the same `parseSubmittedFields` as the page's body, which
    turns values and references into `Redacted`, and are then overwritten; the
    strings `JSON.parse` made of them cannot be.
  - Up to 2 MiB of ciphertext is accepted, more than the largest form there
    is: 16 fields of 16384 characters, each up to 6 bytes in JSON, are
    1.5 MiB.
- **A submit with a link** (L1) is answered from the same call: the server
  validates it, moves the session to `confirming` (the token is spent), asks
  the link approval of the same client inside that call, settles the session,
  and returns `stored`, `declined` (anything but an approval, including a
  timeout, a client that cannot show it, and the session expiring first),
  `failed` (approved, but the store failed), the error `exists`, or nothing
  the form could read (`unconfirmed`, 6.4). After the
  token is spent a failure is always `failed`, never the retryable
  `unavailable`. The App waits up to 65 minutes for such a call and shows
  "Approve the link prompt in your client" meanwhile. In MCP 2026-07-28 the
  call ends with the question, which is for the host to ask. A host that
  passes that result on to the App has confirmed nothing, and the form says so
  (`endsTheCall` in `src/ui/mcp/main.ts`).
- The App never makes requests of its own; everything goes through the host
  by `postMessage`. Its document carries a `<meta>` CSP that allows exactly
  its one script and one style by hash, `font-src 'none'` and
  `connect-src 'none'` (`scripts/build-ui.ts`). The resource declares no
  `ui.csp`, so the host applies its most restrictive default
  (`intakeAppResourceMeta`).
- The App embeds no font. That default (SEP-1865) has no `font-src`, so a
  host following it would block an embedded `data:` font, and the
  specification has no way to ask for `data:` fonts alone:
  `ui.csp.resourceDomains` lists origins and is applied to scripts,
  styles, images and media as well as fonts, and declaring any `ui.csp`
  turns the reference construction's `connect-src` from `'none'` into
  `'self'`. Embedding them anyway would add 103 KiB to every resource read
  and leave a CSP violation per font in the host's console. The App's font
  stacks (from the shared `styles.css`) name Public Sans first and fall
  through to the system fonts.
- The bridge (`src/ui/mcp/bridge.ts`) is a small hand-written implementation
  of the MCP Apps `postMessage` protocol. It accepts messages only from
  `window.parent`; after the `ui/initialize` handshake it pins the host's
  origin and accepts and addresses messages only to it; it accepts nothing
  but responses before the handshake; it never logs. See
  [11](#11-decisions-and-trade-offs) for why it is not the SDK.
- Only the first `tool-result` counts; a later one cannot swap the session.
- When the form reaches `stored` or `cancelled`, it tells the conversation
  through `ui/update-model-context` and `ui/message` with fixed wording: the
  secret's name and the outcome, nothing else.

### 6.3 Localhost channel

```mermaid
sequenceDiagram
  autonumber
  participant M as Model
  participant C as MCP client
  participant S as secrets mcp
  participant B as Browser tab
  participant P as Chosen store

  M->>C: secret_request
  C->>S: secret_request
  S->>S: session, listener
  S->>C: URL elicitation
  Note over C: URL shown to<br/>the user only
  C->>B: user opens link
  C-->>S: accept
  B->>S: GET /s/TOKEN
  S-->>B: page + page key
  Note over B: user types
  B->>S: POST hello (c1)
  S-->>B: ready + proof
  B->>B: verify proof
  B->>S: POST submit (c2, fields, storage)
  S->>P: put: entry file, or op item create
  P-->>S: ok
  S-->>B: stored + proof
  S-->>C: stored (within wait)
  S->>C: elicitation complete
  C-->>M: stored
```

- `presentUrl` gets the URL from `IntakeServer.urlFor`, which starts the
  listener if needed. The URL contains the token, so it is `Redacted` and
  goes only into the URL-mode elicitation, which the client shows to the
  user.
- The elicitation waits until the session's expiry. A decline, cancel,
  timeout, failure or an interrupted tool call cancels the session. If the
  form was already done by then, its outcome is reported instead: a client may
  answer only when the user says that they are done, and in MCP 2026-07-28
  Claude Code does.
- The page is on 127.0.0.1, so the link opens only on the computer the server
  runs on; the client may be on another one (SSH, a container). The server
  cannot tell, so the message with the link always says it, with a way the
  offered stores allow (`withoutLink` in `src/mcp/intake/messages.ts`:
  `secrets add NAME`, or the 1Password item). When the form then ends unused,
  the agent is told to look with `secrets_list` before it asks again.
- That message has four lines of at most 74 columns (`urlElicitationMessage`):
  what the link is for, where it opens, what to do otherwise, and to open such
  links only from this prompt. Claude Code's dialog shows four lines, each cut
  at the right edge, and only the first line's worth of a message without line
  breaks ([4.2](#42-the-approval-prompt)). Where a long name or a list of
  fields leaves no room, a shorter text of the same meaning takes the place; a
  command is whole or not there. The agent gets the whole way after a
  no, for the user who asks.
- After an accept, the call waits for the outcome for at most
  `SECRETS_INTAKE_WAIT_SECONDS` (default 45, at most 50, below common 60-second
  tool-call timeouts), then returns `pending`. The session lives on either
  way, and a background fiber sends `notifications/elicitation/complete` when
  it ends (MCP 2026-07-28 has no such notification).
- Some clients accept when they open the link, some only when the user says
  that they are done, and Claude Code does so in MCP 2026-07-28 ("I'm done,
  continue"); after `pending` the agent has stopped. The page cannot see
  which, so every end state of the local page says all of it (`PAGE_TEXT` in
  `src/ui/form/text.ts`): go back to the client, confirm there if it waits,
  tell the agent to go on if it has stopped. The form in the chat says none
  of this (`IntakeHost.inChat`): there is no page to leave, and the App
  tells the conversation what happened.

**A submit with a link** (L1). The page's POST cannot wait for the approval
(the listener's idle timeout is 30 seconds; the approval may take 10
minutes), and the server must not elicit without a tool call in flight. So:

1. The POST validates the submit, moves the session to `confirming` (the
   token is spent, I1, I5) and answers HTTP 202
   `{"status":"confirming","proof"}`, proven like any outcome (I10). The page
   clears its inputs and says to approve the link in the MCP client, and to
   confirm there first if the client is waiting for the user.
2. The approval is asked inside a `secret_request` call:
   - the call still waiting on this session (`IntakeSession.next` reports
     `confirming`), which claims it, asks it and returns the final outcome;
   - otherwise the next `secret_request` call for the same name
     (`finishLink`, 6.1). The `pending` text tells the agent to make that
     call when the user says they linked a field.
3. If no call comes, the session expires with its TTL and stores nothing.

The agent therefore decides only when the prompt appears, never what it
says or what the user answers.

```mermaid
sequenceDiagram
  autonumber
  participant M as Model
  participant C as MCP client
  participant S as secrets mcp
  participant B as Browser tab
  participant P as 1Password (op)

  B->>S: POST submit (c, link)
  S->>S: confirming, token spent
  S-->>B: 202 confirming + proof
  alt the first call still waits
    S->>C: link approval (form)
  else it returned pending
    M->>C: secret_request (same name)
    C->>S: secret_request
    S->>C: link approval (form)
  end
  C-->>S: approve
  S->>P: op item list (link vault)
  S->>P: op item create (stdin)
  S-->>C: stored
  C-->>M: stored
```

### 6.4 The session state machine

`src/intake/IntakeSessions.ts`. A session is created pending (`open`: the
form is open and its token is live) and ends in exactly one outcome. A valid
submit that carries a link moves it to `confirming` instead of storing.

```mermaid
stateDiagram-v2
  [*] --> pending: create
  pending --> pending: invalid, unavailable or unconfirmed
  pending --> stored: store ok
  pending --> exists: already exists
  pending --> cancelled: cancel or shutdown
  pending --> expired: TTL elapsed
  pending --> confirming: valid submit with a link
  confirming --> stored: approved, store ok
  confirming --> exists: approved, already exists
  confirming --> failed: approved, store failed
  confirming --> unconfirmed: approved, may be stored
  confirming --> declined: not approved
  confirming --> cancelled: cancel or shutdown
  confirming --> expired: TTL elapsed
  stored --> [*]
  exists --> [*]
  cancelled --> [*]
  expired --> [*]
  declined --> [*]
  failed --> [*]
  unconfirmed --> [*]
```

`cancelled` covers the user's Cancel in either form, a URL elicitation that
is declined, cancelled, times out or fails, a `secret_request` call
interrupted while its URL prompt is open, and the server shutting down.

Who moves a session:

| Transition | Triggered by |
|---|---|
| `create` | `secret_request` (6.1) |
| pending to stored, exists, pending, confirming | a submit: the page's POST or the App's `secret_submit` |
| pending to cancelled | the form's Cancel (by token: `cancel` for the page, `cancelSealed` for the App; each knows only its own sessions), `session.cancel` from `secret_request` (URL prompt refused or interrupted), shutdown |
| confirming to stored, exists, failed, unconfirmed | `LinkApproval.settle(true)`: the user's explicit approval, asked by `secret_submit` (App) or a `secret_request` call (localhost) |
| confirming to declined | `settle(false)`: any other answer, a client that cannot show the approval, the asking call being cancelled |
| confirming to cancelled | `session.cancel` or shutdown (the page's Cancel has only the spent token, so it gets `gone`) |
| either to expired | the session's TTL |

- **Identity.** The token is 32 bytes from the platform CSPRNG
  (`SecureRandom.layerWebCrypto`), unpadded base64url (43 characters).
  Sessions are indexed by SHA-256 of the token, so a lookup hashes the
  candidate first and compares digests with `timingSafeEqual`; candidates over
  256 characters hash a fixed dummy (`src/intake/token.ts`).
- **Single use.** The first successful store ends the session; a valid
  submit that carries a link spends the token at once (I1).
- **Retry without retention.** A submit that fails validation, or whose store
  is `unavailable` (a locked password manager, say), leaves the session
  pending so the user can correct or retry. The value is not kept; the page
  sends it again.
- **A store that may have happened** (`SinkUnconfirmed`; I2). The session stays
  open, so the user can look in 1Password and try again; if the secret is
  there, the retry ends as `exists` (or replaces it again, for an overwrite).
  From then on `unavailable` is answered as `unconfirmed`, and every outcome
  but `stored` and `exists` is `unconfirmed`, since `cancelled`, `expired` and
  `failed` tell the agent that nothing was stored. A session that is shut
  down during a store ends the same way.
- **Confirming (L1), a deliberate exception to "no retention".** A valid
  submit with at least one link stores nothing. The session leaves the token
  index (`open`) for a separate set (`confirming`), so its token answers like
  an unknown one (I5), and it holds the validated fields until it is
  settled: typed values as `Redacted`, references as parsed `LinkReference`.
  This is the only place intake keeps what the user submitted beyond one
  request: the user cannot resend it (the token is spent), and the approval
  may take minutes. What it holds is dropped when the session ends, whatever
  the outcome, and is never written anywhere. The session exposes it only as
  a `LinkProposal` (names and references, never values) through
  `PendingLink.claim` (the in-flight caller) and `claimLink(name)` (the next
  `secret_request`, localhost sessions only). A claim is exclusive, so the user is asked at most once;
  the claimed `LinkApproval.settle(approved)` stores under the session lock,
  uninterruptibly, only for `true`. Confirming sessions count toward the cap
  of 8 (I1). The approval is raced against the session's outcome, so expiry,
  cancel or shutdown withdraws the open prompt; a settle after the session
  ended returns that outcome and stores nothing.
- **Serialized submits.** Each session has its own one-permit semaphore;
  a submit checks under it that the session is open and its time not over, and
  again after opening what the App sealed, which takes time. So two concurrent
  submits can never both store, and nothing is stored for a session that ended
  meanwhile. Expiry and cancellation take the same lock, so
  they wait for an in-flight store. `submit` and `cancel` are uninterruptible:
  a store that started is always recorded, even if the HTTP client goes away.
- **Indistinguishable endings.** An ended session is removed from the index
  at once, so an unknown, expired, used or cancelled token takes the same path
  (a hash-indexed miss) and gets the same answer (I5).
- **Validation** (`src/intake/validate.ts`, `validateSubmission`,
  `checkStorage`). The storage choice must be exactly `{provider}` for a
  store that does not expire or `{provider, ttlSeconds}` for one that does,
  naming a store the session offered, with a whole number of seconds within
  that store's policy (any value in range, not only the form's presets);
  anything else is `invalid` with no field named, stores nothing and keeps
  the session (I11, I1). On localhost that is HTTP 400
  `{"error":"invalid","fields":{},"proof"}`. The submitted keys must equal
  the session's fields; each entry is exactly
  `{ value: string, sensitive: boolean }` or exactly `{ reference: string }`
  (L2: never a mix, and a link is never inferred from a value); a value is
  non-empty, at most 16384 code units, without NUL or unpaired surrogate
  (S9), and at least 8 code points when the user marked it sensitive (S5). A
  reference is handled as `Redacted` until the sink's syntax parses it
  (trimming, the strict grammar and the allowlist, L3, L4); a session that
  does not offer linking refuses every link. Problems are fixed codes per
  field name (`required`, `too_long`, `invalid_characters`, `too_short`,
  `unexpected`, `invalid_reference`, `link_not_allowed`); a key that is not
  even a valid field name is never echoed.
- **Store.** The sink is `sinkLayer` in `cli/layers.ts`:
  `SecretRegistry.put(provider, ...)` into the store the user chose, with the
  chosen lifetime for the local store, through the guard, so the store takes
  the per-user lock only once the user has submitted (or approved the link),
  never while they type or decide. The registry refuses a name the other
  store holds, ignoring ASCII case (P5), and fails closed if the other store
  cannot be listed; to the form that is `unavailable`, whose text for the
  local store says that a locked 1Password can be why. The sink exposes the
  enabled stores (`providers`, `defaultProvider`), each store's reference
  syntax (`referencesFor`) and passes links to `put`. `SecretAlreadyExists` becomes `exists`;
  `LinkFailed` becomes `LinkTargetFailed`; `ProviderUnavailable` with the
  reason `unconfirmed` becomes `SinkUnconfirmed`; every other failure becomes
  `unavailable` (before the token is spent) or `failed` (after it). Causes
  are never logged. The localhost `stored` reply stays exactly `{status,
  proof}`; the store and lifetime go only to the tool result.

**Listener lifetime** (`src/intake/IntakeServer.ts`, I7). The localhost
server starts on the first `urlFor` and stays bound until the latest expiry
of every URL it has handed out, answering `gone` for ended sessions; then it
stops. It deliberately does not stop when the last session ends: a page left
open would otherwise talk to whatever process binds the freed port next. A
later request starts it again on a new ephemeral port. After binding, the
reported address is checked to be `127.0.0.1` with a real port, or the server
closes and fails.

### 6.5 The localhost HTTP handler

`makeHandler` in `src/intake/http.ts` is one handler with no router. Every
request goes through the same checks in a fixed order:

```mermaid
flowchart TD
  req(["request"]) --> h{"Host exactly<br/>127.0.0.1:PORT?"}
  h -- "no" --> r403a["403"]
  h -- "yes" --> p{"one of<br/>our 3 paths?"}
  p -- "no" --> r404["404"]
  p -- "yes" --> m{"method?"}
  m -- "other" --> r405["405"]
  m -- "GET" --> nav{"top-level<br/>navigation?"}
  nav -- "no" --> r403b["403"]
  nav -- "yes" --> page["page, or<br/>gone page"]
  m -- "POST" --> post{"same origin,<br/>JSON, size ok?"}
  post -- "no" --> r4xx["403, 415,<br/>400 or 413"]
  post -- "yes" --> body{"body<br/>well formed?"}
  body -- "no" --> r400["400"]
  body -- "yes" --> sess{"session<br/>pending?"}
  sess -- "no" --> gone["404 gone"]
  sess -- "yes" --> act["answer<br/>with proof"]
```

Why the order matters: each step refuses on less information than the next,
and session state is consulted last. A request not addressed to us (DNS
rebinding uses another Host name; `localhost` is refused too), not on one of
our paths, or not from our own origin is refused before its token is looked
up. Such a request therefore learns nothing about any session, and a real,
ended or unknown token are told apart only after every header check has
passed (I3, I5).

Details worth knowing:

- Step 1 inspects what the platform adapter normalizes away: on Node, the raw
  request-target and duplicate `Host`/`Origin`/`Content-Type`/`Content-Length`
  headers; on Bun, the absolute `Request.url`. Any other request source is
  refused.
- Step 2 accepts exactly `/s/<token>`, `/s/<token>/hello` and
  `/s/<token>/cancel`: no query string, no trailing slash, token characters
  `[A-Za-z0-9_-]` only. Step 3 allows `GET` and `POST` on the page path and
  only `POST` on the other two; everything else is a 405 with `Allow`.
- A `GET` does not consume the token. `Sec-Fetch-Site: cross-site` is allowed
  on `GET`, because the user follows the link from a chat client.
- A `POST` needs `Origin` exactly `http://127.0.0.1:PORT` (missing and `null`
  are refused) and `Content-Type: application/json`, so a cross-site HTML form
  cannot send one without a CORS preflight, and `OPTIONS` is a 405. The page
  posts with `mode: "cors"` (`src/ui/local/main.ts`), the one mode in which
  the Fetch standard sends the page's origin with a `no-referrer` POST; in
  `same-origin` mode Firefox and WebKit send `Origin: null`, which is refused.
- Every response, including errors, carries `Cache-Control: no-store`,
  `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, same-origin COOP and CORP, and a CSP with a fresh
  per-response nonce, `font-src data:` (the embedded fonts),
  `connect-src 'self'`, `form-action 'none'` and `frame-ancestors 'none'`
  (I4). No CORS headers, ever.
- Platform bounds back the handler up (`LISTEN` in
  `src/intake/IntakeListener.ts`): 30-second idle timeout, 16 KiB of headers,
  a 2 MiB body backstop.
- Nothing in this handler logs, and no response contains a submitted value,
  the token or the page key.

### 6.6 The page authenticates the server

The localhost page must not send values to anything but the live server, even
after `secrets` has exited and another process has taken its old port (I10).
The protocol is in `src/intake/proof.ts` (server) and `src/ui/proof.ts` with
`src/ui/local/protocol.ts` (page):

- Each session has a 256-bit **page key**. The server embeds it only in the
  page it serves, in a JSON data block that the page script reads once and
  removes, then imports as a non-extractable, verify-only WebCrypto HMAC key.
  It never appears in a URL, a log or a tool result.
- Every reply that reports an outcome carries
  `proof = base64url(HMAC-SHA-256(key, "secrets-intake/v1" LF purpose LF challenge LF result))`,
  where the purpose is `hello`, `submit` or `cancel`, the challenge is 32
  fresh random bytes the page chose for that request, and the result is
  `ready`, `stored`, `confirming` (HTTP 202: a submit with a link, L1),
  `exists`, `unavailable`, `unconfirmed` (HTTP 504: the page shows it as it
  shows a missing answer), `cancelled` or `invalid:` with the sorted
  `field=problem` pairs.
- **Submit**: the page first posts `/hello` with a fresh challenge. Unless a
  200 `{status: "ready", proof}` verifies, it sends nothing: a network error
  or a wrong proof is `NotRunning`; a `gone` reply is `Gone`. Only then does
  it unwrap the values (`toWireFields` is passed as a thunk) and post the
  submit with a second fresh challenge. A reply whose status, body and proof
  do not all agree is `Unconfirmed`: the values may have arrived, and the page
  says it could not confirm the store, never that nothing was stored.
- `gone` replies carry no proof, because proving them would require telling
  unknown tokens apart from ended ones (I5).

Binding purpose, challenge and result into the message means a proof for one
request is useless for another, so a listener that echoes or replays can
neither collect values nor make the page claim an outcome.

### 6.7 One form, two hosts

The form is one React component, `IntakeForm` (`src/ui/IntakeForm.tsx`).
Both documents mount it with `mountIntake` (`src/ui/browser/mount.tsx`).
React only draws it; what it does is decided outside React, in
`src/ui/form/`:

| File | Holds |
|---|---|
| `model.ts` | The Model, the messages, the host events and the effects, as plain data. |
| `update.ts` | `update(props, model, message)`: pure; returns the next Model and the effects it asks for (submit, cancel, tell the host, move the focus). |
| `store.ts` | Holds the Model, in one private variable, runs those effects and waits for the expiry. A submit that fails, throws or dies is `Unconfirmed`. |
| `viewState.ts` | `viewState(session, model)`: what is drawn, derived from the Model with no typed value in it (I9). The component reads it from the store with `useSyncExternalStore`. |
| `checks.ts`, `storage.ts`, `text.ts` | The checks on a field, the store choice, every fixed text and how agent text is made inert. |
| `valueControl.tsx` | The input and the textarea a typed value goes through (I9). |
| `fields.tsx`, `storageChoice.tsx`, `notices.tsx`, `result.tsx`, `parts.tsx` | The parts of the view: functions of the session, the `ViewState` and `send`. |

What differs between the two hosts is only:

| | Localhost page | MCP App |
|---|---|---|
| Entry | `src/ui/local/main.ts` | `src/ui/mcp/main.ts` |
| Where the props come from | JSON data block written by `renderLocalPage` | `_meta["secrets/intake"]` of the relayed tool result |
| Submit (`IntakeHost`) | `submitWithProof` over `fetch` to its own URL | `tools/call secret_submit` through the bridge |
| Cancel (`IntakeHost`) | `cancelWithProof` (`POST /cancel`) | `secret_submit` with `cancel: true` |
| On the wire | plain JSON over `127.0.0.1`, after the server has proved itself | encrypted for the session's key (I12): the values are unwrapped in the submit Effect and leave it as ciphertext |
| Server authentication | HMAC proofs (I10) | none (no HTTP; the host relays the public key) |
| CSP | response header with per-response nonce | `<meta>` with script and style hashes |
| Fonts | embedded Public Sans and Roboto Mono (`font-src data:`) | none embedded: system fonts |

**Text controls** (I9). Every typed value is `Redacted` in the Model, in
messages and in effects, and is unwrapped only to fill its own control, to be
checked, to count its lines, and in the host's submit. React is never given
one, for two reasons:

- It writes a controlled input's `value` into the DOM as an attribute (a
  textarea's as its text). So `ValueInput` and `ValueTextarea` render
  uncontrolled elements: the event handler turns the typed text into a
  `Redacted` at once, and a layout effect writes the element's `.value`
  property. Base UI's own `Input` keeps the raw text in React state, so the
  form does not use it.
- It keeps the props and hook state of an earlier render (each fiber's
  `alternate`), so a Model it was given, `Redacted` values
  included, would stay reachable after the form has dropped it. So the view
  gets a `ViewState`, and the text controls get the store's `readValue`, which
  they call in that layout effect and whose answer they do not keep.

A control is written when it appears, when it is disabled or enabled, and when
`written` changes: `update` counts there, per field, each change of the value
that was not typed into the field's own control (a paste taken by the form,
Clear, an outcome). Not when anything else is drawn: a password manager may set
the text of several controls first and only then send each one's `input` event,
and writing the Model's value to the others in between would undo it. And only
when the text differs, so typing never moves the caret or breaks an input
method's composition.

Values are dropped after any final outcome and on `pagehide`, but kept on
`visibilitychange` so the user can switch to their password manager to copy a
value. `mountIntake` subscribes to the store and empties every text control in
the same call, before React draws the change (a page that is going away may
never get to). Then only a submit that is still under way holds what it sends. The engine
itself remembers the text of the last regular expression that matched
(`RegExp.input`), and the checks match values, so the store matches an empty
text once it holds no value. `src/ui/memory.browser.test.ts` looks for typed
values in heap snapshots of both documents.

**Names as keys.** The agent chooses the field names, and `constructor` is a
valid one. What the Model keeps per field is read with `own` (`model.ts`),
never by plain indexing, which would find what every object inherits.

**A refused submit.** Whether the form's own checks or the server refuse it,
`update` asks for the focus on the first field with a problem, in the order
they are drawn, by the field's name only: on its control or, for an open link
choice, on the first option (which chooses nothing, L2). The control has
`aria-invalid` and names its error in `aria-describedby`, so a screen reader
reads both there. The live region also says how many fields need attention,
since after Enter in such a field the focus does not move; the server's
refusal shows a notice, which is an alert. A mouse press on Store or Cancel
does not take the focus (`keepFocus`): leaving a field shows its problem, which
would move the button away before the click. The focus is the page's own
affair: the App sends its host nothing about it.

**Behaviour.** Every field starts as
"Secret" (masked, at least 8 characters); the user can untick it for a
username. Agent-written text (name, field names, reason) is rendered only as
text, with control and bidi characters replaced by U+FFFD (`src/ui/form/text.ts`).
For an overwrite, the form repeats that the whole item is replaced and lists
the fields known to be removed. A field is a single-line `<input>`, which
would drop the line breaks of a pasted value without a word, so the field's
`paste` handler cancels a paste whose text has a line break before its end
(`isMultiline`) and sends its canonical form (`PastedLines`,
`canonicalValue` from `src/domain/lines.ts`): the field becomes a
multi-line field (`multiline`). While it is secret and hidden it renders no
text control at all, only a focusable row (`.multiline-summary`, "Hidden
value, N lines") with Reveal and Clear that takes a paste too; revealed or
not secret it is a `<textarea>` (at most 12 rows, `wrap=off`) whose Enter is
a line break and whose paste is the browser's own (inserted at the caret).
Clear (`ClearedField`) returns it to an empty single-line input. The submit
sends `submittedValue`, the canonical form, and the checks run on it. In link
mode the paste is cancelled and only the field's name is sent
(`PastedLinesIntoReference`): the field keeps its reference and shows "A reference is one line." until it is edited. The MCP
App reports its height from the document's bounding box, so the frame
follows the textarea when it appears and goes. There the textarea has one
fixed height, whatever it holds: a height that followed the text would tell
the client how many lines it has (I12). The clipboard text goes no
further than the paste handler and the field. The store and lifetime pickers are described
in [6.8](#68-choosing-the-store-and-the-lifetime).

**Look.** The components in `src/ui/components/ui/` are shadcn/ui's
`base-mira` style on Base UI, as its registry ships them (`components.json`
says which), reduced to the parts the form uses. Three differ on purpose:
`input.tsx`, `checkbox.tsx` and `radio-group.tsx` are the registry's classes
on native controls. Base UI draws a checkbox or radio as a `<span>` beside a
hidden input, and native ones keep the keyboard behaviour, the labels and
the roles in one element with no script. The store and the lifetime are
native selects (`native-select.tsx`, the registry's own), whose list the
browser opens above the page: Base UI's `Select` draws its list inside the
document, where the App's frame would clip it, and injects a `<style>`. The
link choice is a radio group, not a select: it is required, nothing is
preselected (L2), and both answers have to be readable without opening
anything. The agent's reason is drawn as a quotation, with a bar at its left
edge that no text or notice of the form's own has. Icons are lucide's, always
hidden from assistive technology. `src/ui/styles.css` holds the colours of
both schemes (the system's, or the one the App's host names in `data-theme`),
the few rules no utility class can express, and the box of the outcome, which
the documents' static messages draw without React.

**The build step.** `scripts/build-ui.ts` bundles the two entries with
`Bun.build` (browser target, `production` conditions, IIFE, minified),
compiles the stylesheet, and writes `src/ui/generated/assets.ts`
(git-ignored) with three strings: `STYLES`, `LOCAL_SCRIPT` and
`MCP_APP_HTML`. The server imports them through `src/ui/index.ts`, so the
compiled binary embeds both documents and reads no file at runtime. React,
Base UI, Tailwind and lucide are root `devDependencies`: `src/layering.test.ts`
fails if the server can reach one of them.

**Styles.** Tailwind compiles `src/ui/styles.css` in that script, the way its
Vite plugin does (`@tailwindcss/node` and the `Scanner` of
`@tailwindcss/oxide`), for the class names in the `src/ui` files the bundler
read and in nothing else, so a word in a test or a document adds no rule. Its
output uses cascade layers, `@property` and `color-mix()`: the form needs
Chrome 111, Safari 16.4 or Firefox 128, or later.

**Fonts.** The form is set in Public Sans (`--font-sans`) and, for names,
commands, paths and values (`--font-mono`), Roboto Mono, so it looks the same
on every machine and in the documentation's screenshots. Both are embedded in the
localhost page, never fetched (the MCP App embeds none: see
[6.2](#62-mcp-app-channel)): the build reads the woff2 files of the pinned
`@fontsource-variable/public-sans` and `@fontsource-variable/roboto-mono`
(root `devDependencies`, build inputs only), takes each face's rule from the
package's own `wght.css`, and puts `@font-face` rules with
`data:font/woff2;base64,...` URLs in front of the compiled styles in the
page's stylesheet (`STYLES`; I4: `font-src data:`). The App's stylesheet is
the compiled styles alone. Only the weight axis in normal style is embedded (the
form's one `<em>` is slanted by the browser): Public Sans's Latin and
Latin Extended subsets (weights 100 to 900) and Roboto Mono's Latin subset
(100 to 700), about 76 KiB of woff2, 103 KiB as base64. Each
face keeps its `unicode-range`, so text outside the subsets (an agent's
reason may be in any script) falls back to the system fonts at the end of
each stack. Roboto Mono is one entry in `EMBEDDED_FONTS` and the first
family of `--font-mono`; dropping it is those two lines and the dependency.
The notices and licenses of the fonts and of every package in the bundles
are in `THIRD_PARTY_NOTICES.md`
([Build and release](#10-build-and-release)).

**What the build refuses.**

- A bundle or stylesheet that could close its inline element early. React DOM
  holds the text of an empty script element in one string literal; its `<`
  are written as `\x3C`, the same string without a tag
  (`escapeEmptyScriptLiteral`). Any other `</script` fails the build.
- A bundle that mentions `eval`, storage, cookies, history state, React's
  devtools hook or `window.name` writes (`assertNoEval`), or, for the App,
  that makes requests of its own.
- A bundle that makes HTML or code from text, sets an inline handler or
  style, or holds a URL (`scripts/ui-safety.ts`). Library code that contains
  such text without the form ever reaching it is on a list: the exact code
  around it, how often it occurs, and the reason. It is taken out before the
  check, and one more or one fewer than counted fails the build. Our own
  sources are checked without the list, and may not create a `<style>` or
  `<script>` either.
- A stylesheet with an `@font-face` of its own, any `url(` in the page's
  stylesheet other than an embedded woff2 font, any `url(` at all in the
  App's, or anything that could hide one (`assertStylesSafe`). Tailwind's
  selectors need backslashes (`.sm\:p-5`): one before ASCII punctuation is
  allowed, since it can spell no name; every other escape outside a string
  fails the build. So does any control character but a tab and LF: a CR or a
  form feed ends a string in CSS, so the check would read on in the wrong
  place.

It also records a hash over every input
file and the Bun version (`scripts/ui-source-hash.ts`: every bundled file,
every stylesheet and font file, `node_modules` included, all of `src/ui` and
`src/domain`, the build scripts, Tailwind's own packages by version,
`tsconfig.json`, `package.json` and `bun.lock`); the integration test
`src/ui/assets.bun.test.ts` and the release build fail on stale output. Every
package script that needs the documents runs `build:ui` first. The build's
string checks are a cheap first line; the guarantee is the browser tests'
runtime guards (I9) and the CSP (I4).

### 6.8 Choosing the store and the lifetime

Where a typed secret is kept, and for how long, is the user's choice (I11).
No `secret_request` argument names a store or a lifetime (`parseRequestArgs`
refuses `provider`, `ttl` and every other unknown key), and nothing in the
agent's text preselects one.

```mermaid
flowchart TD
  req(["secret_request(name, fields, reason)"]) --> exists{"name held<br/>by a store?"}
  exists -- "more than once" --> amb["refused: ambiguous (P5)"]
  exists -- "no" --> all["offer: every enabled store,<br/>configured default selected"]
  exists -- "by one" --> ow{"overwrite<br/>approved? (I6)"}
  ow -- "no" --> kept["secret untouched"]
  ow -- "yes" --> pin["offer: only that store"]
  all --> form["form: the user types values,<br/>picks a store and,<br/>for the local store, a lifetime"]
  pin --> form
  form --> submit["submit: fields + storage"]
  submit --> chk{"offered store?<br/>lifetime whole seconds<br/>within its policy?"}
  chk -- "no" --> inv["invalid: nothing stored,<br/>session stays open (I1)"]
  inv --> form
  chk -- "yes" --> put{"registry.put:<br/>other store holds<br/>the name?"}
  put -- "yes" --> ex["exists: nothing stored"]
  put -- "no, local" --> lf["entry file,<br/>expires at now + lifetime"]
  put -- "no, 1Password" --> op["op item create<br/>or edit, on stdin"]
```

- **The offer** (`StorageOffer`, `src/intake/ports.ts`) is fixed when the
  session is created (`sessionStorageFor`, `src/intake/sessionRequest.ts`)
  from the sink's enabled stores: one or two entries with distinct ids, each
  with its label, its location (1Password's vault), its expiry policy (the
  local store only) and whether it takes links, plus the default store. For
  an overwrite it holds only the store that has the secret.
- **The form** (`src/ui/form/storage.ts`, `storageChoice.tsx`) shows the store
  picker only when two stores are offered, and the lifetime picker only while
  the selected store expires: the presets (1 hour, 24 hours, 7 days,
  `LOCAL_TTL_PRESETS_SECONDS`) within the policy, plus the configured default,
  which is selected (`lifetimeChoices`). There is no free-form duration. Each
  picker is a select: it looks the page's value up among the choices it offers
  and sends that choice, or nothing. Each store has a fixed sentence
  (`src/ui/form/text.ts`): the local store is "Kept on this computer for up to
  24 hours. On Linux the system may delete it earlier, when you log out or
  restart. Any program running as you can read it, including every command you
  approve and an AI agent with its own shell.", plus "For a credential
  that would do real harm if leaked, choose 1Password." when 1Password is
  offered too; 1Password is "Kept in 1Password, in the vault ... until you
  delete it." The form names stores by fixed text per id, never by the offer's
  label, and refuses a session whose expiry policy is outside T4's bounds.
- **The submit** carries `storage: {provider}` or `{provider, ttlSeconds}`;
  the server checks it against the session's offer (`checkStorage`,
  [6.4](#64-the-session-state-machine)) and the sink stores into that store
  ([6.4](#64-the-session-state-machine), Store).

## 7. The provider abstraction

### 7.1 The interface

`SecretProviderService` in `src/provider/SecretProvider.ts`:

| Member | Contract |
|---|---|
| `info` | Constant, no backend call: `id` (`local` or `onepassword`), the fixed `label`, `location` (1Password's vault; `undefined` for the local store), `expiry` (the `ExpiryPolicy` of a store whose entries expire, else `undefined`) and `removable`. |
| `list` | Metadata only, sorted by name: names, fields with a sensitivity hint (may be empty), last change and `revision` (C4; for `resolve` only, never shown); with `info.expiry`, also `expiresAt` per entry, and no expired entry. An entry no run can use has no revision: `unusable` (it failed its checks) or `duplicate` (the store holds the name twice, P5). Makes no call that returns a value (S8). |
| `exists(name)` | Metadata only (S8). An expired entry does not exist. |
| `resolve([{ ref, link, revision }])` | Everything one approved request reads from this store, at once: per field its value, `Redacted`, and whether it is sensitive, in the order asked, or one error. The only value-returning operation; called only after approval (C2). `link` and `revision` are what the prompt was built from (a reference or `null`; the entry's revision as listed); a difference fails with `SecretChanged` (C4). A linked field reads exactly one field of the item it links to and is always sensitive (L4, S5). Errors: `InvalidInput`, `SecretNotFound`, `FieldNotFound`, `SecretAmbiguous`, `ProviderUnavailable`, `LinkFailed`, `SecretChanged`, and for an expiring store `SecretExpired` and `SecretUnusable`. |
| `put(name, fields, { overwrite, links?, ttlSeconds? })` | Store; values reach the backend over stdin or into an owner-only file, never argv (S6). Without `overwrite`, an existing name fails with `SecretAlreadyExists` (I6). `links` stores fields as links (L1); each target is checked with metadata-only calls first (S8), failing with `LinkFailed`. `ttlSeconds` is required, within `info.expiry`, exactly when the store expires entries, and refused otherwise (`InvalidInput`). An overwrite sets a new lifetime and revision. |
| `remove` | Delete a secret, or `undefined` (1Password: deleting stays in 1Password). Present exactly when `info.removable`. |
| `sweep` | Delete expired entries and a crash's temporary files, or `undefined` when nothing expires. Never reads a value. |
| `references` | The provider's reference syntax for links (`{ label, prefix, example, parse }`), or `undefined` when linking is off or the store has none (the local store). `parse` trims, applies the strict grammar and the allowlist, and never quotes its input (L3, L4). Intake parses every submitted reference with the selected store's syntax. |
| `childEnvDenylist` | The provider's own environment variable names or `PREFIX_*` patterns; stripped from every child and refused as injection targets or pass-through names (X3). |

Every provider re-validates its inputs at the boundary (`checkName`,
`checkRef`, `checkPutContent`, which re-parses each link's reference with the
provider's own syntax), because a branded type can be forged with a
cast (P2, P3), and fails with `InvalidInput` before touching its backend.
`checkExpectation` and `checkTtlSeconds` do the same for the frozen
expectation and the lifetime. `put` also refuses no fields, duplicate field
names and empty values. It does not enforce S5's minimum length; intake and
`run` do. Errors carry fixed text and validated names only.

**The registry** (`SecretRegistry`, `src/provider/Registry.ts`) is the only
way the rest of the server reaches the providers; `cli/layers.ts` builds it
over the guarded, enabled providers, in `SECRETS_PROVIDERS` order. The rules
that span stores live there and nowhere else:

- `list` asks every provider; one that cannot be listed fails the whole
  listing (closed: without it nothing can say a name is not held twice).
  Each listed secret carries its `provider`. A name two providers hold,
  compared ignoring ASCII case, is returned from both, each marked
  `ambiguous` (P5): never hidden, never merged. An entry its provider marks
  `duplicate` is `ambiguous` too, and nothing past the registry knows the
  difference.
- `listAvailable` is for showing only (`secrets_list`, `secrets list`). It
  asks every provider and returns a `Listing`: `complete` with `secrets`, or
  `partial` with the providers that `answered`, the secrets `found` there and
  the `unlisted` providers, each with its own error. The two have no secrets
  under the same name, so a caller has to say which one it means, and `run`
  and every save use `list` or `find`, which have no partial answer.
- Where `list`, `find` or `put` fails because one of several providers could
  not be listed, the error is `StoreUnread`: it names the store, says why that
  stops the call, quotes the provider's fixed text and says what the user can
  do. With one provider it is that provider's own error. A refusal of the
  guard (busy, leftovers) is about this process, not a store: `cli/layers.ts`
  tells the registry so (`stopsEveryCall`), and it ends any listing at once,
  as it is, without another wait for the lock.
- `find(name)` is the listing narrowed to one name: `none`, `one` or
  `ambiguous`.
- `resolve`, `put` and `remove` take a provider id and go to that provider
  only; one that is not enabled is `InvalidInput` (`storage`). So `run`
  reads from the store frozen with its request and never consults the other
  one (C4). `resolve` takes an id with each request and calls each provider
  once.
- `put` lists every other provider first and refuses a name one of them
  holds, ignoring case, whatever `overwrite` says: a secret is never moved
  or shadowed. If another provider cannot be listed, nothing is written. Two
  servers can still create a clash between the check and the write; it is
  then listed as ambiguous and refuses every run.
- `sweep` runs each provider's `sweep`; a failure is logged with fixed text
  and retried at the next interval.
- `childEnvDenylist` is the union of every provider's, plus the reserved
  names given to `make`: `cli` always passes `OP_*`, also with 1Password off
  (X3).

With one provider the cross-store rules cannot apply and the registry
behaves exactly like that provider (`layerFromProvider`, used by tests).

The contract every provider must meet is executable: `test/support/provider-contract.ts`
is one suite run against the in-memory provider (also with an expiry
policy), the local store in a private temporary directory, 1Password through
a fake `op`, and (opt-in, `SECRETS_LIVE_OP=1`) the real `op`. For an
expiring store it adds an expiry section under `TestClock`. For a CLI-backed
provider it also proves from the recorded argv that `list` and `exists` make
only metadata calls (S8), that no canary ever appears in argv (S6), and that
hostile input is rejected before any call (P2, P3).

### 7.2 How 1Password maps onto it

`src/provider/onepassword/OnePassword.ts` and the pure mapping in
`src/provider/onepassword/mapping.ts`:

- **A secret is an item** titled `NAME` in the one configured vault, which
  `SECRETS_VAULT` names by its ID or its name. `op` is given that name as
  written, and every item it lists must be in a vault of that ID or, ignoring
  case, that name (`confined`): one item elsewhere refuses the listing, of a
  link vault too, since `op` may take a name for another vault than we do.
  Items whose title is not a valid secret name are invisible. Two items with the same
  title make the name unusable: `list` shows the first, marked `duplicate`
  and without a revision, and logs a warning; `run` refuses it before the
  prompt and `put` fails with `SecretAmbiguous` (P5).
- **A revision** (C4) is the item's ID and `version`, `<id>.<version>`
  (`revisionOf`, `src/provider/onepassword/schema.ts`). `resolve` reads the
  item by that ID, and `checkShown` holds what `op` returns against the
  revision, the name, the vault and the link state the prompt was built from.
- **A field is a field label.** `NAME.field` looks up the field labelled
  exactly `field` (case-sensitive). Empty fields do not count; no match is
  `FieldNotFound`, two non-empty matches are `SecretAmbiguous`. `NAME` means
  the field `value`; on an API Credential or Password item without a `value`
  field it falls back to the category's primary secret (`credential`,
  `password`; `labelsToTry`). A Login has no primary: `NAME` alone is
  `FieldNotFound`, so use `NAME.password`. Fields whose label is not a valid
  field name (such as the built-in `notesPlain`) cannot be referenced.
- **Sensitivity** comes from the field type: `STRING`, `EMAIL`, `URL`,
  `PHONE`, `DATE`, `MONTH_YEAR`, `MENU`, `ADDRESS` and `REFERENCE` are not
  sensitive; every other type, including unknown ones, is (fail closed).
- **Listing hints without reading.** `op item list` returns no fields, so
  `put` writes one tag per field, `secrets/field/<name>/<concealed|text>`,
  and listing reads those tags. Items made by hand have no tags; their hints
  come from the category (Login and Database: `username`, `password`; API
  Credential and Password: `value`). Hints can be wrong; `resolve` is
  authoritative.
- **Creating.** `categoryForShape` picks the category: `username` (text) plus
  `password` (concealed) is a Login; a single concealed `value` is an API
  Credential using its built-in `credential` field; anything else is a Secure
  Note with custom fields labelled by name (its only built-in, `notesPlain`,
  is not a valid field name, so labels cannot collide). A field uses a
  category's built-in only when its sensitivity matches the built-in's native
  type. Field types are `CONCEALED` when sensitive, else `STRING`. The item is
  sent as a JSON template on stdin to `op item create -`, with one hint tag
  per field in `--tags`.
- **Links** (L1-L4). A linked field is stored as one tag on the item
  titled `NAME` in the configured vault:
  `secrets/link/<field>/<N>x<hex>`, where `<hex>` is the lowercase hex of
  the UTF-8 reference and `<N>` the length of `<hex>` in decimal (no leading
  zero). Hex because `/` nests tags, case folding is unknown and commas
  cannot go through `--tags`; the length because a tag cut short (by a store
  that limits tag length, say) would otherwise leave hex that may spell a
  shorter, different, valid reference: a length that does not match makes
  the link invalid. The tag is at most 450 characters. Tags ride on `op item
  list`, so reading links is metadata-only (S8). The reference parser (`src/provider/onepassword/reference.ts`)
  accepts `op://VAULT/ITEM/FIELD` and `op://VAULT/ITEM/SECTION/FIELD`, each
  segment 1 to 100 characters of `[A-Za-z0-9 _.-]`, without edge spaces,
  without two spaces in a row (they are easy to miss), not only dots
  and not starting with `-`; the scheme in any case (stored
  lowercase); at most 200 characters after trimming; the vault in
  `SECRETS_LINK_VAULTS` (matched exactly) and never the configured vault. Only
  the parser constructs a `LinkVault`, the only other vault `itemCommand`
  accepts. Because `SECRETS_VAULT` may be a vault ID and a link vault its
  name, every link-vault listing is also checked item by item: an item whose
  own vault ID or name is `SECRETS_VAULT` (ignoring case), or whose vault ID
  is the configured vault's ID when known, fails the link (`not-allowed`),
  when storing and when resolving. A tag read back is hostile: it is decoded, re-parsed with the full
  grammar and allowlist, and any failure makes the field an invalid link,
  listed as such and refusing every run. A link tag wins over a stored field
  of the same label; a link tag and a hint tag for one field, or two link
  tags for one field, make the link invalid; any `secrets/` tag turns off the
  category fallback for hints. Hint and link tags are both managed: an
  overwrite drops the old ones and writes new ones. With no stored fields
  the item is a Secure Note with `fields: []`.
- **Storing a link** happens only after the user's link approval: under the
  guard lock, `put` lists each target's vault (`op item list --vault <link
  vault>`, metadata only) and requires exactly one item whose ID or title is
  the reference's item segment and that carries no link tag itself (one hop);
  the field is checked only when the link is resolved. Then it writes the
  item as above. Failures are `LinkFailed` with a fixed reason naming the
  secret and field, never the reference; a `vault-not-found` from a link
  vault is `unreachable`, never the `SECRETS_VAULT` text.
- **Resolving** reads whole items: `op item get --vault V --format json
  --reveal -- <id>`, once per item however many of its fields a request
  binds. Not `--fields`: `op` fetches the whole item for it all the same,
  and returns only the first of several fields with one label, ignoring
  case, so an ambiguity would go unseen (P5). Decoding (`OpItem`) wraps every
  value in `Redacted`, and `resolve` returns only the fields asked for.
- **Resolving a link** never uses `op read`: the configured vault's listing
  (to check that the item still has the link, C4), the target vault's listing
  (to find the one item by ID or exact title), then the target as above, its
  fields filtered by exact label and, when the reference has one, by section
  label or ID. A field names its section by ID only, and the label is in the
  item's `sections` (`sectionNames`). Both are decoded loosely (any JSON), so
  section information in an unexpected shape makes a sectioned link
  `field-not-found` and never breaks plain reads. Missing,
  ambiguous (P5), unreachable, a target that is itself a link (`chain`) and
  an `OTP` field (`unsupported-field`) fail with `LinkFailed`. The value is
  always sensitive.
- **Overwriting** (I6) edits the existing item in place
  (`op item edit <id>` with a full template on stdin), so the item keeps its
  ID and category and 1Password keeps the previous version in its history.
  The template replaces the item's fields, so fields the form did not ask for
  are removed; on a Login overwritten with a single `value`, the username and
  password built-ins remain, empty. The user's own tags are kept, except tags
  containing a comma, which cannot go through `--tags` and are dropped.

Which `op` calls are made:

| Operation | `op` invocations | Returns values? |
|---|---|---|
| the first of any | `op --version`, once per process | no |
| `list`, `exists` | `op item list --vault V --format json` | no |
| `resolve` | `op item get --vault V --format json --reveal -- ID`, once per item | yes, only after run approval |
| `put` (new) | the listing, then `op item create --vault V --tags=... -- -` | stdout may echo values: drained unread |
| `put` (overwrite) | the listing, then `op item edit --vault V --tags=... -- ID` | stdout drained unread |
| `put` with links | additionally, before writing: `op item list --vault L --format json` per link vault `L` | no |
| `resolve` with links | the listing, then `op item list --vault L --format json` per link vault, then `op item get --vault L --format json --reveal -- TARGET_ID` per target | yes, only after run approval |

So a `run` with any number of fields of one item makes two calls: a listing
before the prompt and one `op item get` after it. Each call may be one the
1Password app asks the user to approve.

How argv is built so that values and agent strings cannot misbehave in it:
there is exactly one place that builds `op item` argv (`itemCommand`). It
always appends `--vault` with the configured vault or a `LinkVault` from the
reference parser (P1, L4). Of a link nothing else reaches argv: its item is
matched against the listing, its section and field against the item (P3).
Positional arguments are only
item IDs taken from `op`'s own output and checked against `OP_ITEM_ID_PATTERN`
(26 lowercase alphanumerics), or `-`, and always follow `--` (P3).
Agent-derived strings appear only as a flag value, and only after validation
(field names in the `--tags` of a store). Values go only to stdin, inside a `Redacted`
template (S6).

`src/provider/onepassword/OpCli.ts` runs `op`:

- `op` must be `MIN_OP_VERSION` (2.33.0) or newer: before it, `op item edit
  --tags` adds to an item's tags instead of replacing them, so an overwrite
  would leave the old link tags (I6). `itemCommand` asks `op --version` before
  the first call, and again only while the answer was not good enough. A beta
  of 2.33.0 comes before it. The command needs no session and no approval.
- A call without input is spawned directly, so the server is `op`'s parent:
  the 1Password app ties an approval to the process that called `op`. A call
  with input (a store) runs a constant `/bin/sh` script, `cat | "$0" "$@"`
  with `op` and its arguments as positional parameters, because `op` reads a
  template from a FIFO only. What Node and Bun give a child for stdin is a
  socket: with one, `op` finds no data, and `op item edit` is reported to
  change nothing and exit 0. If `cat` cannot start or stops early, the script
  kills its process group while the pipe is still open (S6). If it fails
  because `op` ended without reading everything, `op`'s exit status counts.
- It inherits the server's environment (it needs its own credentials) with
  `OP_ENV` on top, whatever the user set: `OP_CACHE=false`; `OP_DEBUG=false`
  (debug output could go over the stderr cap); `OP_INCLUDE_ARCHIVE=false`.
  `OP_*` variables that are set to nothing are left out: we count them as not
  set, while `op` takes an empty `OP_CONNECT_HOST` beside an empty
  `OP_CONNECT_TOKEN` for a Connect server.
- `op` starts `op daemon` with its first call, also with `OP_CACHE=false`
  (seen with 2.44.0 and 2.32.0): a process in a session of its own, with
  `op`'s environment, that ends itself after 24 hours without use. The guard's
  sweep kills it on Linux; the next call works beside the stale
  `op-daemon.sock` it leaves in `XDG_RUNTIME_DIR`. macOS has no sweep, so it
  stays there.
- stdout is capped at 32 MiB and stderr at 64 KiB while streaming; exceeding
  either kills `op`.
- stderr is only sorted into fixed kinds (`classifyStderr`) and then dropped,
  because it can contain values. Each kind has its own fixed text that says
  what to do (`provider/onepassword/unavailable.ts`), quoted word for word in
  the troubleshooting page, which a unit test checks. Anything not recognised
  is `failed`, with the exit code.
- `list`, `exists`, `resolve` and `put` each have 45 seconds for all their `op`
  calls together (`OP_DEADLINE_MS`): time enough to reach a fingerprint
  reader, and less than the 60 seconds some MCP clients give a request.
  Waiting for the guard's lock is not part of it. The three that only read
  also end with the tool call's budget ([4.3](#43-the-approval-gate)), and so
  does what `put` reads before it writes; the write does not, since one that is
  stopped may be there or not. `op` runs in a process group of its own; when the time is up, or on interruption, the group gets
  `SIGTERM`, then `SIGKILL` after 1 second.
- Once `op` was given something to store, only its own exit status says that
  it stored nothing. When the time is up, a signal ends `op` or the script, or
  the output is over its cap, the failure is `unconfirmed`: the item may be in
  1Password (I2). Before that, a deadline is `timed-out`.
- JSON output is decoded with Schemas whose errors are never surfaced
  (`decodeJson` maps any failure to `unexpected-output`), because a
  `SchemaError` can quote its input.

The flags and JSON shapes were taken from the 1Password CLI reference
(`op item`) and the types of the official `@1password/op-js` package (`Item`,
`Field`, `ListAccount`, `OutputCategory`, `ResponseFieldType`); the reference
pages do not document output shapes. What a real `op` was seen to do is in
[7.4](#74-unverified-against-a-real-op); the fake `op` the tests use does the
same ([testing.md](testing.md#the-fake-op)).

### 7.3 The local store

`src/provider/local/LocalStore.ts`, with the pure file format in
`src/provider/local/format.ts` (T1-T8). Built by `cli/layers.ts` with the
directory, the user id and `ServerSettings.localTtl`.

**Where it lives.** `store` inside the per-user lock directory that
`startup.ts` opened (`localStoreDir`): `<runtime dir>/secrets/store` when the
lock anchors in a runtime directory (`$XDG_RUNTIME_DIR` when it is a private
directory, on any platform; else on Linux `/run/user/<uid>`, normally
memory-backed and usually cleared at logout and reboot), otherwise
`~/.local/state/secrets/store` (Linux) or
`~/Library/Application Support/secrets/store` (macOS), under the home
directory from the user database. So the store and the lock agree, and servers
that share a store share the lock (X6). The path is fixed when the process
starts. When the system removes a runtime directory and makes a new one, the
store at that path is first unavailable and then empty, while the lock is taken
at each place that counts ([4.4](#44-the-exclusive-guard)): two servers
that use one store then still hold one lock. The location is not configurable,
but it follows `XDG_RUNTIME_DIR`: a terminal and an MCP client with
different values use different stores and locks (security.md, Known gaps).
A missing directory (and its missing parent) is created 0700, but only
inside a directory that itself passes the check below. `make` checks the
directory once when the store is built (so `secrets mcp` refuses to start,
exit 78, on a directory that is not private) and again before every call.

**One file per secret.** The file name is the lowercase hex of the secret's
name plus `.secret` (`NPM` is `4e504d.secret`), so `NPM` and `npm` are
different files even on a case-insensitive file system, and no
agent-derived character other than hex digits reaches a path (P1, T5). A
write in progress is `.tmp-` plus 32 random hex characters. Other files are
ignored. The bytes:

```
offset 0   "SECRETS-STORE-1\n"   16 bytes, exact
offset 16  "HHHHHHHH\n"           8 lowercase hex digits = H, 1 <= H <= 16384
offset 25  header JSON            exactly H bytes, printable ASCII:
           {"v":1,"name":"NPM","rev":"<32 hex>","createdAt":<ms>,
            "expiresAt":<ms>,"fields":[{"name":"value","sensitive":true}]}
25+H       "\n"
           body JSON, UTF-8       {"rev":"<same 32 hex>","values":{"value":"..."}}
           "\n", then EOF         whole file <= 1 MiB
```

Both JSON parts must be exactly the bytes `encodeEntry` would write for what
they decode to (fixed key order, no whitespace, fields sorted), which also
defeats duplicate keys. Decoders never throw and fail with the fixed
`corrupt`, never quoting the file (T5).

**Reading.** `list` and `exists` read the 25-byte prefix and exactly H header
bytes and never a byte of the values section (S8); the header holds names,
sensitivity, the revision and the lifetime, never a value or its length.
Only `resolve` reads the whole file:

```mermaid
flowchart TD
  call(["resolve(ref, frozen revision)"]) --> d1{"directory: lstat,<br/>open O_DIRECTORY|O_NOFOLLOW,<br/>fstat same inode,<br/>owner, mode 0700? (T1)"}
  d1 -- "no" --> un1["store unavailable"]
  d1 -- "yes" --> e1{"entry: open O_NOFOLLOW|O_NONBLOCK,<br/>regular, owner, 0600,<br/>one link, at most 1 MiB? (T2)"}
  e1 -- "absent" --> nf["SecretNotFound"]
  e1 -- "no" --> bad["SecretUnusable"]
  e1 -- "yes" --> h{"prefix and header decode,<br/>name matches the file,<br/>lifetime in bounds? (T6, T7, T4)"}
  h -- "no" --> bad
  h -- "expired" --> gone["delete it; SecretExpired"]
  h -- "yes" --> rv{"revision is<br/>the frozen one? (C4)"}
  rv -- "no" --> chg["SecretChanged"]
  rv -- "yes" --> body{"whole file decodes,<br/>body revision and fields<br/>agree with the header? (T7)"}
  body -- "no" --> bad
  body -- "yes" --> same{"directory still<br/>the checked one?"}
  same -- "no" --> un1
  same -- "yes" --> val(["the bound field, Redacted;<br/>buffer zeroed"])
```

- **T1, the directory**, before every operation: `lstat`, then
  `open(O_RDONLY|O_DIRECTORY|O_NOFOLLOW)` and `fstat` with the same device
  and inode, a directory owned by the user with no group or other bits;
  after reading, the path must still be that directory. Otherwise
  `store-unavailable` with fixed text. It is never chmodded: a loose
  directory may already have been read. When the directory passes but cannot
  be opened or created (its owner's bits, a full disk, no free descriptor),
  or an entry cannot for want of descriptors, the text says that instead.
- **T2, an entry**, before a byte is read: `O_RDONLY|O_NOFOLLOW|O_NONBLOCK`
  (a planted FIFO cannot hang the open), then `fstat`: a regular file, owned
  by the user, mode 0600, one link, within the size bounds. Anything else is
  `unusable`: listed with `unusable: true` and no fields, refused at `run`,
  replaced only by an approved overwrite, deleted only by `secrets remove`.
  Two entry files whose names differ only by case (planted) are both
  unusable.
- **T4, lifetimes.** `createdAt` and `expiresAt` are wall-clock
  milliseconds. A lifetime outside 60 s..7 days, or a `createdAt` more than
  5 minutes ahead of the clock, is `unusable` (that catches a planted
  "forever" entry); these bounds are the fixed ones, not the configured
  default. An entry whose `expiresAt` has passed is absent: not listed, not
  found, `SecretExpired` at `resolve`, and deleted when seen.
- **T3, writes**, under the per-user lock (the guard; the store itself does
  not lock): a new `.tmp-<hex>` file opened
  `O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW` with mode 0600, written, `fsync`ed,
  renamed over the entry, then the directory `fsync`ed. A failure before the
  rename removes the temporary file and leaves the old entry; the error is
  `store-failed` with fixed text saying nothing was changed. A failed
  directory `fsync` after the rename is `store-failed` too, but with
  `WRITE_UNCONFIRMED_TEXT` (the change was written but not confirmed as
  saved to disk): the new entry is already in place, and there is no old
  file to roll back to. Each write gets a new 128-bit revision.
- **T6, bounds**: at most 256 entries (`store-full` beyond), a header of at
  most 16 KiB and an entry of at most 1 MiB, checked before any allocation;
  more than 512 entry-named files make the store unavailable.
- **T8, deletion** (`remove`, expiry, the sweep): `unlink` and a directory
  `fsync`. Nothing is overwritten first. A failed unlink says nothing was
  changed; a failed `fsync` after a successful unlink says the removal was
  not confirmed (`REMOVE_UNCONFIRMED_TEXT`).
- **The sweep** deletes expired entries and temporary files left by a
  crash, under the lock. `sweepLayer` in `cli/layers.ts` calls
  `registry.sweep` when a server starts and every 10 minutes
  (`LOCAL_SWEEP_INTERVAL_SECONDS`); `withRegistry` calls it once at the
  start of every store command ([3.5](#35-the-store-commands)).
- **Names** are unique ignoring ASCII case within the store: `put` refuses a
  name that differs from an existing one only in case, even with
  `overwrite`. `secret_request` looks a name up exactly (`Registry.find`),
  so a request for such a name is a new request whose submit is then
  refused.
- **Values** stay `Redacted`; the bytes read or written are zeroed after
  use. The strings decoded from them cannot be zeroed.
- **No links.** The local store has no reference syntax; `put` refuses
  links.

All file work is synchronous `node:fs` (the same on Node and Bun) behind the
`StoreIo` seam, so tests inject failures with `makeWithIo`. Each call does
its file work in one synchronous block, so fibers of one process cannot
interleave inside it.

### 7.4 Unverified against a real `op`

`secrets` has not been used with a 1Password account. What `op` does without
one was compared with `op` 2.44.0 and 2.32.0 on Linux, with a stand-in for a
Connect server, which can give single items.

**Seen with both versions.** Those marked (T) are repeated by the opt-in test
([testing.md](testing.md#a-real-op-without-an-account)).

- Input reaches `op` through `makeOpCli`'s pipe, whole (T, with `op inject`).
  From a socket or a file it says "expected data on stdin but none found".
- `op item get --vault V --format json --reveal -- <id>` prints the whole item
  in the shape `OpItem` reads: `version`, `tags`, every field with its value
  and line breaks, both fields of one label, a field's section by ID only and
  its label in `sections` (T). Through a Connect server `vault.name` is empty;
  so an item that is read without one counts as in the configured vault if the
  vault's ID is the one the last listing gave. Another name is refused.
- `--fields label=X` returns the first field of that label, ignoring case,
  fails if any of several labels is missing, and fetches the whole item all
  the same. We do not use it.
- The texts for no account and a token that is none, and the refusals through
  a Connect server (T); the one for a desktop app that is not there.
- `OP_CONNECT_HOST` and `OP_CONNECT_TOKEN` count for `op` when both are there,
  even empty.
- `op daemon` is left by the first call, whatever `OP_CACHE` says, and the next
  call works beside its stale socket (T). Under the compiled server, with
  2.44.0, none was left after a call.
- `op --version` prints the bare version, needs no account and starts nothing.

**From 1Password's documentation, the binary or other users' reports only.**
That without a pipe `op item create -` fails, while `op item edit` exits 0 and
changes nothing; that `op item edit --tags` replaces the tags from 2.33.0 on,
and adds to them before; the texts for a request dismissed or
not answered in the desktop app, for a session that ended, and for a vault or
item that does not exist.

**Not verified: check these first with the live run**
([testing.md](testing.md#the-live-run-against-a-real-op)).

- `op item create ... -- -` and `op item edit ... -- <id>` with a template from
  the pipe: that both read it, that `edit` replaces the item's fields and keeps
  the category, and that both accept a template that omits built-in fields,
  has custom fields without an `id`, or has no fields. Whether `op` then adds
  the omitted built-ins (the fake assumes it does, empty). That `op` keeps the
  line breaks of a concealed field.
- What `op item list` prints for an empty vault: `[]`, `null` and nothing at
  all are taken for an empty listing. That it gives each item's vault by name:
  one without is refused as another vault, unless `SECRETS_VAULT` is an ID.
- That `op item list` gives each item's `version`, the same one as `op item
  get`, and that every edit changes it (C4). Without a version in the listing
  an approval is bound to the item's ID alone; with another one than `get`
  gives, every run would fail with `SecretChanged`.
- Approvals in the 1Password app. It ties one to the program that called `op`;
  how often it asks when that program has no terminal is unknown. For a call
  without input that is the server, for a store the shell of the pipe.
- Whether `op` ignores letter case in vault names (the fake assumes it does; the
  provider works either way), and which vault it takes for a name that is not
  exactly one's.
- A link tag of up to 450 characters of `[a-z0-9_/]` going through `--tags` and
  `op item list` unchanged (a tag cut short is refused by its length, never
  misread); the text for a link vault that a service account cannot reach.

### 7.5 Adding another store

What a new provider needs, judging from the seams in the code:

1. A module under `src/provider/<name>/` implementing `SecretProviderService`
   with an `info`, metadata-only `list`/`exists`, a value-returning `resolve`
   that honours the frozen link and revision, and a `put` that never puts
   values in argv; `remove` and `sweep` if it deletes or expires entries; plus
   a list of its own environment variables, pure and Effect-free, for
   `childEnvDenylist`.
2. Passing the shared provider contract suite, against a fake of its CLI
   that records argv (a CLI-backed store) or a private temporary directory
   with an injectable file-system seam (a file store, like
   `LocalStore.makeWithIo`).
3. Its id and label in `PROVIDER_IDS` and `PROVIDER_LABELS`
   (`src/domain/storage.ts`), which also makes it a valid
   `SECRETS_PROVIDERS` entry (`domain/providerSettings.ts`), and its
   settings in `src/cli/config.ts` (refused while it is not enabled, like
   `SECRETS_VAULT`).
4. Construction in `enabledProviders` (`src/cli/layers.ts`), so it is built
   only when enabled and only behind the guard; nothing else may hold the
   provider itself.
5. Process hardening: `cli/startup.ts` currently passes 1Password's
   `isOnePasswordVariable` and `isOnePasswordCredential` to `hardenProcess`;
   another provider's credential variables would need to be scrubbed too.
6. User-facing text per store: the form's sentence and outcome
   (`src/ui/form/text.ts`), the overwrite prompt's history sentence
   (`historyText` in `approval/prompt.ts`), the no-channel guidance
   (`messages.noChannel`), the guard's refusal texts and the user
   documentation (`docs/src/content/docs/`: the store's own page in
   `guides/`, `reference/configuration.md`, `reference/troubleshooting.md`).

## 8. Cross-cutting concerns

### 8.1 Errors

- **Tagged errors with fixed text.** Errors are `Schema.TaggedError` classes
  whose `message` getter assembles fixed text plus, at most, validated names
  (`src/domain/errors.ts`, `src/runner/errors.ts`, `src/intake/errors.ts`,
  `InvalidRunInput`). Fields are never called `name` (it would shadow
  `Error.name`). No error carries a value, a raw provider buffer or agent free
  text (S6).
- **Tool errors** are assembled in one place (`src/mcp/errors.ts`):
  `SecretsToolError` for the Toolkit tools, with the suffix `. Nothing was
  run.` or `. Nothing was stored.` where it holds, so the agent never has to
  guess whether to retry. The intake tools return `CallToolResult`s with
  `isError` and fixed texts (`src/mcp/intake/messages.ts`).
- **Schema errors are never surfaced.** An Effect `SchemaError` message can
  quote the input it failed on, and inputs here are secret values, agent text or
  provider output. So: the intake tools and `run` check raw arguments by hand;
  the approval round trip avoids `McpServer.elicit`; `op` output decoding maps
  any failure to one fixed message; `parseJsonBytes` swallows `SyntaxError` (V8
  quotes the input in it); the UI's `decodeSession` returns `None` without a
  reason.
- **Defects.** Handlers that could fail unexpectedly catch the whole cause
  and return fixed text without logging the cause (`secret_request`,
  `secret_submit`, the HTTP handler's bare 500, `Approval.ask`). Process-level
  defects are reported by `startup.ts` with the error's class name only.

### 8.2 Logging

Effect's logger writes to stderr (`References.LogToStderr`, `consolePretty`
without colours, set in `cli/main.ts`); stdout is the protocol's. Log lines
carry fixed text and non-secret identifiers: the enabled stores, the default
store and (with 1Password on) the vault at startup, a not-approved reason,
intake session numbers (a process-local counter, not the token) and their
outcomes, and a failed sweep with the store's id. The store commands print
fixed text on stderr ([3.5](#35-the-store-commands)), and `secrets mcp`
ends a failure with one line of fixed text ([3.1](#31-startup)). The HTTP handler and the browser code never log. The e2e
harness scans every byte of stderr for canaries on every test (S1).

### 8.3 Limits and defaults

From `src/domain/limits.ts` unless another file is named:

| Limit | Value | Invariant |
|---|---|---|
| Shortest sensitive value | 8 code points | S5 |
| Largest maskable value / all values of one run | 16 KiB / 32 KiB (UTF-8) | S5 |
| Fields per intake session | 16 | I1 |
| Removed fields listed for an overwrite | 64 | I6 |
| `reason` length | 1000 code units | I9 |
| Submitted value length | 16384 code units | I2 |
| Localhost request body / headers | 1 MiB / 16 KiB | I3 |
| In-chat submit, decrypted / its padding block | 2 MiB / 4096 bytes | I12 |
| Intake session lifetime | 600 s (1..1800) | I1 |
| Pending intake sessions per process | 8 | I1 |
| URL-mode wait before `pending` | 45 s (0..50) | none |
| Approval timeout | 600 s (1..3600) | C1 |
| `run` timeout | 120 s (1..1800) | X5 |
| `run` output per stream, after masking | 16 KiB | X5, S4 |
| `SECRETS_PASS_ENV` names | 32 | X7 |
| One tool call until the user is asked or it is refused, and from the answer until the command starts | 45 s | C6, X6 |
| Wait for the per-user lock | 45 s | X6 |
| Wait for the approval gate | 35 s | C6 |
| Shortest time a prompt is kept before a waiting call takes it back / wait for the gate after that | 30 s / 5 s | C6 |
| Open questions (MCP 2026-07-28) | 16 | C7 |
| Local store lifetime: default / bounds / form presets | 24 h / 60 s..7 days / 1 h, 24 h, 7 days | T4, I11 |
| Local store entries / entry-named files before unavailable | 256 / 512 | T6 |
| Local entry header / whole entry | 16 KiB / 1 MiB | T6 |
| Local store clock tolerance (`createdAt` ahead of now) | 5 minutes | T4 |
| Local store sweep interval | 10 minutes | T4 |
| Runner sanity ceilings | 1 day, 64 MiB | X5 |
| Arguments / argument length / cwd length / env bindings (`approval/request.ts`) | 64 / 4096 / 1024 / 32 | C3, X4 |
| Approval prompt: message / note (`approval/layout.ts`) | 3900 / 1900 characters | C3 |
| Approval prompt, short form: message / note (`approval/layout.ts`) | 4 lines of 74 columns / 500 characters | C3 |
| Kill grace / drain grace (`runner/Runner.ts`) | 2 s / 500 ms | X5 |
| Kill grace when the server ends (`process/shutdown.ts`) | 200 ms | X5 |
| Descendant sweep timeout (`process/reaper.ts`) | 3 s | X5, X6 |
| One operation's `op` calls together / stdout / stderr of each (`provider/onepassword`) | 45 s / 32 MiB / 64 KiB | S6 |
| Intake token / page key / CSP nonce (`intake/token.ts`) | 256 / 256 / 128 bits | I1, I10, I4 |
| App submit timeout (`ui/mcp/main.ts`) | 5 minutes | none |

### 8.4 Node for tests, Bun for the binary

The shipped binary runs on Bun; Vitest runs on Node. Code whose behaviour
differs by runtime is kept behind seams:

- `src/process/native.ts` loads `bun:ffi` lazily and returns `undefined` under
  Node, so hardening, the stdout guard and the lock fail closed there (the
  stdout guard falls back to patching streams). Anything that must be shown on
  Bun (the source server, the runner's Bun checks, real `flock` and subreaper
  probes) is spawned as a separate Bun process from the tests
  (`test/support/bun.ts`).
- `IntakeListener` is a port: Bun's HTTP server in `cli/layers.ts`
  (`intakeListenerBun`), a Node listener in `test/support/intake/node-listener.ts`.
  The HTTP handler inspects both platforms' raw request facts.
- Modules whose platform code differs run their behavioural suites on both
  (security.md, "How the tests enforce this").

## 9. Testing and verification

How to run and write tests is in [testing.md](testing.md); this section is the
overview.

`bun run verify` runs, in order: a frozen-lockfile install; `check` (UI build,
`tsc`, `oxlint`, `oxfmt`); `bun run build` (the binary); every Vitest project
(`vitest run`: unit, integration, e2e, the four red-team projects and
release, the red-team process suite last); and finally the e2e, MCP red-team
and process red-team projects again against the compiled binary
(`SECRETS_BIN=dist/secrets`). The e2e and MCP red-team files run twice each
time, once with a client of MCP 2026-07-28 (`e2e-2026`, `redteam-mcp-2026`),
and so do the process red-team files that drive a server
(`redteam-process-2026`). The projects are defined in `vitest.config.ts`.

| Layer | Where | What it shows |
|---|---|---|
| Unit and property | `src/**/*.test.ts` next to the code (project `unit`), with `fast-check` | Each module's rules: masking against an independent leak scanner as oracle and for every chunking (S2, S3), prompt quoting round trips (C3), session lifecycles under `TestClock` (I1, I7), the dependency rule (`src/layering.test.ts`). |
| Provider contract | `test/support/provider-contract.ts` | One suite for every provider (see [7.1](#71-the-interface)). |
| Integration | `src/**/*.{browser,blackbox,bun,live}.test.ts` (project `integration`) | Real headless Chromium against the intake page and the MCP App, and Firefox and WebKit against both; black-box HTTP against Node- and Bun-hosted intake servers; the runner, the real `flock` lock and the subreaper sweep under Bun; the UI asset freshness check; the live-provider wiring. |
| End to end | `test/e2e/` with `test/support/e2e/harness.ts` (project `e2e`) | The real `secrets mcp` (source, or the binary with `SECRETS_BIN`) driven by the official clients (`@modelcontextprotocol/sdk`, and `@modelcontextprotocol/client` for MCP 2026-07-28) over stdio, with a fake `op` first on `PATH` (1Password enabled by default; the local store with `providers: ["local"]`, in a private runtime directory per test), and the real `secrets add`, `list` and `remove` on pipes and on a pseudo-terminal. After every test: no canary in any known encoding on stdout or stderr, no canary in any `op` argv, stdout holds only JSON-RPC frames, every scripted elicitation answer was used, and every form-mode elicitation asked only for `approve` (I8). Fixtures that leak on purpose prove the checks can fail. `test/e2e/intake.browser.test.ts` drives the real page in Chromium. |
| Red team | `test/redteam/{core,intake,mcp,process}` (projects `redteam-*`) | Attacks on each area by a reviewer who did not write the code, organised by invariant and titled by what holds. |
| Release | `test/release/` (project `release`), `scripts/release-smoke.sh` | The install script and release tools; each built binary ignores `.env` and `bunfig.toml` (P6) and speaks MCP. |

**From an invariant to its test.** Test titles start with the invariant IDs
they cover (`it("S7: secrets_list returns names, ...")`), so
`grep -rn "S7" src test` finds the proof. security.md's **Proof** lines name
the projects and files.

**What is not proven yet** (details in
[Known gaps in the proof](security.md#known-gaps-in-the-proof)): nothing has
run against a 1Password account, and a real `op` only without one
([7.4](#74-unverified-against-a-real-op)); of the real MCP clients only Claude
Code 2.1.357 on Linux has been tested, with a scripted model (the manual test
by a person is still to be done), so how others render the prompt
([4.2](#42-the-approval-prompt)) and the link is unverified; no real MCP Apps
host has been used, so how hosts render the store choice and treat `_meta` is
unverified; macOS is covered by CI only, and
`secrets add`'s terminal handling there not at all (the pseudo-terminal
tests are Linux only); the
local store and the store commands have had no manual test; the release
workflow has run once, for an early 1Password-only build whose
release was later withdrawn; there is no release now.

## 10. Build and release

```mermaid
flowchart TD
  tag(["tag vX.Y.Z"]) --> verify["verify: bun run verify<br/>(Linux and macOS)"]
  subgraph build["build (Linux)"]
    ui["build-ui.ts"] --> compile["compile 4 targets<br/>pinned Bun runtimes"]
    compile --> strip["strip stale darwin<br/>signatures"]
  end
  subgraph sign["sign (macOS)"]
    cs["codesign ad hoc,<br/>hardened runtime"] --> sums["write SHA256SUMS"]
  end
  verify --> ui
  strip --> cs
  sums --> smoke["smoke test<br/>each platform"]
  smoke --> attest["provenance<br/>attestation"]
  attest --> draft(["draft release"])
  draft --> install["install.sh:<br/>checksum, --version"]
```

- **Local build.** `bun run build` is `bun scripts/build.ts`: it runs
  `scripts/build-ui.ts`, then `bun build` with `COMPILE_FLAGS`
  (`scripts/release-targets.ts`: `--compile --no-compile-autoload-dotenv
  --no-compile-autoload-bunfig --no-compile-autoload-tsconfig
  --no-compile-autoload-package-json`) on `src/bin.ts` into `dist/secrets`.
  Without those flags a compiled Bun executable loads `.env` and `bunfig.toml`
  from its working directory at startup: a `.env` could switch the vault and
  a `bunfig.toml` `preload` would run code inside the server before hardening
  (P6). `bun run install:local` (`scripts/install-local.ts`) installs that
  build the way a release is installed: it copies it to `dist/local/` under
  its release name, signs the copy on macOS as a release binary is signed
  (`signFile`; CI runs this on a Mac), writes `SHA256SUMS`, and runs
  `scripts/install.sh` on that folder. Each of these scripts, `build-ui.ts`
  included, first compares `Bun.version` with the version in
  `scripts/bun-runtimes.sha256` (`requirePinnedBun`) and stops with one line
  that names it and how to install it: another Bun bundles the form
  differently, and the checks of the UI build would fail without saying why.
- **Release build** (`scripts/release-build.ts`). Reads the version from
  `src/version.ts` and requires `package.json` and the tag to agree; rebuilds
  the UI and checks its source hash before and after compiling; requires the
  running Bun to be the pinned build (fatal with `--tag`); compiles four
  targets (`linux-x64`, `linux-arm64`, `darwin-arm64`, `darwin-x64`) with the
  same `COMPILE_FLAGS` as `bun run build`, each
  against a Bun runtime downloaded from the official release and verified
  against `scripts/bun-runtimes.sha256` (`scripts/bun-runtimes.ts`), never one
  the compiler downloads itself. On Linux a stale darwin signature (the Bun
  runtime's own, which does not cover our code) is stripped
  (`scripts/macho.ts`) and an `UNSIGNED` file is written instead of
  `SHA256SUMS`. The binary for the build machine's own platform must report
  the version.
- **Third-party notices.** `THIRD_PARTY_NOTICES.md` covers the packages and
  fonts in the intake form, the packages the server bundles, and the projects
  Effect adapted code from; `THIRD_PARTY_NOTICES_RUNTIME.md` covers the Bun
  runtime and is written by `scripts/runtime-notices.ts` from the sources the
  pinned Bun is built from: the native libraries, and every Rust crate and npm
  package that Bun's lock files name (`scripts/runtime-packages.ts`), also
  those that are not in the binary, since a lock file does not say. A package
  without a license text, or under a copyleft license other than the MPL 2.0
  that offers no other, stops the script. Code that Bun's developers ported
  into their own sources is named only as far as Bun's license file does. Both
  are release files, in `SHA256SUMS` and the attestation.
  `test/release/release-tools.test.ts` compares them with what the bundler
  reports, the pinned Bun version, the library commits that Bun itself
  reports, and the npm packages whose files are found in its binary. Rust
  crates leave no name there: for those it only checks that the list belongs
  to the commit Bun reports, and that each crate on it has a license text.
- **Signing** (`scripts/release-sign.ts`, macOS). Bun leaves
  `secrets-darwin-x64` with the runtime's own Developer ID signature, which
  does not cover our code (darwin-arm64 gets a valid ad hoc signature from
  Bun). Each darwin binary is signed ad hoc with the hardened runtime and
  `scripts/entitlements.plist` (`allow-jit` and
  `allow-unsigned-executable-memory` only: no `get-task-allow`, no `DYLD_`
  variables), verified with `codesign --verify --strict` and by
  `scripts/macho.ts`; only then is `SHA256SUMS` written over the final files
  (`writeSums` refuses unless every darwin binary is validly signed). The
  binaries are not notarized. Bun's JIT runs under the hardened runtime with
  only these entitlements (the smoke runs of the one release build so far
  passed on both macOS targets); if a later Bun crashes there, add the entitlement it needs (likely
  `com.apple.security.cs.disable-executable-page-protection`), never
  `get-task-allow`.
- **Release workflow** (`.github/workflows/release.yml`): `verify` (the CI
  workflow) → `build` (Linux, also checks the build changed no tracked file)
  → `sign` (macOS) → `smoke` (each binary on its own platform:
  `scripts/release-smoke.sh` checks `--version`, an MCP handshake and
  `tools/list` with only JSON-RPC on stdout, and that `.env` and `bunfig.toml`
  in the working directory are ignored) → `attest` (GitHub build provenance)
  → a **draft** release that a maintainer publishes
  ([releasing.md](releasing.md)).
- **Install** (`scripts/install.sh`). Picks the asset for the machine,
  downloads it and `SHA256SUMS`, refuses on a mismatch or when no checksum
  tool exists, runs the binary with `--version` (when that fails, a script of
  its own in the same folder tells a temporary folder mounted `noexec` from a
  binary that does not run here), and moves it to
  `~/.local/bin/secrets` without sudo, replacing only an earlier `secrets`
  binary (`SECRETS_OVERWRITE=1` replaces another file; a symbolic link at the
  destination is refused even then, and after the final move the destination
  must be a regular file). The script body is one function called on the
  last line as `{ main "$@"; }`, so a truncated download runs nothing.
  `SECRETS_DOWNLOAD_BASE` (a mirror of the releases, and what the tests use)
  is parsed strictly (characters `[A-Za-z0-9._~/:%-]` only, so no userinfo,
  query or fragment; a digits-only port; `http` only to exactly `127.0.0.1`
  or `localhost`). `SECRETS_DOWNLOAD_URL` names the one folder that holds the
  binaries and `SHA256SUMS` instead: a URL under the same rules, or `file://`
  and an absolute path, which is refused with a host, a `.`, `..` or empty
  part, or a control character, and otherwise used literally. Setting both is
  refused, since either could be the wrong one. A local folder skips no check:
  the files are copied into the script's private temporary directory first
  (regular files only), and the copy is what is verified, run and installed,
  so links in the folder and later changes to it do not matter. A release
  download cannot reach a local file: `curl` is held to the URL's own scheme,
  also across redirects, and `wget` does not read `file:` URLs. The repository
  is the `SECRETS_REPO` constant at its top.

Supply-chain measures: exact dependency versions and a 14-day minimum
release age for packages (`bunfig.toml`, with no exceptions; a red-team test
refuses one that is not a single exact version with a date, and fails once
that date has passed); GitHub Actions pinned by commit SHA; Bun and gitleaks
installed in CI from pinned, hash-verified downloads
(`scripts/ci-install-bun.sh`, `scripts/ci-install-gitleaks.sh`) rather than
with `oven-sh/setup-bun` or a gitleaks action; a gitleaks scan of every commit
in CI, and so before every release (`.gitleaksignore` lists the findings that
are not secrets, each with its reason); least-privilege job permissions;
untrusted values (the tag name) passed through `env`, never
interpolated into `run:`; the generated UI documents tied to their sources by
hash. The trust roots are the hashes in `scripts/bun-runtimes.sha256` (taken
from the oven-sh/bun release's `SHASUMS256.txt`; its GPG signature was not
checked, security.md) and `scripts/gitleaks.sha256` (from the gitleaks
release's checksums file, which is not signed), GitHub's action pins, and npm
packages through `bun.lock` and the minimum release age.

## 11. Decisions and trade-offs

| Decision | Rejected alternative | Why |
|---|---|---|
| No reveal tool; `run` is the only way to use a value. | A tool that returns a value "for the agent to use". | The model is assumed prompt-injected; anything it can read it can leak. Using without reading is the whole point (S7). |
| Every `run` prompts; no approval caching (C5). | "Always allow this command" or a time-boxed grant. | A cached grant approves future requests the user has not seen. Cost: one prompt per run. |
| One approval prompt at a time, and none while an approved command runs (C6). | Letting every pending call ask at once. | An approved command can answer a prompt that is open while it runs. Commands already take turns (X6), so parallel calls lose little: a second one waits up to 35 seconds, then is refused. |
| What waits for an answer stays in the server; `requestState` is a random handle (C7). | The frozen request in `requestState`, signed or encrypted. | A signed state can be sent twice, or to a second server, and would need a list of used ones, which is state again. The gate (C6) must be held while the user reads, and that takes a living handler. Cost: an answer that comes after a restart finds no question, and the agent has to call again. |
| One path to an approval, with a port for how the question travels. | Handlers that start again for each answer, as the revision has it. | Every rule about consent exists once and is tested once, and nothing between the question and the answer is computed a second time. |
| All waits of a call share one budget of 45 seconds (C6). | A limit for each wait; or progress notifications. | Limits that must add up break when one is changed or a wait is added. The official clients do not wait longer for progress unless they are told to. Cost: a call can be refused although its turn would have come a little later. |
| A waiting call takes back a prompt that is at least 30 seconds old, after its own 35 (C6). | Never; or at once. | Without it, one client that gave up blocks every approval for ten minutes. At once would take a prompt away from a user who is reading it. |
| The request comes before the explanations in a prompt (C3). | Explaining first. | Some clients cut a long form off without a sign. What is cut must not be the command. |
| A request that fits in 4 short lines is the whole message (C3). | One layout for every request. | Claude Code shows 4 lines of a message and cuts longer ones to 3. Under a title and headings, no command would be visible there. |
| Parts share lines when 4 are not enough for one each (C3). | The long form at once. | In fullscreen mode a long request cannot be read, and a user with a passed-through variable has one more part in every request. |
| `ctrl+o` is offered only when the transcript shows enough (C3). | Offering it for every long run. | The transcript has the command, not what the server adds, hides some characters, and shows padding as it is. |
| A long request is repeated in the checkbox's description (C3). | The message alone; a description that explains. | The description is the only text Claude Code wraps instead of cutting. |
| The same prompt for every client. | A layout per client, chosen by its name. | A gateway can sit in between, and a wrong guess hides the request. |
| The prompt is refused when too long, never truncated (C3). | Showing the first N characters. | A truncated prompt approves text the user did not see. |
| A denylist for env names, next to the prompt (X4). | An allowlist. | Legitimate names are arbitrary (`GITHUB_TOKEN`, `STRIPE_KEY`, `DATABASE_URL`). The denylist is a safety net; the prompt, which names every variable, is the control. |
| Minimal child environment (X7). | Inheriting the server's environment. | MCP hosts often start servers with the user's whole shell environment (cloud keys, `SSH_AUTH_SOCK`); the prompt would not show those. Extra names are the user's explicit `SECRETS_PASS_ENV`. |
| Overwrite replaces the whole item, edited in place (I6). | Merging the typed fields into the item. | `secret_request` stays metadata-only (S8), and metadata cannot list every field of a hand-made item, so a merge could not know what it keeps. A full template on stdin is one `op item edit`; the prompt and the form say that other fields are removed, and 1Password's history keeps the old version. |
| Hand-written MCP Apps bridge (`src/ui/mcp/bridge.ts`). | `@modelcontextprotocol/ext-apps`. | Its transport logs every message, results with the form's token included, to the devtools console with `console.debug`; it also pulls in the MCP SDK and a schema library. The form needs six methods. |
| The in-chat form encrypts its submit with HPKE, written here on WebCrypto (I12). | Sending it in the clear; dropping the in-chat form for the localhost page; an HPKE or box library. | The client relays the submit and may log it. The form stays the most convenient way in, and works where a client offers no link. HPKE is a standard with test vectors, and this one suite of it is about a hundred lines on what the browser and Bun already have; a library would be a dependency in the one document that handles typed values. |
| A submit that does not open is `invalid` and keeps the session (I12). | Ending the session. | Whoever holds the token can cancel or submit anyway, so ending it protects nothing, and a damaged message would cost the user what they typed. |
| The form in React, shadcn/ui (`base-mira`) and Tailwind, without a router, a query library or a framework. | TanStack Start, Router and Query, which the owner's other web apps use. | There is one screen and no route. The router calls `history.replaceState` and keeps scroll positions in `sessionStorage`, both forbidden here (I9), and the MCP App must be one self-contained document. |
| Uncontrolled text controls, filled through their `.value` property. | React's controlled inputs; Base UI's `Input`. | React writes a controlled input's value into the page's markup, and both keep the raw text in props or state (I9). |
| React gets a `ViewState` without values. | Giving it the Model with its `Redacted` values; a second render after clearing, to push the old props out. | React keeps earlier props and state, so the values would outlive the form's own copy (I9). How many renders it takes to push them out is React's internal matter, and a page being hidden may get none. |
| A pure `update` and a small store, outside React. | `useReducer` and effects in components. | Every rule about values, links and storage is tested as a function of messages, without a DOM, and clearing values does not wait for a render. |
| Native checkboxes, radios and selects with shadcn's look. | Base UI's `Checkbox`, `Radio` and `Select`. | A native control is one element with its own role, label and keys. Base UI's popups inject a `<style>`, which the CSP refuses, and are clipped by the App's frame. |
| Intake tools from a raw tool source (`McpServer.addToolSource`). | The Effect `Toolkit` used for `secrets_list` and `run`; or `addTool`. | Toolkit results cannot carry `_meta` (I5), and the arguments of an ordinary Toolkit tool are Schema-decoded (a `SchemaError` can quote values). A tool added with `addTool` has one description for every client; a source is asked at each `tools/list`. |
| `run` refuses an argument it does not know (C3). | Ignoring it; naming it in the error. | A client's transcript shows it, so it could pose as the command or as the prompt's own text there. |
| A layering test (`src/layering.test.ts`). | A lint rule or path aliases. | It also checks three security closures (nothing but builtins before hardening; no server policy in the browser bundles; none of the form's libraries in the server), which a generic import rule cannot express. |
| Refuse to start when hardening, the lock or `SECRETS_PASS_ENV` is not right. | Warn and continue. | Without hardening or the lock, approved commands could read the provider token; a silently dropped `SECRETS_PASS_ENV` name would change what commands get without the user noticing. Only protections whose absence exposes nothing (macOS `PT_DENY_ATTACH`) are warnings. |
| One per-user lock across all servers (X6). | Per-server locking. | Children are not covered by the non-dumpable flag, so a command approved in one chat could otherwise read the `op` token of another chat's server. Cost: commands from different sessions take turns (45-second bound). |
| An approved command can stop its server (SIGSTOP) and outlive its timeout. | A watchdog process that enforces the timeout. | Nothing of the same user can enforce it: a command that can stop the server can stop or kill any watchdog too (`kill(-1, SIGSTOP)` stops every process of the user but the caller), and can SIGKILL the server outright. What holds: the stopped server keeps the per-user lock, so no `op` of any server overlaps the command; when the server runs again it kills the command at once and sweeps before releasing the lock. |
| Localhost listener kept until the latest URL expiry (I7). | Stopping when the last session ends. | A page left open would talk to whatever bound the freed port next. The HMAC proof (I10) is the second line. |
| The user, not the agent, decides sensitivity (S5). | A `sensitive` argument on `secret_request`. | A non-sensitive value may be shorter than 8 characters, and a value that short is never masked; letting the agent choose would let it downgrade a password. The form starts every field as secret. |
| A local store, and it is the default. | 1Password only. | Most users have no 1Password; their realistic alternative is a token pasted into chat or a permanent `.env` file. A private, expiring store with per-use approval and masking beats both. The cost is stated on every prompt: an approved command can read every local secret. |
| Local store protected by file permissions only. | Encryption with a key beside the data; the macOS Keychain through `bun:ffi`; the Linux Secret Service. | A key beside the data is obfuscation. Any same-user process can query an unlocked Secret Service collection, so it adds nothing against the threat that matters. The Keychain needs about 200 lines of unsafe pointer code, testable only in CI, and ad hoc signing would prompt on every upgrade. On Linux the store sits in a memory-backed runtime directory instead, which keeps it out of backups. |
| Every local entry expires (at most 7 days); expired entries are hidden. | Entries that live until deleted; a 30-day maximum; listing expired entries. | Expiry limits how long a value sits in a file any program of the user can read. Longer-lived credentials belong in 1Password. |
| The store lives inside the per-user lock directory. | A directory under the home directory, or a configurable path. | Servers that share a store then share the lock; on Linux it is memory-backed. A configurable path could point into a synced or shared folder. |
| One file per secret with a length-prefixed header. | A separate metadata file per secret. | Two files cannot be replaced atomically. The header gives the same metadata-only listing (S8) from one file. |
| Refuse a loose directory or entry; never repair it. | `chmod` it back, as the lock directory's fallback does. | A loose file or directory may already have been read; repairing it would hide that. |
| The store of each binding is frozen with the request; the registry routes by it. | A combined provider that looks a name up in each store. | With two stores holding one name, a lookup by name would pick one silently, and a secret saved in the other store after the prompt could take its place. Names held by both are refused instead (P5). |
| While one enabled store cannot be read, show what the other holds, but refuse every run that binds a secret and every save (P5). | Fail the listing too; or run with the secrets of the store that answered. | Showing the local secrets decides nothing. Running with one could use a name that the other store holds too, and nobody would be told. A user who does not want to depend on 1Password leaves it out of `SECRETS_PROVIDERS`. |
| Refuse to start when 1Password variables are set and `SECRETS_PROVIDERS` is not. | Use the local store silently, or enable both. | The user most likely meant 1Password: the local store would hide their 1Password secrets and put new ones in the weaker store unasked. |
| `secrets add` reads values only at a hidden prompt on a terminal. | A value argument, a variable, or stdin from a pipe. | Arguments and variables end up in shell history and process listings, and a pipe is what an agent's shell would use. The terminal check is not a barrier, and is documented as such. |
| No links in the local store. | Local entries that point to 1Password items. | A link would expire with its entry and need a second entry kind; the gain (teammates cannot forge links) matters little for one user. |

### Known limitations and future work

- **Other password managers.** Only 1Password and the local store exist;
  see [7.5](#75-adding-another-store) for what another store involves.
- **`secrets console`.** Planned, not started: `src/cli/main.ts` has `mcp`,
  `add`, `list` and `remove`.
- **The local store is protected by file permissions only.** No encryption,
  no OS keychain, no sandbox around approved commands: every program of the
  user can read it ([11](#11-decisions-and-trade-offs)). No local links, no
  renewal without retyping, no `remove` of 1Password items from the command
  line, no backup exclusion on macOS.
- **Values of several lines** are entered by a paste in the form or with
  `secrets add --multiline`, and stored in canonical form (LF, one final
  LF). Without `--multiline`, `secrets add` still refuses a value that turns
  out to have more than one line (by timing, see
  [3.5](#35-the-store-commands)). No file chooser in the form, no delivery
  of a value to a command as a file; a line under 16 bytes printed on its
  own is not masked; that `op` keeps the line breaks when it stores one is
  unverified.
- **Sandboxing the approved command.** The minimal environment is not a
  sandbox (X7): the command runs as the user and can read the user's files,
  start daemons outside the server's tree, or kill the server with `SIGKILL`.
  security.md lists what survives that.
- **Approval caching** is deliberately absent in v1 (C5).
- **macOS** hardening is best effort and tested in CI only; there is no subreaper, so
  only the process group is killed.
- **Unverified against reality**: no 1Password account, no real MCP client but
  Claude Code with a scripted model, no real MCP Apps host, and no manual test
  of the local store (see [9](#9-testing-and-verification)).
- **What the design does not protect** at all, by intent: an agent with its own
  unsandboxed shell, what an approved command does with its secrets, transformed
  leaks through output, look-alike intake pages, persuasion, a malicious host
  and same-user malware. The full list is in
  [security.md](security.md#what-this-does-not-protect).
