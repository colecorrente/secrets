# Testing

How the test suites are organised, what each proves, and the helpers to use
when writing a test. Which test proves which invariant is in
[security.md](security.md) (each invariant's **Proof** line); how the code
works is in [design.md](design.md). The manual test in a real client, and the
steps of a release, are in [releasing.md](releasing.md).

Everything runs under [Vitest](https://vitest.dev) on **Node**, the runtime
Vitest supports. The shipped binary runs on Bun, so whatever must be shown on
Bun is spawned as a separate Bun process from the tests
([Platform notes](#platform-notes)).

## Contents

- [Running tests](#running-tests)
- [The projects](#the-projects)
- [Writing a test](#writing-a-test)
- [Canaries and the leak scanner](#canaries-and-the-leak-scanner)
- [The e2e harness](#the-e2e-harness)
- [The fake `op`](#the-fake-op)
- [The provider contract](#the-provider-contract)
- [The local store's tests](#the-local-stores-tests)
- [The command-line tests](#the-command-line-tests)
- [Time limits against the official clients](#time-limits-against-the-official-clients)
- [A real `op` without an account](#a-real-op-without-an-account)
- [The live run against a real `op`](#the-live-run-against-a-real-op)
- [The intake black-box harness](#the-intake-black-box-harness)
- [Form tests](#form-tests)
- [Browser tests](#browser-tests)
- [Runner on Node and Bun](#runner-on-node-and-bun)
- [Negative controls](#negative-controls)
- [The red-team suites](#the-red-team-suites)
- [Platform notes](#platform-notes)

## Running tests

| Command | Runs |
|---|---|
| `bun run test` | UI build, then the `unit` project. The fast inner loop. |
| `bun run test:integration` | UI build, then `integration`. |
| `bun run test:e2e` | UI build, then `e2e` and `e2e-2026` against the source entrypoint. |
| `bun run test:redteam` | UI build, then every `redteam-*` project. |
| `bun run test:release` | UI build, then the `release` project. |
| `bun run test:all` | UI build, then every project (`vitest run`). |
| `bun run test:e2e:bin` | `bun run build`, then `e2e` and `e2e-2026` against `dist/secrets`. |
| `bun run test:redteam:bin` | `bun run build`, then `redteam-mcp`, `redteam-process` and their `-2026` twins against `dist/secrets`. |
| `bun run test:bin` | `bun run build`, then all of those against `dist/secrets`. |
| `bun run verify` | Frozen install, `check`, build, every project, then the binary pass. What CI runs. |

The scripts build the intake UI first (`bun run build:ui`) because the server
embeds its output; when calling Vitest directly, run `bun run build:ui` once
after changing anything under `src/ui`, `src/domain`, `scripts/` or
`package.json`, or the UI freshness test fails.

- One file: `bunx vitest run src/masking/Masker.test.ts`.
- One project: `bunx vitest run --project e2e`. With a client of MCP
  2026-07-28: `--project e2e-2026`.
- One test by title: `bunx vitest run --project unit -t "S3:"`.
- Half the cores' worth of test files run at once (all but one in CI): other
  work shares a developer's machine. `--maxWorkers=<n>` changes it for a run.
- Against the compiled binary: `bun run build`, then
  `SECRETS_BIN=dist/secrets bunx vitest run --project e2e`. The e2e and
  red-team servers run `bun src/bin.ts mcp` by default and `$SECRETS_BIN mcp`
  when it is set.

## The projects

Defined in `vitest.config.ts`. Durations are wall-clock for the project alone
on a small (2-core) Linux machine; expect less on a faster one.

| Project | Files | What it proves | Time |
|---|---|---|---|
| `unit` | `src/**/*.test.ts` except the integration kinds; `test/support/**/*.test.ts` | Each module's rules in-process: masking (property-tested against the leak scanner), validation, prompts, approval decisions, sessions under `TestClock`, the 1Password provider on the fake `op`, the local store and its file format (with injected file failures), the registry, the store settings, the command-line commands on a fake terminal, the provider contract, the dependency rule (`src/layering.test.ts`), the leak scanner itself. | ~1 min |
| `integration` | `src/**/*.browser.test.ts`, `*.blackbox.test.ts`, `*.bun.test.ts`, `*.live.test.ts` | Real headless Chromium on the intake page and the MCP App, Firefox and WebKit on both (when installed); black-box HTTP against Node- and Bun-hosted intake servers; the runner, the real `flock` lock, the subreaper sweep and the local store's file checks under Bun; the UI asset freshness check; the live-provider wiring (fake `op`, or a real one when opted in). | ~1.5 min |
| `e2e` | `test/e2e/**/*.test.ts` | The real `secrets mcp` over stdio, driven by the official MCP SDK client, with every byte it writes checked after every test. | ~3.5 min |
| `e2e-2026` | the same, without the files in `PROTOCOL_INDEPENDENT` | The same with the official client of MCP 2026-07-28, where a question ends the call and the next one brings the answer (C7). | ~3.5 min |
| `redteam-core` | `test/redteam/core/` | Attacks on masking, the runner, the provider (with a hostile `op`), domain validation, and the local store in-process (`localstore.redteam.test.ts`, with its own entry encoder and fault-injecting file seam in `support-localstore.ts`). | ~10 s |
| `redteam-intake` | `test/redteam/intake/` | Attacks on the localhost server, the page in a real browser, the UI build checks, the CLI's stdout and the supply-chain configuration. | ~40 s |
| `redteam-mcp` | `test/redteam/mcp/` | The hostile agent's view through the real server: the result channel, the prompt, elicitation abuse, intake, robustness, the store choice and two stores (`storage.redteam.test.ts`); a hostile client of MCP 2026-07-28 (`requeststate.redteam.test.ts`). | ~2 min |
| `redteam-mcp-2026` | the same | The same with the client of MCP 2026-07-28. | ~2 min |
| `redteam-process` | `test/redteam/process/` | Process hardening, the lock, the stdout guard, shutdown, configuration, the install script and the release binaries; the local store from the process side: an approved command reading it, the store commands on a pseudo-terminal, the store settings (`localstore.redteam.test.ts`). Runs one file at a time, after every other project. | ~1.5 min |
| `redteam-process-2026` | `process.redteam.test.ts` and `localstore.redteam.test.ts` of them | The files that drive the server through a client, with the one of MCP 2026-07-28: shutdown, the lock and what a command can reach go through other code there. Alone too, after `redteam-process`. | ~1.5 min |
| `release` | `test/release/` | `scripts/install.sh` run for real against a local release server and a local build's folder, the pinned Bun runtimes and gitleaks, Mach-O signature handling, the workflows. | ~5 s |

`e2e`, `redteam-mcp`, `redteam-process` and their `-2026` twins load
`test/support/e2e/setup.ts` (the automatic checks below). Files whose outcome
does not depend on `SECRETS_BIN` (they start no server, or start a fixture) are
listed in `MODE_INDEPENDENT` and left out of the binary pass.

The e2e files by area:

| File | Area |
|---|---|
| `mcp.test.ts` | Handshake, the MCP revisions on offer, tool list, `secrets_list`, malformed JSON-RPC, the store settings and the refusal of 1Password variables with no store choice (S1, S7, S8, P1, P4, P6). |
| `run-approval.test.ts` | Consent: every non-accept outcome, no value before approval, every run asks (C1, C2, C5). |
| `run-prompt.test.ts` | The prompt parsed back and compared with what the child got (C3). |
| `run-execution.test.ts` | Masking, cap, unmaskable values, no shell, minimal environment, timeout and cancellation (S2, S5, S9, X1, X3, X5, X7). |
| `intake.test.ts`, `intake.browser.test.ts` | `secret_request` / `secret_submit` in App and URL mode, the store and lifetime choice, overwrite, races; the encrypted submit and what a logging client gets of it; the real page in Chromium (I1-I12). |
| `local-store.test.ts` | The local store against the real server: the default configuration, both stores, the commands and a running server sharing one store, entries planted, expired or damaged on disk, the canary scan; every refusal to start as one line of fixed text (S1, S6, P5, P6, I11, T1-T9). |
| `cli.test.ts` | `secrets add`, `list` and `remove` as a user runs them, on pipes and on a pseudo-terminal: the hidden prompt, type-ahead, pasted values of more than one line, `--multiline`, input left on the terminal at exit, `list` with 1Password alone, the sweep, the lock (T9, T3, T4, X6, X8, P4). |
| `process-hardening.test.ts`, `process-probe-control.test.ts` | Hardening against a probe of every route, and the probe's negative control (X6, X3, X8). |
| `process-lock-and-sweep.test.ts` | The per-user lock across servers, also after its directory was replaced, and the descendant sweep (X6, X5). |
| `process-shutdown.test.ts` | Stdin close and every terminating signal, alone and one after another, while a command runs; how soon the command is gone (X5). |
| `process-stdout-and-flags.test.ts` | Stdout ownership, refused flags, log levels (S1, X2). |
| `startup-fatal-errors.test.ts` | Uncaught errors under Bun (S1). |
| `shipped-artifact.test.ts` | The in-memory provider is not in the build (P4). |
| `harness-elicitation.test.ts`, `harness-negative.test.ts` | The harness's own tests and negative controls. |

## Writing a test

**Where it goes.** A rule of one module: a `*.test.ts` next to the code
(`unit`). Something that needs a real browser, real sockets or Bun: the same
place with the matching infix (`.browser`, `.blackbox`, `.bun`), which puts
it in `integration`. Behaviour of the real server over MCP: `test/e2e/`. An
attack on an invariant: the matching `test/redteam/<area>/` file. Install and
release tooling: `test/release/`.

**Titles.** A test that proves an invariant starts its title with the ID and
then states what holds when it passes: `it("S7: secrets_list returns names,
field names and sensitivity, never values", ...)`. Several IDs are separated
by spaces or `/` (`"X2 S1: ..."`). A test no invariant covers states its
behaviour, with `install:` or `release:` for install and release tooling.
Every ID used must exist in security.md. A title never describes history
("now", "no longer", "regression of ...").

**Values.** Every secret value is a canary from `makeCanary()`, never a
realistic credential, so the leak scanner looks for it. Characters such as
U+202E are written as `\u202E` or `String.fromCodePoint(...)` escapes, never
literally (sources are ASCII-only).

**Time.** CI and a developer's machine are often busy, so no test may
depend on speed. A test's time limit only ends one that hangs: leave the
project's (30 s, or 60 s in the red-team projects), or set a longer one for a
test that starts many processes. To bound how much work something is, measure
CPU time (`measureCpu`, `test/support/cpu.ts`) or compare two sizes, never
the time on the clock.

**Proving a test bites.** A test for a new protection should be shown to fail
with the protection removed ([Negative controls](#negative-controls)).

## Canaries and the leak scanner

`makeCanary(label?)` (`test/support/canary.ts`) returns `cnry+<24 base62>`
(or `cnry+<label>+<24 base62>`) and registers it. The `+` makes the
percent-encoded form differ from the raw one, so that check is never vacuous.
The registry is per test file. `registerCanary(value)` registers a value that
did not come from `makeCanary` (scanner tests use it).

`scanForLeaks(bytes)` (`test/support/leak-scanner.ts`) finds every registered
canary in each form it knows: raw; JSON-escaped as `JSON.stringify` writes it;
base64 and base64url at byte offsets 0, 1 and 2, with and without a trailing
newline (the complete groups only); hex, lower and upper; percent-encoding as
`encodeURIComponent` (upper and lower hex) and with every byte escaped (upper
and lower), plus any subset of bytes escaped, through a percent-decoded view;
form-urlencoding (a space as `+`) through the same view; JSON escapes of any
style (Go's `\u003c`, Python's `ensure_ascii`, PHP's `\/`) through a
JSON-decoded view; JSON text that was then percent-encoded, through both;
and every 16-byte window at every byte offset of a canary of 24 bytes or more.
`assertNoLeaks(source, bytes)` throws `LeakDetected` naming the form.
`test/support/leak-scanner.test.ts` checks that each form is detected.

The scanner is an independent oracle, deliberately simpler than the masker
(it shares no code with it), and lags it for: a value's own `%XX` sequences
left literal by a percent-encoder; 16-byte windows inside JSON escapes; base64
and hex line-wrapped at 76, 64 or 60 columns; and the partial base64
characters at a value's edges. The masker's own tests
(`src/masking/Masker.test.ts`) cover those. When the scanner learns a new
form, extend the leaky fixture ([Negative controls](#negative-controls)).

## The e2e harness

`test/support/e2e/harness.ts`. `startServer(options)` spawns `secrets mcp`
(source, or `SECRETS_BIN`) in a fresh temp directory with a clean environment
(no inherited `OP_*`; `PATH` is the fake `op`'s directory, `/usr/bin`, `/bin`;
`HOME`, `TMPDIR` and `LANG=C.UTF-8` set), and connects an official client
through `RecordingStdioTransport` (`transport.ts`), which records every raw
byte of stdout and stderr before any parsing.

**The two clients** (`client.ts`). Without `SECRETS_TEST_PROTOCOL` it is
`@modelcontextprotocol/sdk`, which opens a session. With
`SECRETS_TEST_PROTOCOL=2026-07-28`, which the `-2026` projects set, it is
`@modelcontextprotocol/client`, pinned to that revision: a call that ends with
a question goes to the same scripted user, and the client then sends it again
with the answer (C7). `makeClient` makes both look alike, so a test need not
know. What it can see of the difference (`isStateless`):

- The server cannot withdraw a prompt, so `signal` fires only when the test
  aborts the call. A user who answers too late gets the fixed text
  `QUESTION_CLOSED`.
- A client cannot say that asking failed (`{ action: "error" }`): it gives the
  call up, and `callTool` rejects. An answer that is not one is refused by the
  protocol layer, and `callTool` rejects with "Invalid method parameters".
- While a prompt is open no call is in flight. Aborting then tells the server
  nothing, and closing the server leaves `callTool` pending.
- `elicitationIds` and `elicitationCompletes()` are empty. `questionHandles`
  has the `requestState` of every question so far.
- `transport.writeRaw` needs `...rawMeta()` in a request's `params`, or the
  server does not know the revision and refuses it.

`StartOptions`:

| Option | Meaning |
|---|---|
| `providers` | `SECRETS_PROVIDERS`, as a list: default `["onepassword"]`, so the tests written before the local store keep running against 1Password. `["local"]` tests the local store, `["local", "onepassword"]` both; `"unset"` sets neither `SECRETS_PROVIDERS` nor `SECRETS_VAULT`, what a user who configures nothing gets. |
| `seed` | Fake `op` state; default an empty `Agents` vault. |
| `vault` | `SECRETS_VAULT`; default `Agents` when `onepassword` is enabled, else unset. |
| `linkVaults` | `SECRETS_LINK_VAULTS`, as a list; default unset (linking off). |
| `env` | Extra environment for the server, applied last. For example `SECRETS_APPROVAL_TIMEOUT_SECONDS: "1"`, `SECRETS_INTAKE_TTL_SECONDS`, `SECRETS_INTAKE_WAIT_SECONDS: "0"` (URL mode returns `pending` at once), `SECRETS_PASS_ENV` (an invalid one makes `startServer` reject: the server exits 78). |
| `failMode` | A fake `op` failure mode for every command. |
| `elicitation` | `{ supported?, modes?, applyDefaults?, answers?, allowUnused? }`: whether the client declares elicitation (default yes), which modes (default `["form"]`; add `"url"` for URL mode), whether `form.applyDefaults` is declared, the scripted user, and whether leftover answers are allowed. |
| `apps` | Declare the MCP Apps extension (`io.modelcontextprotocol/ui` with `text/html;profile=mcp-app`), so the client acts as an App host: read `ui://secrets/intake`, take the session from a result's `_meta["secrets/intake"]`, submit with `submitForm` (below). |
| `plainSubmits` | The test sends `secret_submit` with canaries in the clear, to see it refused: leave those frames out of the checks (I12). Default `false`. |
| `logLevel` | Pass `--log-level <level>` (for example `"all"`). |
| `command` | Run this argv instead of `secrets mcp` (fixtures, or the server behind something). |
| `protocol` | The client's MCP revision; default the one the project is for, or 2025-11-25 with `command`, since the fixtures speak only that. |

**Scripted answers** (`elicitation.answers`, consumed in order):
`{ action: "accept", content }`, `{ action: "decline" }`,
`{ action: "cancel" }`, `{ action: "error", message? }` (a JSON-RPC error, or
in MCP 2026-07-28 a call that is given up),
`{ action: "raw", result }` (exactly `result` on the wire, bypassing the SDK
client's validation: a broken or hostile client), or a function
`(params, { opLog, dir, signal }) => ElicitResult`. The function gets the fake
`op` log as of that moment (for "nothing resolved yet" snapshots), the
server's directory, and an `AbortSignal` that fires when the server withdraws
the request (`notifications/cancelled`). In URL mode `params.url` is the
intake link.

**What a server gives you** (`E2EServer`): `callTool(name, args, { signal,
timeout })` (aborting the signal makes the SDK send `notifications/cancelled`),
`elicitations` (what was asked and answered), `opLog()`, `fakeOp` (for
example `fakeOp.setFailMode("crash", "item get")` to fail only resolves),
`transcript`, `transport.writeRaw(text)` (raw bytes to the server's stdin),
`elicitationCompletes()` (ids of `notifications/elicitation/complete`),
`dir`, `storeDir` (the local store's directory, inside the test's
`XDG_RUNTIME_DIR`; it exists once the store has created it) and `close()`. Also exported: `canaryItem(title, fields)`,
`resultText(result)`, `isProcessAlive(pid)` (a zombie counts as dead),
`waitFor(predicate, ms)`, `serverMode()`, `secretsCommand()`.

**Automatic checks after every test** (`test/support/e2e/setup.ts` calls
`finishServers()`): each server started in the test is closed and the test
fails on

- a canary, in any form the scanner knows, in stdout or stderr;
- a canary in a `secret_submit` the client sent, or one that is not sealed (I12;
  unless `plainSubmits`);
- a canary in any `op` argv;
- any byte on stdout that is not part of a JSON-RPC frame (a JSON-RPC 2.0
  parse-error reply with `id: null` counts as JSON-RPC, and so does an error
  that echoes an `id` the test sent as an object or an array);
- for the real server (not fixtures), a form-mode elicitation whose schema is
  not exactly one required boolean `approve` with `default: false` (I8,
  `formSchemaProblem`), in any revision, also one that answers a frame the test
  wrote by hand;
- a client or a server that spoke another MCP revision than the project is for
  (`revisionProblems`). The project says it twice: `SECRETS_TEST_PROTOCOL`
  picks the client, and `mcpRevision` (Vitest's `provide`) is what the recorded
  traffic is held against. Hand-written frames do not count, and a fixture
  speaks 2025-11-25;
- a question of MCP 2026-07-28 with other members than its schema has, or
  whose `requestState` is not a fresh handle that appears nowhere else on
  stdout or stderr (C7, `questionProblems`);
- an elicitation that arrived with no scripted answer left (it is declined),
  or a scripted answer never used (unless `allowUnused`).

A failing test keeps its temp directory (transcript and fake `op` files) and
names it in the failure.

**The per-user lock and the local store.** The servers of one test share a
private 0700 `XDG_RUNTIME_DIR` inside the first server's temp directory,
never the developer's `/run/user/<uid>`, so tests do not wait on each other
or on a real `secrets mcp`. The local store lives inside it
(`<XDG_RUNTIME_DIR>/secrets/store`), so it is the test's own too. Tests of
the lock pass their own `XDG_RUNTIME_DIR` in `env`; it must be a private
directory, or the server moves its lock and store to the real
`/run/user/<uid>` or the home directory from the user database. **No test
may touch the developer's real runtime directory or store:** every test that
starts the server, a `secrets` command or `LocalStore` gives it a private
directory of its own.

**Shared helpers.** `test/support/e2e/run-helpers.ts` (also re-exported by
`test/redteam/mcp/support.ts`): `APPROVE`, `DECLINE`; `NODE`, `js(code)` (a
Node one-liner argv), `touch(path)` and `ranCount(path)` (a sentinel proving
whether a command ran); `seedOf(...items)`, `credentials()` (canary `OP_*`
credentials for the server's environment), `itemOf(server, title)`;
`writeLocal(server, name, { fields?, ttlSeconds?, createdAt?, overwrite? })`
(writes an entry into the server's local store through the real
`LocalStore.put`, never a hand-made file, with a fresh canary per field;
`createdAt` backdates it, so an entry that expires soon can be written
without waiting out the 60-second minimum);
`ok(result)`, `output(result)` (the typed `run` result); `frames(server)`,
`elicitationIds(server)`, `questionHandles(server)`, `questionIn(frame)` (the
question a frame asks, in either form); `statelessCall(id, name, args, retry)`
(a raw call of MCP 2026-07-28, with any `requestState` and `inputResponses`),
`answerTo(server, id)`, `QUESTION_CLOSED`, `ANOTHER_CALL` (C7's fixed texts,
written out); `isLinux`; `sleep(ms)` for pacing and
`settle(ms)` to give something that must not happen the chance to.
`test/support/python.ts`: `hasPython` and `hasPty` (Linux and `python3`), the
conditions of a test that needs them, whose title ends with `${ifNoPython}` or
`${ifNoPty}`, so that a skipped one says why.
`test/support/e2e/prompt.ts`: `shownPrompt(elicitation)` takes the two texts
of an approval prompt (message and note, C3) from an elicitation or its
params; `parsePrompt(shown)` parses a `run` prompt in either form back into
argv, cwd, bindings and timeout, independently of `src/approval/` and strictly
about its structure and every fixed sentence; `shortParts(message)` and
`longBlock(shown)` read the request of any prompt, `promptKind(shown)` says
which of the three it is; `seeAbove(sign)` and `tooLongNote(thirdLine)` are the
fixed texts of a note; `lookedFor(note)` reads from a note the two words it
tells the user to look for, which is what a test about a cropped view must look
for; `columnsOf(line)` counts a sign as two; `unquote`; `SHORT_END`;
`LAST_LINE`; `PROMPT_ALPHABET`.
`test/support/claude-dialog.ts`: `claudeDialog(prompt, { columns, rows, mode })`
gives the rows Claude Code's approval dialog shows of a prompt, by rules
measured with one version (design.md 4.2; `claude-dialog.test.ts` pins them).
`claudeLinkDialog(message, columns)` does the same for the dialog with a link.
When the dialog changes, measure again and change the rules there first.
`test/support/e2e/app-form.ts`:
`submitForm(server, { token, fields, storage })` sends `secret_submit` as the
App does, sealed for the key the server gave out with that token
(`sealedArguments` only makes the arguments). It seals with `sealFor`
(`test/support/intake/seal.ts`), a second implementation of the format on
`node:crypto` that shares no code with `src/domain/`. Send a cancel with
`callTool`. `test/support/e2e/intake-page.ts` drives the localhost
page over plain HTTP exactly as the page does (`loadPage`, `hello`, `submit`,
`cancel`, each with a fresh challenge, checking proofs with the independent
oracle in `test/support/intake/proof.ts`).

## The fake `op`

`test/support/fake-op/` is an `op` executable that tests put first on `PATH`.
It follows the real CLI's flags, JSON shapes, texts and exit codes closely
enough that the provider code is the same for both, and was compared with `op`
2.44.0 and 2.32.0 where that needs no account
([design.md, 7.4](design.md#74-unverified-against-a-real-op)). It runs under
`node` with type stripping (plain TypeScript, `node:` imports only, no build);
Node keeps the result in `node_modules/.cache/fake-op`, which halves a call.

`setupFakeOp(seed, parent?)` (`index.ts`) writes a `bin/op` shim with
absolute paths to node, the state file and the log, so it works from any
`PATH` and cwd, including when the compiled binary spawns it. It returns
`binDir`, `env`, `state()`, `seed()`, `setFailMode(mode, on?)`, `log()` and
`cleanup()`. `test/support/fake-op/op` is a shim for manual use.

| Variable | Meaning |
|---|---|
| `FAKE_OP_STATE` | JSON file holding vaults, items and sign-in state; read and written. |
| `FAKE_OP_LOG` | JSONL file; one record appended per invocation. |
| `FAKE_OP_FAIL` | Optional failure mode for every command but `--version`. |
| `FAKE_OP_FAIL_ON` | Optional command path the failure applies to (`item get`); every command when unset. |

The log record is `{ argv, stdin, opEnv, exitCode }`: `stdin` is `null`
unless the command read stdin, and `opEnv` lists the names (never values) of
the `OP_*` variables the fake saw (use it for X3). Tests assert on it, for
example that no canary is ever in `argv` and that nothing value-returning
happened before approval. `isMetadataOnlyOpCall(argv)` is the allowlist of
calls that cannot return a value (`--version`, `whoami`, `item list`,
`vault list`); use it on the log to prove S8.

Fail modes (`FailMode` in `index.ts`): `no-account`, `not-signed-in`,
`app-unreachable`, `not-approved`, `bad-token` (texts and exit codes of the
real CLI; those of `not-signed-in` and `not-approved` were not seen from it);
`stderr-leak` (every stored value on stderr, exit 1);
`malformed-json` (exit 0, truncated JSON containing values); `wrong-shape`
(exit 0, valid JSON of the wrong shape containing values, which a
`SchemaError` would quote); `crash` (exit 2, no output); `killed` (does what
it is told, then ends by SIGKILL).

Implemented: `op --version`, `op whoami [--format json]`, and `op item`
`list`, `get`, `create`, `edit`, `delete` (`commands/item.ts`). Values arrive
only over stdin as a JSON template, and like `op` only from a pipe: Node's
`input` and `stdio: "pipe"` give a child a socket, from which `item create -`
fails and `item edit` exits 0 and changes nothing but the version. Assignment
statements (`label=value` positionals) and `--template <file>` are refused.
`item create` defaults `--vault` to `Private` as `op` does; `item edit`
replaces title and fields from the piped template and refuses a category
change. Created and edited items get missing category built-ins added, empty
(an assumption, as is that `--vault` ignores letter case); seeds
(`SeedItem`) get none, and a `SeedField` with an `id` is a built-in. Global
flags are accepted; unknown flags fail as cobra would. With both variables of a
Connect server set, even empty, every `item` command but `get` refuses. Errors
go to stderr as `[ERROR] <date> <message>` with exit 1 (9 for a bad token), in
the real CLI's wording. Not seen from a real `op`, but taken from the sources
[design.md, 7.4](design.md#74-unverified-against-a-real-op) names: the texts for
a session that ended, for a request dismissed in the app, and for a vault or an
item that does not exist.

To add a command: write a handler in `commands/`, register it in `COMMANDS`
(`main.ts`), read values only through `ctx.readStdin()` (so the log records
them as stdin, never argv) and persist with `ctx.save(state)`.

## The provider contract

`providerContract({ name, setup, prefix?, skip?, timeout? })` in
`test/support/provider-contract.ts` is one suite every `SecretProvider` must
pass. `setup(seed)` returns `{ layer, probe? }`; seeds are
`{ name, fields: [{ name, value, sensitive }] }` with canary values, and every
test scans what the provider returned for them. A `probe` (`calls()`,
`isMetadataOnly(call)`) lets the suite also prove S8 (`list` and `exists`
make only metadata-only calls), S6 (no canary in any argv) and P2/P3 (hostile
input makes no call at all). `prefix` is prepended to every name, and listings
are filtered to it.

It runs against:

- the in-memory provider (`src/provider/InMemory.test.ts`, no probe), once
  as it is and once with the local store's expiry policy, so the expiry
  section runs on a second implementation;
- the local store, in a fresh private temp directory per test
  (`src/provider/local/LocalStore.contract.test.ts`);
- 1Password on the fake `op` (`src/provider/onepassword/OnePassword.test.ts`),
  seeded with exactly the items `put` would create, plus same-named decoys in
  another vault (P1). The same file covers what is specific to `op`: argv
  shape, stdin use, hand-made item mapping, and every fail mode on every
  operation and on the value-returning or writing call alone;
- 1Password through the live wiring (`OnePassword.live.test.ts`, below).

The suite also checks each provider's `info` (a shipped id, its fixed
label, an expiry policy only if it has a `sweep`, `removable` exactly when it
has `remove`; P4) and, for a provider whose entries expire, an expiry section
under `TestClock` (T4, C4, T8): the chosen lifetime, a new lifetime and
revision on overwrite, expiry (`SecretExpired`, then gone), `sweep` and
`remove`. For such a provider every `put` the rest of the suite makes gets
the policy's default lifetime, and listings must carry `expiresAt`. Every
provider lists a `revision`; the suite resolves with the one listed, as `run`
does (`resolveListed`, `test/support/resolve.ts`).

A new provider gets a test file that calls `providerContract` with a fake of
its backend that records calls.

## The local store's tests

- `src/provider/local/format.test.ts`: the entry file format, byte for byte
  (T4-T7, S8): round trips (fast-check), every bound checked before
  allocation, hostile bytes never throw and never quote.
- `src/provider/local/LocalStore.test.ts`: the store over a private temp
  directory, under `TestClock`. Its seam is `LocalStore.makeWithIo(config,
  io)`: a `StoreIo` that wraps `LocalStore.nodeIo` records every open, read,
  write, `fsync`, rename and unlink, and injects failures (a full disk on
  write, a failed rename or `fsync`, another inode on `fstat`). Use it to
  prove T3 (a failed write leaves the old entry and no temporary file), S8
  (the bytes read by `list`), T2 (the open flags) and the zeroing of buffers.
  Planted files (symbolic links, loose modes, wrong owners, damaged headers)
  are written by the test itself.
- `src/provider/local/LocalStore.bun.test.ts`: the same store under Bun,
  the shipped runtime, in a spawned `bun -e` script: a FIFO, a hard link and
  a symlinked or loose directory.
- `src/cli/layers.test.ts`: where the store directory is (T1, X6) and the
  sweep's schedule (T4).
- `test/redteam/core/localstore.redteam.test.ts`: the reviewer's attacks
  in-process, through `test/redteam/core/support-localstore.ts`: an
  independent entry encoder (not `format.ts`), a recording `StoreIo` with
  injectable faults, and helpers to run the store at a chosen time.

To plant an entry the way the server writes one, use `encodeEntry` and
`fileNameFor` from `format.ts`, or `writeLocal` in e2e tests. Never point a
store at a directory you did not create in the test.

## The command-line tests

`src/cli/commands/add.test.ts` and `text.test.ts` run the commands' logic
with a scripted `Terminal` and a fake `CommandIo` (whose `discardTypeAhead`
records when type-ahead would be discarded, and whose `holdQuietTerminal`
does nothing). In the scripted terminal, the keys of one batch arrive
together, like a paste, and `LineBreakWindow` is set to zero, so a batch
with text after an Enter is a value of more than one line; the window
itself is tested with real time (`it.live`). Under `--multiline` the
scripted terminal ends its queue on Ctrl-D, Ctrl-C or Esc, as the platform
terminal does. `src/process/terminal.ts`
itself, the raw mode and discard on a real terminal, is shown only by the
pseudo-terminal tests below. `src/cli/serverEnd.test.ts` runs `reportEnd`
(how `secrets mcp` ends) in-process. `test/e2e/cli.test.ts`
runs the real `secrets add`, `list` and `remove` (source, or `SECRETS_BIN`)
through `test/support/e2e/cli.ts`:

- `makeCliHome()`: a private directory with its own 0700 `XDG_RUNTIME_DIR`
  and `HOME`, and `env()` for a clean environment;
- `runCli(args, env)` and `runCliAsync`: on pipes (the refusals: no
  terminal, a value as an argument, bad settings);
- `runPty(args, env, steps)`: on a real pseudo-terminal, through
  `test/support/e2e/pty-driver.py` (Python's `pty`): it runs the steps the
  test scripts (`expect` a regular expression on the terminal output, or
  with `stream: "stderr"` on stderr, each stream matched after its own
  previous match; `send`; `signal`; `probe` to record echo and canonical
  input at that moment; `untilNoEcho` to wait until the command has turned
  echo off; `sleep`; `touch` to create a file another process of the test
  waits for, such as a lock holder), records every byte written to the
  terminal and to stderr, and reports whether echo and canonical input were
  restored after exit. With the `pending` option it then reads the input
  still queued on the terminal, unread by the command: what the user's shell
  would read next (`PtyRun.pending`);
- `leaksIn(where, ...chunks)`, `listStore(dir)`, `readStored(dir, name,
  field)`: scan output for canaries, and read what the command stored
  through the real `LocalStore`.

The pseudo-terminal tests need Linux and `python3` (`hasPty`), so on macOS
`secrets add`'s terminal handling (the macOS termios constants in
`src/process/native.ts`) is not run by any test, CI included.

`test/redteam/process/localstore.redteam.test.ts` uses the same helpers
(`makeCliHome`, `runCli`, `runPty`) for its attacks on the commands.

## Time limits against the official clients

`src/mcp/waits.test.ts` holds the server's waits against the official clients'
own time limit: the whole server in the test's process (the real gate, guard,
bridge and 1Password provider; an `op` that never answers), and a client of each
generation with default options. Both sides sleep on Vitest's fake timers, so a
minute takes milliseconds. A new wait on the way to the user belongs in it.

## A real `op` without an account

`src/provider/onepassword/OpCli.real.test.ts` runs a real `op` through
`makeOpCli`. It is skipped unless opted in:

```sh
SECRETS_REAL_OP=/path/to/op bunx vitest run src/provider/onepassword/OpCli.real.test.ts
```

It needs no 1Password account and touches none: `op` gets a home and a
configuration of its own, none of your `OP_*` variables, and the desktop app
switched off. A Connect server's stand-in on `127.0.0.1`, written in the file,
gives it one item with canary values. It shows that the input we pipe arrives
whole, that `OpItem` reads a real `op item get`, that the failures it can cause
are sorted as we think, and that a killed `op daemon` does no harm. Run it with
each new version of `op`, and say in
[design.md, 7.4](design.md#74-unverified-against-a-real-op) with which it
passed (last: 2.44.0 and 2.32.0).

## The live run against a real `op`

`src/provider/onepassword/OnePassword.live.test.ts` runs the contract against
a real `op` when opted in:

```sh
SECRETS_LIVE_OP=1 SECRETS_LIVE_VAULT=<vault> bunx vitest run src/provider/onepassword/OnePassword.live.test.ts
```

It needs a signed-in `op` (or `OP_SERVICE_ACCOUNT_TOKEN`) with write access to
the vault; `SECRETS_LIVE_OP_COMMAND` overrides the executable. Use a
dedicated, otherwise empty test vault. Every item it creates is titled
`secretsLive-<8 random>-...`; cleanup lists the vault (metadata only) and
deletes only items with that prefix, before and after each test and at the
end. Every call goes through `setupOpRecorder(realOp)` (argv only, never
stdin), so the contract's call checks run against the real CLI too. The same
wiring runs against the fake `op` on every test run ("live wiring"), which
checks that cleanup leaves other items untouched. It has never been run
against a real account; what to check first is in
[design.md, 7.4](design.md#74-unverified-against-a-real-op).

## The intake black-box harness

`src/intake/localhost.blackbox.test.ts` drives the real intake services
(sessions, server, HTTP handler) over real sockets, hosted under Node
(`NodeHttpServer`) and under Bun (`BunHttpServer`, the shipped path) by
`test/support/intake/launcher.ts`. `startTarget(runtime, { page? })`
(`test/support/intake/harness.ts`) starts the launcher and returns a control
handle speaking its line protocol (`create`, `outcome`, `cancel`, `status`,
`pending`, `sink`, `stored`, `exit`). `create` also returns the session's page
key, test-only, so the suite can verify proofs; stored values come back as
SHA-256 digests. `test/support/intake/raw-http.ts` sends byte-exact requests
(duplicate headers, absolute-form targets) that `fetch` cannot.

Some malformed requests are answered by the platform before the handler, so
without our headers: Node 400 (no `Host` on HTTP/1.1, a bad method, duplicate
`Content-Length`), Bun 400, 413, 501 or 505, both 431 for a header block over
16 KiB, or a closed connection. The suite accepts those statuses where it
says so.

## Form tests

`test/support/ui/form.ts` has the sessions, the messages and the helpers for
the first three:

| What | Where | How |
|---|---|---|
| Behaviour: checks, secrecy, links, the store choice, outcomes | `src/ui/form/update.test.ts` | `drive(session)` runs the pure `update`; `send(...)` messages, then look at `model` and at the `effects` it asked for. |
| The host's answers, failures and the expiry | `src/ui/form/store.test.ts` | `makeIntakeStore` with a fake host; Vitest's fake timers for the expiry. |
| Markup: roles, names, ARIA, attributes, fixed text, hostile text | `src/ui/IntakeForm.test.ts` | `render(session, model)`: React's own static markup, parsed into a small tree. No DOM and no events. |
| What React is given: no typed value | `src/ui/form/viewState.test.ts` | Walks the `ViewState` of every state of the form. |
| Events, focus, what the controls hold, what the page adds | `src/ui/form.browser.test.ts` | Real Chromium (below). |
| What the document's memory still holds at the end | `src/ui/memory.browser.test.ts` | Real Chromium, heap snapshots (below). |

A typed value is never in the markup, so a test of what a control holds
belongs in the browser.

## Browser tests

`*.browser.test.ts` use `playwright-core` (pinned to the version whose
Chromium revision is installed) with one headless Chromium per file
(`test/support/ui/browser.ts`). Targets: `test/support/ui/local-server.ts` (a
local server with real CSP headers, a page key per token, scripted `hello` and
submit replies with valid, wrong or no proofs, dropped connections),
`test/support/ui/mcp-host.ts` (a three-origin MCP Apps host: host, App and an
attacker frame), and the real server under Bun and Node
(`src/ui/real-server.browser.test.ts`, through
`startTarget(runtime, { page: "real" })`).

`src/ui/engines.browser.test.ts` is the exception: a small smoke test in
Firefox and WebKit, Safari's engine, of the real page against the real server
(open the link, store, paste several lines, cancel, and the `Origin` the
browser sends, I3) and of the MCP App in the test host (the same, encrypted,
I12). It also stores through the App in every kind of frame a host may use
(`EMBEDDINGS` in `mcp-host.ts`; `startMcpHost({ embed })`), in all three
engines. What the engines do differently belongs there, everything
else in Chromium. The engine is an argument: `openPage("firefox")` or
`browser("webkit")`, `"chromium"` by default. Start each such test with
`skipWithout(engine, context)`: on your machine it skips a test whose engine
is not installed and says so; in CI (`CI` set) it never does, so a missing
engine fails there, as a missing Chromium does everywhere. The DevTools
protocol helpers below (fonts, heap) are Chromium only.

`src/ui/profile.browser.test.ts` is another: what a browser writes to disk of
the form (I9). `openPage` gives a page a context in memory, and the headless
shell saves no sessions, so `openProfile(test)` (`test/support/ui/profile.ts`)
starts the whole Chromium with a profile in a temporary directory.
`filesWith(text)` names the profile's files that hold a text. Look first for
the text of an ordinary control, which Chromium saves within seconds, or an
empty answer proves nothing. Like `skipWithout`, `openProfile` skips the test
when that browser is not installed, but not in CI.

`openPage()` installs runtime guards in every frame (`installGuards`): any use
of storage, `document.cookie`, `history.pushState`/`replaceState`,
`window.name` writes, `eval`/`Function`, XHR, WebSocket, EventSource,
`sendBeacon`, `window.open` or workers is recorded (`recorded.touches(frame)`),
and every request is recorded (`recorded.requests`). Tests of our documents
expect no touches and only their own requests, and fail on any CSP violation
and any console output, except Chrome's own "Failed to load resource" line for
a status the test scripted. Chrome retries a POST once when a reused
connection closes before any answer, so script a dropped reply twice.

The App encrypts what it submits (I12). `makeReceiver()`
(`test/support/ui/receiver.ts`) makes a session key: give the App its
`submitKey`, and `read(params)` checks that a `tools/call` is exactly a sealed
submit and returns what the user sent, opened with the server's code.
`src/ui/mcp.browser.test.ts` scans everything the App sent the host after
every test. `INSECURE_HOSTNAME` (`browser.ts`) as the host's `appHostname`
serves the App outside a secure context, where a browser has no WebCrypto.

`src/ui/form.browser.test.ts` and `src/ui/memory.browser.test.ts` run the form
in both hosts (`onLocalPage`, `inTheApp` and `HOSTS` in
`test/support/ui/hosts.ts`). `valueTraces`
(`test/support/ui/traces.ts`) looks for typed canaries in every attribute,
text node and the markup, and for canaries and any `Redacted` through the
props, fibers and state React hangs on the elements (I9). `recordInsertions`, an init script, records
every style or script element, inline style and CSS rule a document gets
from its first byte on (I4); an element in the served HTML is in the record
too, so a test compares it with what the document is served with.

`storeSelect` and `lifetimeSelect` (`test/support/ui/browser.ts`) find the
form's two selects by their labels in the page or the App's frame. Set one with
Playwright's `selectOption({ label })`; `offered` gives its options' texts and
`chosen` the one it shows (I11). The list the browser opens is not part of the
page, so no test sees it drawn: `textContrasts` checks each option's colours.

`test/support/ui/heap.ts` asks what a document's JavaScript memory holds (I9):
a heap snapshot of the frame over the DevTools protocol, after a forced garbage
collection. `heldInHeap(frame, texts)` gives the indexes of the texts found;
use it while the form is being edited, since an empty snapshot would prove
nothing. `holdersInHeap(frame, texts)` gives the path of property names to each
text found, never the text, so a failure says what keeps the value and prints
no canary; it is slower. A file that takes snapshots of the App calls
`isolateSites()` (`browser.ts`) first: the App's frame then has its own process
and memory, and what the test host keeps is not in it. Memory outside the
JavaScript heap is not covered.

To prove which fonts drew the form, not which ones CSS declares, use
`renderedFonts(frame, selector)`: Chromium's own record
(`CSS.getPlatformFontsForNode` over the DevTools protocol) of the font
family, web or local, behind the text of every element under `selector`,
inside form controls too. `bundledFontProblems(frame, ".intake")` turns it
into problems (empty when every element was drawn with the embedded Public
Sans or Roboto Mono and `document.fonts` has both loaded). The real-browser font
tests and `scripts/screenshots.ts` use it; `document.fonts.check` alone is
true for a face that is declared but unused, so it proves nothing.

To paste as a user does, grant the page's origin `clipboard-read` and
`clipboard-write` (`page.context().grantPermissions`), write the text with
`navigator.clipboard.writeText` from the top page, focus the field and press
`ControlOrMeta+V`: a trusted paste, which the browser really inserts unless
the page cancels it (a synthetic `paste` event never inserts anything). In
the MCP App the clipboard is written from the host page and the keys go to
the App's frame. To see only whether the form takes a paste, and with exact
line endings, dispatch a `ClipboardEvent` whose `clipboardData` you fill
(`paste` in `test/support/ui/hosts.ts`). Playwright's Firefox has
neither permission, and there such an event carries no text: copy from a
second tab instead (`copy` in `src/ui/engines.browser.test.ts`). `fillAndStore`
(`test/support/e2e/local-store.ts`) pastes a value of several lines this
way and waits for the hidden summary row; `frameSurfaces` reads textarea
values as well as inputs, so the leak scan sees a revealed multi-line value.
In `test/e2e/local-store.test.ts`, `linesDigest` is a small Node script a
child runs to report a value's SHA-256, line count and whether it has a CR,
never the value.

Setup, once per machine:

```sh
bunx playwright-core install chromium-headless-shell
sudo "$(command -v bun)" x playwright-core install-deps chromium   # with root
sh scripts/setup-browser-libs.sh                                   # or, without root (Debian/Ubuntu)
```

The rootless script unpacks the libraries into `~/.cache/secrets-browser-libs`
(or `$SECRETS_BROWSER_LIBS`), which `browser.ts` picks up.

For the smoke test in the other engines, optional on your machine:

```sh
bunx playwright-core install firefox webkit
sudo "$(command -v bun)" x playwright-core install-deps firefox webkit   # Linux
bunx vitest run src/ui/engines.browser.test.ts
```

For the test with a profile on disk, also optional on your machine, the whole
Chromium (it needs the same libraries as the headless shell):

```sh
bunx playwright-core install chromium
bunx vitest run src/ui/profile.browser.test.ts
```

There is no rootless script for the libraries of Firefox and WebKit. Firefox
often needs none beyond what a desktop has; WebKit needs many, and its
launcher looks only in the system's folders and its own, so without root it is
easiest left to CI.

## Runner on Node and Bun

The shipped binary spawns through Bun's own `node:child_process`, so a green
Node run proves nothing about process groups, signals or environments there.
The runner's behaviour lives in scenarios (`test/support/runner/scenarios.ts`)
that only observe; the assertions are in `test/support/runner/checks.ts`.
`src/runner/Runner.test.ts` applies them under Node with `NodeServices`, and
`src/runner/Runner.bun.test.ts` runs `test/support/runner/bun-checks.ts` under
Bun with `BunServices` and applies the same checks. Add new runner behaviour
as a scenario so both runtimes cover it. The encryption of the in-chat
submit is checked the same way: `test/support/hpke/checks.ts` holds the RFC's
vectors and the refusals, run on Node by `src/domain/hpke.test.ts` and on Bun
by `src/domain/hpke.bun.test.ts`.

## Negative controls

A check that cannot fail proves nothing. These show the checks bite:

- `test/e2e/harness-negative.test.ts` runs `test/e2e/fixtures/leaky.fixture.ts`
  and `revision.fixture.ts` (through `vitest.fixtures.config.ts`, in a child
  Vitest), most of it against `leaky-server.ts`, and asserts that the automatic
  check failed each leaky server for the right reason (raw, base64, base64 at
  offset 2 with a newline, hex, form-urlencoded JSON text, stderr, `op` argv,
  a plain `secret_submit`, stdout noise, an unused answer, a client of the
  other MCP generation, in both directions) and passed the clean control.
  Extend the fixture when the scanner learns a new form.
  `SECRETS_E2E_TMPDIR` lets it collect the directories the failing fixtures
  keep.
- `test/e2e/process-probe-control.test.ts` points the hardening probe
  (`test/support/e2e/parent-probe.py`) at an ordinary unhardened process and
  requires it to find the canary, so the hardening test cannot pass because
  the probe reads nothing.
- `test/e2e/shipped-artifact.test.ts` pairs each "absent" check with a string
  that must be present.
- By hand, recorded so they can be repeated: with only the in-process lock
  (`lock: undefined` in the guard), the cross-server tests fail (red-team "per
  process", "SIGSTOP"; e2e "two servers"); with a no-op sweep, the escape tests
  fail (red-team "escaped a finished run"; e2e "left behind", "op leaves
  behind"); with a sweep that ends when a scan of `/proc` finds nothing, or only
  killed processes, four tests of `reaper.bun.test.ts` fail; with the token
  appended to `content`, `secret_submit` arguments logged, or an extra field in
  the approval schema, e2e intake tests fail; with the form sending its submit
  in the clear, the server taking a plain one, or the token left out of the
  encryption's associated data, the I12 tests fail. For the approval prompt
  (C3), one at a time: the words of the first and last line left whole in agent
  text; a check that names an end without its sign, or puts the verb last; two
  spaces shown as they are; a line broken inside a word; the last line not moved
  right, or with more words after the one the check names; lines not broken
  earlier when it cannot reach far enough; the short form allowed 5 lines, 75
  columns or a note of 600 characters; a long note over 1,900 characters or with
  part of a request; `ctrl+o` offered despite a link, a passed-through variable,
  a `\u{...}` or a long run of spaces, or without "only"; an unknown argument of
  `run` ignored; linked secrets not counted; the link warning only in the note;
  the local-store sentence left out. For each, a unit test fails. For questions
  in MCP 2026-07-28 (C7, C6), one at a time: a handle not spent by the call
  that names it, by one the protocol layer refuses, by one for an unknown tool
  or another method, or at the time limit; another tool, other arguments or the
  keys' order not compared as C7 says; an answer taken without a handle, or
  from another key; an unknown handle that starts the call; a time limit that
  begins again when the question is asked again; capabilities of the first
  call, or none looked at; no bound on open questions; a cancelled call, or the
  server's end, that leaves the work running; a cancelled call or a refused
  answer that does not wait for the work to end; arguments that cannot be
  compared taken as the same; a prompt taken back before 30 s, before the
  waiting request's 35 s, or never; a wait that ignores the call's budget, or a
  budget that does not start again with the answer. For each a unit test fails,
  and for most of those a client can see, one in
  `requeststate.redteam.test.ts` or `elicitation.redteam.test.ts`. A handle that is logged, shown or the same
  twice, or a second question in one result, fails every e2e test that asks,
  and a form that asks for more than the yes fails them and the red team's
  hand-written calls (I8). A form that outlives its stopped call, or whose
  question has another time limit than the form (I1), fails the test of that
  name in `intake.test.ts` or `requeststate.redteam.test.ts`. The channel not
  chosen again after an overwrite approval, a finished form reported as
  declined, and a form that takes a question for an outcome each fail the test
  of their name. Handles are spent
  twice over (by the call, and when the question ends): with the first alone
  removed only the test that asks again fails. One at a time again, each fails
  the test of its name: one call of a store outside the guard (X6); the local
  store's directory, or an entry read after its header, not looked at again
  (T1, C4); what `op` prints after a store kept (S6); an overwrite's secret not
  looked up again (I6); counted ids for a client of MCP 2025-06-18 (C6); the
  installer's look after its last move. A strengthened
  red-team test is confirmed to fail against a scratch copy of `src` with its
  protection removed.

When adding a protection, do the same: remove it in a scratch copy, see the
test fail, restore it.

## The red-team suites

`test/redteam/` holds attacks written by a reviewer who did not write the code
under attack, or where the file's header says so by its author. They are organised by area
(`core`, `intake`, `mcp`, `process`) and, within a file, by invariant. Titles
follow the same convention as every other test: the invariant ID, then what
holds when the test passes, never a description of a past bug. A test must
assert the protection itself; one that returns early because an attack
"cannot happen" passes vacuously.

Conventions:

- The MCP and process suites go through the real server via the e2e harness,
  so the automatic checks run after every test; every credential and secret
  is a canary, so a successful attack also fails the transcript scan.
- `redteam-process` scans every process's `/proc` entries for canaries, so it
  runs one file at a time, after every other project, and
  `redteam-process-2026` after it.
- New attacks go in the file for the area and invariant they target.
  Repeat an independent review before a [release](releasing.md).

## Platform notes

- **Finding Bun.** Tests that launch Bun (the source server, the Bun runner
  checks, the `flock` and subreaper probes, the intake launcher) find it only
  through `bunExecutable()` in `test/support/bun.ts`: `SECRETS_E2E_BUN`, then
  the first executable `bun` on `PATH` (CI installs the pinned Bun into
  `$RUNNER_TEMP/bun`), then `~/.bun/bin/bun`; none of them is a thrown error
  naming what was tried. Never hardcode a Bun path.
- **Names the OS adds.** Exact checks of a child's environment (X3, X7) ignore
  only the names the OS adds to every process by itself, listed per platform
  in `test/support/os-env.ts` (macOS: `__CF_USER_TEXT_ENCODING`; Linux: none).
  A check that runs a shell must allow the shell's own (`PWD`, `SHLVL`, `_`).
- **What skips by MCP revision.** In the `-2026` projects: guessed ids of the
  server's requests (`approval-gate.test.ts`), a JSON-RPC error with an
  approving-looking payload, a cancelled call whose prompt is withdrawn
  (`elicitation.redteam.test.ts`) or whose form ends (`intake.test.ts`), and a
  session beside MCP 2026-07-28 on one connection
  (`requeststate.redteam.test.ts`): that revision has no requests of the server
  and no session. In the others: the members only its results have
  (`mcp.test.ts`).
- **What skips where.** Linux only: the descendant sweep and subreaper tests,
  the `/proc` probes of hardening and stdout, the red-team checks that
  read `/proc` (macOS has no `/proc` and no subreaper), and the
  pseudo-terminal tests of the commands. The probe and pseudo-terminal tests
  also need `python3`: without it their titles end with why they are skipped,
  and in CI (`CI` is set) their files fail instead
  (`test/support/python.ts`). The local store's file tests need Linux or macOS
  (`isUnix`). The P6 red-team test of the files the binary ignores
  (`startup.redteam.test.ts`) runs only against a compiled binary.
  Tests of the darwin release binaries skip unless `bun run build:release`
  made them. Install tests skip a shell or fetcher the host lacks. The
  Firefox and WebKit tests, and the one with a Chromium profile on disk, skip
  a browser that is not installed, except in CI
  ([Browser tests](#browser-tests)). The live
  `op` run skips unless `SECRETS_LIVE_OP=1`.
- **Temp directories on macOS** are reached through the `/var` ->
  `/private/var` symlink: compare paths a child reports with `realpathSync`.
- **P4 decoys.** `test/e2e/mcp.test.ts` sets `SECRETS_PROVIDER`,
  `SECRETS_PROVIDER_KIND` and `SECRETS_IN_MEMORY`, names the server does not
  read, to show that no setting selects the in-memory provider.
  `test/redteam/process/startup.redteam.test.ts` checks that the compiled
  binaries embed no test material (`fake-op`, `FAKE_OP_`, `cnry+`,
  `test/support`, `SECRETS_E2E`, the repository path).
