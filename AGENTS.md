# Working on `secrets`

`secrets` is a CLI and MCP server that lets AI agents use credentials from a
password manager without ever seeing them. `secrets mcp` starts the server:

```
claude mcp add secrets -- secrets mcp
```

Read [docs/security.md](docs/security.md) before changing anything. Security
is the first priority of this project; convenience never outranks an
invariant listed there.

`README.md` is for users of the tool. Contributor and agent notes go here or
under `docs/`.

## Rules

- **No secret value leaves the process.** Not in a tool result, an error, a
  log line, a file, or a subprocess argument. Carry values as `Redacted` and
  unwrap them only at the point of use (the child's env, the provider's
  stdin).
- **Fail closed.** If approval, capability detection, validation or the
  provider is in doubt, do nothing and return an error.
- **Every invariant has a test** that names its ID in the title (`S3: ...`).
  A new behaviour that touches secrets, consent, execution or intake needs a
  new or updated invariant in `docs/security.md` and a test for it.
- **Tests use canaries**, never realistic-looking credentials. Get them from
  the canary helper so the leak scanner knows about them.
- Do not add a tool, flag, env var or provider that returns or prints a
  secret value, including for debugging.
- Check the Effect API against the docs shipped in
  `node_modules/effect/ai-docs/` and the `.d.ts` files before using it. Most
  of what this project uses (`effect/ai`, `effect/ui`, `effect/cli`,
  `effect/process`) is marked unstable and is newer than most training data.
- Dependencies are a supply-chain risk for a credentials tool. Add one only
  when needed, pin exact versions, and say why in the commit. `bunfig.toml`
  refuses versions younger than 14 days (`minimumReleaseAge`); the Effect
  packages and the `ws`/`undici` releases they require are excluded by name.
  Do not widen that list casually.
- Nothing but MCP frames may reach stdout in `secrets mcp`. Logs go to stderr
  (`References.LogToStderr`), and `console.*` is redirected to stderr. Biome
  forbids `console` in `src/`.
- Commit with the `commit` skill (`.agents/skills/commit/SKILL.md`).

## Stack

- TypeScript, strict. Bun for install, scripts and the compiled binary.
- Effect 4.2: `effect/ai` (`McpServer`), `effect/cli`, `effect/process`,
  `effect/http`, `effect/ui` + `effect/ui/html` for the intake form.
- Tests: Vitest with `@effect/vitest`; property tests with fast-check
  (`fc.assert(fc.property(...))` inside `it`). Vitest itself runs under
  **Node**, not Bun: it is the supported runtime for Vitest and its workers.
  Tests that spawn processes in-process use `NodeServices.layer` from
  `@effect/platform-node` (dev dependency). The shipped code only uses
  `@effect/platform-bun` (in `src/cli/main.ts`); everything below the CLI
  depends on the platform-neutral services (`ChildProcessSpawner`, `Stdio`).
- E2E client: the official `@modelcontextprotocol/sdk`, deliberately not
  Effect's client. E2E tests run in Vitest (Node) and spawn the server as
  `bun src/bin.ts mcp` or as `dist/secrets mcp`.

## Architecture

```
src/
  bin.ts       entrypoint (`bun build --compile` input)
  version.ts
  domain/      SecretName, FieldName, SecretRef, EnvVarName, metadata, errors
  provider/    SecretProvider service + InMemory (tests only) + onepassword/ (op CLI)
  masking/     Masker: streaming, boundary-safe redaction (S2-S4)
  runner/      spawn argv with injected env, masked and capped output (X1-X5)
  approval/    elicitation-based consent, fails closed (C1-C5)
  intake/      sessions, localhost page server, submit handling (I1-I7)
  ui/          the intake form (Effect UI), shared by the MCP App and localhost page
  mcp/         tool definitions and the server layer
  cli/         `secrets mcp` (more subcommands later)
test/
  support/     canary.ts, leak-scanner.ts, provider-contract.ts,
               fake-op/ (the fake `op`), e2e/ (harness, transport, setup)
  e2e/         real CLI over real MCP stdio, driven by the official SDK client
    fixtures/  test-only MCP servers (deliberately leaky; one that elicits)
  (unit tests sit next to the code as *.test.ts)
```

`masking/`, `runner/`, `approval/`, `intake/` and `ui/` do not exist yet.

Status: `secrets_list` works end to end against 1Password (via `op`). The
1Password provider implements `list` only; `exists`, `resolve` and `put` fail
with `NotImplemented` (the contract suite asserts that until they land).

Modules depend on service interfaces, not on each other's implementations, so
each can be tested with a layer swapped in.

### Provider interface

```
list()                     -> metadata only: name, field names, updatedAt
exists(name)               -> boolean, without reading a value
resolve(ref)               -> Redacted<string>      (internal; only after approval)
put(name, fields)          -> stores Redacted values (create; never silent overwrite)
childEnvDenylist           -> env var names to strip from spawned commands
```

A secret has a name and one or more fields. A single token is the field
`value`; a login is `username` and `password`. A reference is `NAME` (meaning
`NAME.value`) or `NAME.field`.

The 1Password provider maps a secret to an item titled `NAME` in one
configured vault (`SECRETS_VAULT`, default `Agents`), with fields by label. It
shells out to `op`; values go in over stdin and come back over stdout, never
through argv.

1Password details that matter:

- `op item list --vault V --format json` returns metadata only (id, title,
  version, vault {id,name}, category, last_edited_by, created_at, updated_at,
  tags); **no fields**. To learn field names, `list` runs
  `op item get <id> --vault V --format json` per item, which returns the whole
  item *including values* (JSON output is not concealed). The provider decodes
  labels only and drops the rest, but plaintext does pass through the process
  during `list`. The C2 "no read before approval" check must therefore be
  about `resolve`/`op read` of the approved secret, not about any `item get`.
  Do not remove this note without a better mechanism.
- All `op item` argv is built in one place (`itemCommand` in
  `OnePassword.ts`), which always adds `--vault <configured>` (P1) and puts
  positionals after `--` (P3). Only item IDs from `op`'s own output (checked
  against `^[a-z0-9]{26}$`) and validated names may be positionals.
- `op` stderr is classified into a fixed category (`OpCli.classifyStderr`) and
  dropped. It is never logged or returned (S6).
- Items whose title is not a valid `SecretName`, and fields whose label is
  not a valid `FieldName` (e.g. `notesPlain`), are invisible.
- Unverified against a real `op`: `--` before positionals, and the exact
  stderr wording used for classification. Check both with `SECRETS_LIVE_OP=1`
  once the live contract run exists.

### MCP tools (v1)

| Tool             | Input                                                                    | Result                                                        |
| ---------------- | ------------------------------------------------------------------------ | ------------------------------------------------------------- |
| `secrets_list`   | none                                                                     | names, field names, timestamps                                |
| `run`            | `command: string[]`, `env: { ENV_NAME: ref }`, `cwd?`, `timeoutSeconds?` | `exitCode`, masked `stdout`/`stderr`, `timedOut`, `truncated` |
| `secret_request` | `name`, `fields`, `reason`                                               | `name`, field names, `stored` or `declined`                   |
| `secret_submit`  | app-only; session token + values                                         | acknowledgement only                                          |

`run` order of operations: validate input, check the refs exist (no value
read), freeze the request, ask for approval, and only then resolve, spawn,
mask, cap and return.

`secret_request` uses the in-chat MCP App form when the client supports MCP
Apps, and falls back to URL-mode elicitation pointing at the localhost page.
Both render the same form component and differ only in how they submit.

## Testing

Three layers, all required to pass before a commit:

1. **Unit and property tests** next to the code. Masking and validation are
   property-tested; time-dependent logic uses `TestClock`.
2. **Provider contract suite**: one set of tests run against every provider
   (in-memory, 1Password via fake `op`, and real `op` when
   `SECRETS_LIVE_OP=1`).
3. **E2E** in `test/e2e/`: spawn the real CLI, speak MCP over stdio with the
   official SDK client, script the user's elicitation answers, and scan every
   byte the server wrote for canaries after each test. Runs against the source
   entrypoint by default and the compiled binary when `SECRETS_BIN` is set.

### Fake `op`

`test/support/fake-op/` provides an `op` executable that tests put first on
`PATH`. Its contract:

- `FAKE_OP_STATE`: path to a JSON file holding vaults and items; the fake reads
  and writes it.
- `FAKE_OP_LOG`: path to a JSONL file; the fake appends one record per
  invocation with `argv` and `stdin`. Tests assert on it (for example, that no
  canary is ever in `argv`, and that no read happens before approval).
- `FAKE_OP_FAIL`: optional failure mode (`not-signed-in`, `stderr-leak`, ...).

It must follow the real `op` CLI's documented flags and JSON shapes closely
enough that the provider code is identical for both.

Implemented: `op --version`, `op whoami [--format json]`,
`op item list [--vault] [--categories] [--tags] [--favorite] [--include-archive] [--format json]`,
`op item get <id|title> [--vault] [--fields label=a,label=b] [--format json]`.
Global flags (`--account`, `--format`, `--session`, ...) are accepted; unknown
flags fail as cobra would. Errors go to stderr as `[ERROR] <date> <message>`
with exit 1, using the real CLI's wording ("isn't a vault in this account",
"isn't an item in the ... vault", "You are not currently signed in").
JSON shapes follow the official `@1password/op-js` types (`Item`, `Field`,
`ListAccount`); the CLI reference pages do not document output shapes.

- Layout: `main.ts` (entry, dispatch, fail modes), `cli.ts` (flag parsing,
  `Context`, log), `state.ts` (state types, `buildState` seeding),
  `commands/item.ts` (`ITEM_COMMANDS`), `index.ts` (`setupFakeOp()` for tests).
  To add `item create`/`item edit`/`read`: write a handler in `commands/`,
  register it, read values only via `ctx.readStdin()` (so the log records
  them as stdin), and persist with `ctx.save()`.
- Log record: `{ argv, stdin, opEnv, exitCode }`. `stdin` is `null` unless the
  command read stdin; `opEnv` lists the names (never values) of `OP_*`
  variables the fake saw (use it for X3).
- Fail modes: `not-signed-in`, `stderr-leak` (prints every stored value on
  stderr, exit 1), `malformed-json` (exit 0, truncated JSON containing
  values), `crash` (exit 2, no output).
- It runs under `node` with type stripping (plain TS, `node:` imports only,
  no build). `setupFakeOp(seed)` writes a `bin/op` shim with absolute paths
  to node, the state and the log, so it works when the compiled binary spawns
  `op` through PATH. `test/support/fake-op/op` is for manual use.

### Canaries and the leak scanner

`makeCanary()` (`test/support/canary.ts`) returns `cnry+<24 base62>` and
registers it. `scanForLeaks(bytes)` looks for every registered canary in each
S2 form (raw; base64/base64url at offsets 0-2, with and without trailing
newline; hex lower/upper; percent-encoding incl. lowercase and every-byte)
plus JSON-escaped and any 16-character window. Its tests check each form is
actually detected.

### Provider contract

`providerContract({ name, layer: (seed) => Layer, implemented? })` in
`test/support/provider-contract.ts`. Run from `src/provider/InMemory.test.ts`
and `src/provider/onepassword/OnePassword.test.ts` (fake `op`, with a decoy
item of the same name in another vault). Operations not in `implemented` are
asserted to fail with `NotImplemented`; add them to the list as they land.

### E2E harness

`test/support/e2e/harness.ts`:

- `startServer({ seed, vault, env, failMode, elicitation, command })` spawns
  `secrets mcp` (source, or `SECRETS_BIN`) in a temp dir with a clean env
  (no inherited `OP_*`), the fake `op` first on PATH, and connects the SDK
  `Client` through `RecordingStdioTransport`, which records every raw byte of
  stdout and stderr before parsing.
- `elicitation: { supported?: boolean, modes?: ["form","url"], answers: [...] }`
  scripts the user. Answers: `{action:"accept",content}`, `{action:"decline"}`,
  `{action:"cancel"}`, `{action:"error"}` (JSON-RPC error), or a function of the
  request. `server.elicitations` records what was asked. A request with no
  answer left is declined and fails the test; unused answers fail it too
  (`allowUnused` to opt out).
- `canaryItem(title, fields)` seeds an item with canary values;
  `server.opLog()` reads the fake `op` log; `resultText(result)`.
- `test/support/e2e/setup.ts` (a Vitest setup file) runs after **every** e2e
  test: closes its servers and fails the test on any canary in stdout, stderr
  or `op` argv, any non-JSON-RPC byte on stdout, or unscripted/unused
  elicitations.
- Negative controls: `test/e2e/harness-negative.test.ts` runs
  `test/e2e/fixtures/leaky.fixture.ts` in a child Vitest and asserts the
  automatic check failed each leaky server (raw, base64, base64 at offset 2
  with newline, hex, stderr, argv, stdout noise) and passed the clean control.
  `harness-elicitation.test.ts` exercises the elicitation API against
  `fixtures/elicit-server.ts`. Keep both green; extend the leaky fixture when
  the scanner learns a new form.

## Commands

```
bun install
bun run check        # typecheck (tsc 7) + lint/format check (biome)
bun run format       # biome check --write
bun run test         # unit + property + contract (Vitest project "unit")
bun run test:e2e     # e2e against the source entrypoint (project "e2e")
bun run build        # compile the standalone binary to dist/secrets
bun run test:e2e:bin # e2e against dist/secrets
bun run verify       # all of the above, in order
```

Bun is expected at `~/.bun/bin/bun` or on PATH (`SECRETS_E2E_BUN` overrides
it for the e2e harness).

## Effect notes (4.2, verified)

Non-obvious facts about the APIs used here. Check `.d.ts` files before relying
on anything else.

- Imports: `effect` (core), `effect/ai` (`McpServer`, `McpProtocol`,
  `McpSchema`, `McpTest`, `Tool`, `Toolkit`), `effect/cli` (`Command`,
  `Flag`, `Argument`), `effect/process` (`ChildProcess`,
  `ChildProcessSpawner`), `@effect/platform-bun` (`BunRuntime`,
  `BunServices`), `@effect/platform-node` (`NodeServices`, tests only).
- Services: `class X extends Context.Service<X, Shape>()("id") {}`, built with
  `Layer.effect(X, Effect.gen(...))` and `X.of({...})`. Errors:
  `Schema.TaggedError<E>()("Tag", fields)`. Do not name an error field `name`
  (shadows `Error.name`); override `get message()` for a safe message.
- Schema: `Schema.String.check(Schema.isPattern(re)).pipe(Schema.brand("B"))`;
  `Schema.decodeUnknownResult(schema)(u)` returns a `Result`. A `SchemaError`
  message can quote the input: never surface one for data that may hold a
  value (op output, elicitation content).
- MCP tools: `Tool.make("name", { description, parameters?, success, failure })`
  (+ `.annotate(Tool.Readonly, true)` etc.), `Toolkit.make(...)`,
  `Toolkit.toLayer(Effect.gen(... Toolkit.of({ name: handler })))`, then
  `McpServer.toolkit(kit).pipe(Layer.provide(handlers))` as `registrations`
  of `McpServer.layerStdio({ name, version, protocols, registrations, onStdinEnd: "interrupt" })`.
  With `onStdinEnd: "interrupt"`, `Layer.launch` returns when the client
  closes stdin, and the process exits 0.
- A declared failure that is an `Error` with a message becomes
  `{ isError: true, content: [{ type: "text", text: message }] }`; other
  causes (defects) are logged with `Effect.logError(cause)` and replaced by a
  generic message. So: map provider errors to a safe declared failure, and
  never let a defect carry a value (it would reach stderr).
- Protocols: `[McpProtocol.v2025_11_25, v2025_06_18, v2025_03_26]` (the SDK
  client's latest is 2025-11-25). Do not add `v2026_07_28`: it is sessionless,
  so handlers lose `McpServerClient` and `McpServer.elicit` is unavailable.
- Elicitation (verified against the SDK client over stdio):
  `McpServer.elicit({ message, schema })` returns the decoded content on
  accept; fails with `ElicitationDeclined` on decline **and** when the client
  did not advertise elicitation (`cause._tag: "McpReverseOperationUnsupported"`);
  **interrupts** the handler on cancel; and **dies** with a `SchemaError` when
  the accepted content does not match the schema. Approval must treat all four
  non-accept outcomes as "do not run" (catch the interrupt and the defect, do
  not let the defect be logged with user content). `McpServer.clientCapabilities`
  reads the client's declared capabilities.
- Logging: the default logger writes to **stdout** unless
  `References.LogToStderr` is `true` (set in `src/cli/main.ts`). Any test
  server built without it fails the harness's stdout check.
- Child processes: `ChildProcess.make(cmd, args, { extendEnv, env, stdin, stdout, stderr })`;
  `env` values may be `Redacted` (unwrapped only for the child); stdin may be
  `"ignore"` or a `Stream<Uint8Array>`. `spawner.spawn(cmd)` needs a `Scope`
  and gives `stdout`/`stderr` streams and `exitCode`. Spawn failures are
  `PlatformError` with `reason._tag` (`"NotFound"` for a missing executable).
  Without `extendEnv: true`, `env` replaces the environment (no PATH).
- `Redacted.make(v, { label })` prints as `<redacted:label>` in `String`,
  JSON and inspect.
- Testing: `it.effect` from `@effect/vitest`; `it.effect.each`; layers via
  `Effect.provide(layer)`. `McpTest.makeClient` exists for in-process MCP
  tests but rejects server-to-client requests (no elicitation), so approval
  tests belong in e2e.
- CLI: `Command.make("name", {flags}, handler)`, `Command.withSubcommands`,
  `Command.run({ version })`, provided `BunServices.layer`, run with
  `BunRuntime.runMain`. The root command also gets `--log-level`,
  `--completions` and `--wizard` for free.
