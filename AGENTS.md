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
  refuses versions younger than 14 days (`minimumReleaseAge`); the exact
  Effect 4.2.0 releases and the `ws`/`undici` releases they require are
  excluded as `name@version` until the expiry noted there. Never add a bare
  package name. `verify` starts with `bun install --frozen-lockfile`.
- Nothing but MCP frames may reach stdout in `secrets mcp`. Logs go to stderr
  (`References.LogToStderr`), and everything else that writes to stdout is
  redirected to stderr at the descriptor level (see "Process hardening").
  oxlint forbids `console` in `src/` (`.oxlintrc.json`).
- Commit with the `commit` skill (`.agents/skills/commit/SKILL.md`).

## Stack

- TypeScript, strict. Bun for install, scripts and the compiled binary.
- Lint: oxlint (`.oxlintrc.json`; warnings fail `check`). Format: oxfmt
  (`.oxfmtrc.json`): TS, JSON and CSS only, imports sorted; Markdown, YAML
  and TOML are left as written, shell scripts are not formatted. A
  suppression is `// oxlint-disable-next-line <plugin>/<rule> -- <reason>`;
  unused ones are errors. Import sorting keeps each side-effect import
  (`import "./x.ts"`) in its slot but sorts the other imports around it, so
  an import that must be evaluated first (`startup.ts` in `src/bin.ts` and
  the red-team stdout fixture) goes at the very top.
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
  runner/      spawn argv with injected env in a minimal environment, masked and capped output (X1-X5, X7)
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

Status: all four tools work end to end against 1Password (via `op`):
`secrets_list`, `run`, and secret intake (`secret_request` /
`secret_submit` with the MCP App or the localhost page; see "Secret intake
over MCP"). Nothing has been tried with a real MCP host or a real 1Password
account yet (see `docs/security.md`, "Known gaps").

Modules depend on service interfaces, not on each other's implementations, so
each can be tested with a layer swapped in.

### Provider interface

`src/provider/SecretProvider.ts`:

```
list:    Effect<ReadonlyArray<SecretMetadata>, ProviderError>
         SecretMetadata { name, fields: FieldMetadata { name, sensitive }[], updatedAt? }
         metadata only (S8); fields are a hint and may be empty
exists:  (name: SecretName) => Effect<boolean, ProviderError>          metadata only (S8)
resolve: (ref: SecretRef) => Effect<{ value: Redacted<string>, sensitive: boolean }, ProviderError>
         the only value-returning operation; only after approval (C2)
put:     (name: SecretName, fields: { name: FieldName, sensitive: boolean, value: Redacted<string> }[],
          options: { overwrite: boolean }) => Effect<void, ProviderError>
         SecretAlreadyExists when the name exists and overwrite is false (I6)
childEnvDenylist: ReadonlyArray<string>                                env names/prefixes to strip (X3)
```

`ProviderError` = `InvalidInput | SecretNotFound | FieldNotFound |
SecretAlreadyExists | SecretAmbiguous | ProviderUnavailable | NotImplemented`.
Every provider re-validates its inputs (`checkName`, `checkRef`,
`checkPutFields` in `SecretProvider.ts`) and fails with `InvalidInput` before
touching its backend (P2/P3): brands can be forged with a cast. `put` also
refuses no fields, duplicate field names and empty values. It does **not**
enforce S5's minimum length; intake and `run` do.

A secret has a name and one or more fields. A single token is the field
`value`; a login is `username` and `password`. A reference is `NAME` (meaning
`NAME.value`) or `NAME.field`.

### 1Password

The provider maps a secret to an item titled `NAME` in one configured vault
(`SECRETS_VAULT`, default `Agents`). It shells out to `op`; values go in over
stdin and come back over stdout, never through argv.

`op` calls, all built by `itemCommand` in `OnePassword.ts`, which always adds
`--vault <configured>` (P1) and puts positionals after `--` (P3). The only
positionals are item IDs from `op`'s own output (checked against
`^[a-z0-9]{26}$`) and `-`. Agent-derived strings (validated field names) only
appear inside flag values (`--fields label=<field>`, `--tags=...`).

| Operation  | `op` calls                                                                                                                 |
| ---------- | -------------------------------------------------------------------------------------------------------------------------- |
| `list`     | `item list --vault V --format json` (no fields at all, S8)                                                                 |
| `exists`   | same `item list`                                                                                                           |
| `resolve`  | `item list`, then `item get --vault V --format json --reveal --fields label=L -- <id>` (one field; a second call only for the fallback below) |
| `put`      | `item list`, then `item create --vault V --tags=T -- -` or `item edit --vault V --tags=T -- <id>`, JSON template on stdin, stdout discarded unread |

#### 1Password mapping (`src/provider/onepassword/mapping.ts`)

- **Listing field hints** (no values read). If the item has tags
  `secrets/field/<name>/<concealed|text>` (written by `put`), the fields are
  exactly those. Otherwise by category: Login and Database -> `username`
  (text), `password` (concealed); API Credential and Password -> `value`
  (concealed); anything else -> no fields listed. Hints can be wrong (a user
  can edit the item or its tags); `resolve` is authoritative.
- **Resolving `NAME.field`**: the item's field whose label is exactly
  `field`. Empty fields do not count. No match -> `FieldNotFound`; two
  non-empty matches -> `SecretAmbiguous`. If `field` is `value` and nothing
  is labelled `value`, an API Credential falls back to its `credential` field
  and a Password item to its `password` field (so a hand-made API Credential
  `GITHUB` resolves as `GITHUB`). A Login has no primary: `NAME` alone is
  `FieldNotFound`; use `NAME.password`.
- **Sensitivity** comes from the 1Password field type: `STRING`, `EMAIL`,
  `URL`, `PHONE`, `DATE`, `MONTH_YEAR`, `MENU`, `ADDRESS`, `REFERENCE` are not
  sensitive; `CONCEALED` and every other type (including unknown ones, OTP,
  SSH keys) are sensitive (fail closed).
- **`put` category by shape**: `{username: text, password: concealed}` ->
  Login (built-in username/password fields); `{value: concealed}` -> API
  Credential (built-in `credential` field); anything else -> Secure Note with
  custom fields labelled by name (its only built-in, `notesPlain`, is not a
  valid field name, so labels cannot collide). A field uses a built-in only
  when the sensitivity matches its native type. Field type: `CONCEALED` if
  sensitive, else `STRING`. Tags: one hint tag per field.
- **Overwrite** (`overwrite: true`) edits the existing item in place with a
  full template (same ID, 1Password keeps the old version in item history),
  keeping its category and the user's own tags (tags containing a comma cannot
  go through `--tags` and are dropped). On a Login overwritten with a single
  `value`, the old username/password built-ins remain empty. Every field the
  template does not carry is gone (I6): `secret_request` names the ones the
  listing hints know in the prompt and the form, and says any other field
  goes too (custom fields of hand-made items are invisible to `item list`).
- **Duplicates**: two items with one title list once (with a warning),
  `exists` is true, `resolve` and `put` fail with `SecretAmbiguous`.
- Items whose title is not a valid `SecretName` are invisible. Fields whose
  label is not a valid `FieldName` (e.g. `notesPlain`) cannot be referenced.
- `op` stdout and stderr are capped while they stream (32 MiB / 64 KiB,
  `OpCli.collect`): the first chunk over a cap fails the call with
  `output-too-large`, which closes the scope and kills `op` (SIGTERM, SIGKILL
  after 1 s).
- `op` stderr is classified into a fixed category (`OpCli.classifyStderr`) and
  dropped. It is never logged or returned (S6). JSON decode failures become
  a fixed "unexpected output" error; no `SchemaError` is surfaced.

#### Unverified against a real `op`

Check these with the live run (`SECRETS_LIVE_OP=1`, below):

- `--` before positionals, including `item create ... -- -`. (Checked
  against the CLI reference: `op item create [ - ] [ <assignment>... ]`
  takes the piped template with `-` as its first argument;
  `op item edit { <itemName> | <itemID> | <shareLink> } [ <assignment> ... ]`
  takes no `-` and reads piped input directly, `cat x.json | op item edit
  item`. The provider and the fake match: the fake refuses `item edit <id> -`
  as an assignment.)
- `op item edit <id>` reading a JSON template from piped stdin (documented
  as `cat x.json | op item edit item`), replacing the fields with the
  template's, and the category staying as given.
- `op item create`/`edit` accepting a template that omits some built-in
  fields and custom fields without an `id`; whether `op` re-adds omitted
  built-ins (the fake assumes it does, empty).
- `--fields label=X --format json` including `value` for concealed fields
  (`--reveal` is passed to be safe), returning an array for several matches,
  matching labels exactly (case-sensitive), and the missing-field error text
  (`isn't a field`, from user reports; older versions printed nothing, which
  is also handled).
- The stderr wording used for classification.

### MCP tools (v1)

| Tool             | Input                                                                    | Result                                                        |
| ---------------- | ------------------------------------------------------------------------ | ------------------------------------------------------------- |
| `secrets_list`   | none                                                                     | names, fields `{name, sensitive}` (hint), timestamps          |
| `run`            | `command: string[]`, `env: { ENV_NAME: ref }`, `cwd?`, `timeoutSeconds?` | `exitCode`, `signal`, masked `stdout`/`stderr`, `timedOut`, `truncated`, `invalidUtf8`, `secrets` (`{env, secret, masked}`), `notes` |
| `secret_request` | `name`, `fields?` (names, default `["value"]`), `reason`                 | `status` (`stored`, `pending`, `declined`, `cancelled`, `expired`, `exists`), `name`, `fields`, `expiresAt?`; App mode: session + token in `_meta` only |
| `secret_submit`  | app-only; `{token, fields: {f: {value, sensitive}}}` or `{token, cancel: true}` | `{status}` or `{error, fields?}` (no value, no token)   |

`run` order of operations: validate and freeze the request (the prompt is
rendered from the frozen values), check the cwd and that the refs exist (one
metadata-only `list`), ask for approval, and only then resolve, spawn, mask,
cap and return. See "Approval and run" below.

`secret_request` uses the in-chat MCP App form when the client supports MCP
Apps, and falls back to URL-mode elicitation pointing at the localhost page.
Both render the same form component and differ only in how they submit. A
client with neither gets fixed guidance to add the item by hand.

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
- `FAKE_OP_FAIL_ON`: optional command path the failure applies to (e.g.
  `item get`); every command when unset. `fake.setFailMode(mode, on?)`.

It must follow the real `op` CLI's documented flags and JSON shapes closely
enough that the provider code is identical for both.

Implemented: `op --version`, `op whoami [--format json]`,
`op item list [--vault] [--categories] [--tags] [--favorite] [--include-archive] [--format json]`,
`op item get <id|title> [--vault] [--fields label=a,label=b] [--reveal] [--format json]`,
`op item create - [--vault] [--category] [--title] [--tags] [--dry-run] [--format json]`
(JSON template on stdin; `--vault` defaults to `Private` as in `op`),
`op item edit <id|title> [--vault] [--title] [--tags] [--format json]` (template
on piped stdin replaces title and fields; changing the category is refused),
`op item delete|rm <id|title> [--vault] [--archive]`. Assignment statements
(`label=value` positionals) and `--template <file>` are refused: values must
come over stdin. Created/edited items get missing category built-ins added,
empty (an assumption, see "Unverified"). Seeds (`SeedItem`) get no implicit
built-ins; pass `id` on a `SeedField` to make it a built-in (`credential`).
Flag names and JSON shapes were checked against the CLI reference at
1password.dev (`op item`) and the op-js types (`Item`, `ValueField`,
`OutputCategory`, `ResponseFieldType`).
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
  values), `wrong-shape` (exit 0, valid JSON of the wrong shape containing
  values: a `SchemaError` would quote it), `crash` (exit 2, no output).
- `isMetadataOnlyOpCall(argv)` (S8): the allowlist of `op` calls that cannot
  return a value (`--version`, `whoami`, `item list`, `vault list`). Use it on
  the log to prove listing made no value-returning call.
- `setupOpRecorder(realOp)` wraps a real `op` with `recorder.ts`, logging argv
  (never stdin) in the same `LogRecord` shape. Used by the live run.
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

`providerContract({ name, setup: (seed) => ({ layer, probe? }), prefix?, skip?, timeout? })`
in `test/support/provider-contract.ts`. Seeds are
`{ name, fields: [{ name, value, sensitive }] }` with canary values. A
`probe` (`calls()`, `isMetadataOnly(call)`) lets the suite assert S8 (list
and exists make only metadata-only calls), S6 (no canary in any argv) and
P2/P3 (hostile input makes no call at all). `prefix` is prepended to every
name and listings are filtered to it.

Runs:

- `src/provider/InMemory.test.ts` (no probe).
- `src/provider/onepassword/OnePassword.test.ts`: fake `op`, seeded with the
  exact items `put` would create (via `mapping.ts`), plus same-named decoys
  in another vault (P1). The same file covers op-specific behaviour: argv
  shape, stdin use, hand-made item mapping, and every fail mode on every
  operation and on the value-returning/writing call alone.
- `src/provider/onepassword/OnePassword.live.test.ts`: real `op` when
  `SECRETS_LIVE_OP=1` and `SECRETS_LIVE_VAULT=<vault>` are set
  (`SECRETS_LIVE_OP_COMMAND` overrides the executable). Uses a random
  `secretsLive-<8>-` prefix, seeds through `put`, and deletes only items with
  that prefix (metadata-only listing, then `op item delete <id>`), before and
  after each test and at the end. Use a dedicated test vault. It has never
  been run against a real account. The same wiring runs against the fake on
  every run ("live wiring (fake op)"), which checks that cleanup leaves
  bystander items untouched.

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
- More answers: `{action:"raw", result}` puts exactly `result` on the wire,
  bypassing the SDK client's validation (a broken or hostile client; the
  transport swaps a placeholder, `RecordingStdioTransport.replaceResult`).
  A function answer gets `(params, { opLog, dir, signal })`: the fake `op`
  log as of that moment (C2 snapshots), the server's dir, and an
  `AbortSignal` that fires when the server withdraws the request
  (`notifications/cancelled`). `elicitation.applyDefaults` declares
  `form.applyDefaults` (the SDK then fills schema defaults on accept).
- `server.callTool(name, args, { signal, timeout })`: aborting the signal
  makes the SDK send `notifications/cancelled` (X5 tests).
- `canaryItem(title, fields)` seeds an item with canary values;
  `server.opLog()` reads the fake `op` log; `resultText(result)`;
  `server.fakeOp.setFailMode(mode, "item get")` fails only resolves;
  `isProcessAlive(pid)` (a zombie counts as dead) and `waitFor(pred, ms)`.
- `env: { SECRETS_APPROVAL_TIMEOUT_SECONDS: "1" }` shortens the approval
  timeout for timeout tests; `SECRETS_INTAKE_TTL_SECONDS` (1-1800) the intake
  session lifetime; `SECRETS_INTAKE_WAIT_SECONDS: "0"` makes URL mode return
  `pending` at once; `SECRETS_PASS_ENV` the extra pass-through names (an
  invalid one makes `startServer` reject: the server exits 78).
- `apps: true` declares the MCP Apps extension
  (`capabilities.extensions["io.modelcontextprotocol/ui"] = { mimeTypes:
  ["text/html;profile=mcp-app"] }`): the client then acts as an MCP Apps host
  (read `ui://secrets/intake` with `client.readResource`, read the session
  from a result's `_meta["secrets/intake"]`, call `secret_submit`). For URL
  mode declare `elicitation.modes: ["url"]` (plus `"form"` for overwrite
  prompts); a function answer receives `params.url`.
  `server.elicitationCompletes()` lists the `notifications/elicitation/complete`
  ids the server sent. `logLevel: "all"` passes `--log-level all`.
  `server.transport.writeRaw(text)` writes raw bytes to the server's stdin
  (malformed frames).
- `test/support/e2e/intake-page.ts` drives the localhost page over plain
  HTTP exactly as the page does (`loadPage` reads the page key from the data
  block; `hello`, `submit`, `cancel` each send a fresh challenge;
  `reply.proves(result)` checks the HMAC independently of `src/intake`).
- `test/support/e2e/setup.ts` (a Vitest setup file) runs after **every** e2e
  test: closes its servers and fails the test on any canary in stdout, stderr
  or `op` argv, any non-JSON-RPC byte on stdout (a JSON-RPC 2.0 parse-error
  reply with `id: null` counts as JSON-RPC), unscripted/unused
  elicitations, or (for the real server, not fixtures) any form-mode
  elicitation whose schema is not exactly the one required boolean
  `approve` with `default: false` (I8, `formSchemaProblem`).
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
bun run check        # typecheck (tsc 7) + lint (oxlint) + format check (oxfmt)
bun run format       # oxfmt, then oxlint --fix
bun run test         # unit + property + contract (Vitest project "unit")
bun run test:e2e     # e2e against the source entrypoint (project "e2e")
bun run build        # compile the standalone binary to dist/secrets
bun run test:e2e:bin # rebuilds dist/secrets, then e2e against it
bun run test:redteam # test/redteam/{core,intake,mcp,process} (each always runs)
bun run test:redteam:bin # rebuilds dist/secrets, then test/redteam/process against it
bun run build:release    # dist/release/ (see "Release and supply chain")
bun run test:release     # test/release/ (install.sh, release tooling)
bun run verify       # frozen install, then all of the above, red team last
```

Tests that launch Bun (the source server, the Bun runner checks, the real
`flock`/subreaper probes, the intake launcher) find it only through
`bunExecutable()` in `test/support/bun.ts`: `SECRETS_E2E_BUN`, then the first
executable `bun` on PATH (CI installs the pinned Bun into `$RUNNER_TEMP/bun`),
then `~/.bun/bin/bun`; none of them is a thrown error naming what was tried.
Never hardcode a Bun path in a test or support file.

Exact environment-name checks of a child (X3/X7) ignore only the names the
OS adds to every process by itself, listed per platform in
`test/support/os-env.ts` (macOS: `__CF_USER_TEXT_ENCODING`; Linux: none).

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
- `McpServer.addTool({ tool: new McpSchema.Tool({...}), annotations, handle })`
  registers a tool with a hand-written JSON input schema and full control of
  the `CallToolResult` (including `_meta`); `handle` gets the raw
  `arguments` record. Inside it `McpServerClient` is available through
  `Effect.serviceOption` on stateful transports. `addResource` does the same
  for resources (`McpServer.resource` cannot set `_meta`).
  `McpServer.notifyElicitationComplete({ clientId, elicitationId })` sends
  `notifications/elicitation/complete`. `ClientCapabilities` keeps
  `extensions` (keys must look like `vendor/name`).
- Request-level services in tools: declare `dependencies: [McpSchema.McpServerClient]`
  on `Tool.make`; the stdio transport supplies it per call. A tool's
  parameter decode failure becomes a JSON-RPC `InvalidParams` error whose
  message quotes the (agent's own) input; handlers re-validate anyway.
- Elicitation (verified against the SDK client over stdio):
  `McpServer.elicit({ message, schema })` returns the decoded content on
  accept; fails with `ElicitationDeclined` on decline **and** when the client
  did not advertise elicitation (`cause._tag: "McpReverseOperationUnsupported"`);
  **interrupts** the handler on cancel; and **dies** with a `SchemaError` when
  the accepted content does not match the schema. Approval must treat all four
  non-accept outcomes as "do not run" (catch the interrupt and the defect, do
  not let the defect be logged with user content). `McpServer.clientCapabilities`
  reads the client's declared capabilities. `src/approval` therefore does not
  use `McpServer.elicit`: it calls `(yield* McpSchema.McpServerClient).getClient`
  → `client.elicit(new McpSchema.ElicitRequestFormParams(...))` (scoped) and
  inspects the raw `ElicitResult` itself. A reply that fails Effect's own
  `ElicitResult` decode arrives as a failure of that call (not logged).
  Interrupting the call (our timeout, or the tool call being cancelled) sends
  the client `notifications/cancelled` for the elicitation.
- JSON-RPC quirks of Effect's RPC layer (4.2.0, `RpcServer.ts`
  `rejectRequest`; not reachable from `McpServer.layerStdio`, so left as
  is): a request whose `id` is an object or an array is answered with an
  error whose `id` is `-32603` (the error code, not `null`) and whose `data`
  is `Invalid request id: ${String(id)}` (the client's own id echoed back,
  never logged); and the `jsonrpc` member is not checked, so `"1.0"` or a
  missing one is served like `"2.0"`. Neither carries server data. A client
  with an outstanding request numbered `-32603` could mis-correlate the
  error. `test/e2e/mcp.test.ts` pins the safe part (no log, valid frames, the
  server keeps working).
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

## Approval and run

`src/approval/` (C1, C3-C5):

- `request.ts`: `freezeRunRequest(input, { defaultCwd, providerEnvDenylist })`
  validates the raw tool input and returns one deeply frozen
  `FrozenRunRequest` (`command`, `cwd`, `env: {env, ref, label}[]`,
  `timeoutSeconds`, `passEnv`, `prompt`). `options.passEnv` is the user's
  `SECRETS_PASS_ENV` names that are set (`presentPassEnv`); freezing drops
  names bound to a secret, provider names and invalid names, sorts them, and
  the runner passes exactly `request.passEnv` (C4, X7). The prompt is rendered from the frozen values
  at freeze time; the handler passes that same object on (C4). Limits: 64
  arguments, 4096 chars per argument, cwd absolute and at most 1024 chars, 32
  env vars, timeout whole seconds 1-1800 (default 120), prompt at most 8000
  chars (larger requests are refused, never truncated). Refused outright: NUL
  and unpaired surrogates in argv/cwd (what runs would differ from what is
  shown), X4/X3 names, `__proto__`, env names equal ignoring case, invalid refs.
- `prompt.ts`: `renderPrompt`, `renderOverwritePrompt` (I6: the secret's
  name, the vault, the field names asked for and the fields known to be
  removed (`removedFields`, "none known" when empty), on marked lines in one
  fence, then fixed text that the whole item is replaced, unknown fields go
  too and 1Password keeps history (`OVERWRITE_REPLACES_TEXT`); no agent free
  text), `quoteForPrompt`. Every agent string is shown
  double-quoted with everything outside printable ASCII escaped (`\"`, `\\`,
  `\n`, `\r`, `\t`, `\u{HEX}`), backtick included, and every run of 3+
  spaces as `\s{N}` (`SPACE_RUN_MIN`; padding would push a payload off
  screen; `\s` cannot otherwise occur since `\` is always doubled), inside a code fence, one
  line per argument behind a ` ▸ [i] ` marker (U+25B8, which escaped text
  can never contain; a line faked by soft wrapping lacks it). Agent text can never contain a
  newline, a backtick or a non-ASCII character, so it cannot fake lines,
  close the fence, or carry bidi/zero-width/look-alike/ANSI tricks. Prose
  before the fence: the minimal environment (X7, `MINIMAL_ENV_TEXT`, kept in
  step with `DEFAULT_PASS_ENV` by hand), the `SECRETS_PASS_ENV` names that
  are set (unmasked, said so), the escape legend, and every argument longer
  than `LONG_ARGUMENT_CHARS` (100) as shown, with its length. Nothing new goes
  inside the fence: the red-team and e2e parsers fix its structure
  (`COMMAND`, args, `WORKING DIRECTORY`, `SECRETS`, `TIMEOUT`), and the
  fixed text uses no backticks (an e2e test asserts the only backticks are
  the fence lines). Pass-through names in prose are the user's own,
  validated `[A-Za-z0-9_]`; a name with a leading `_` may render as
  emphasis in a Markdown client.
- `Approval.ts`: `Approval.ask(prompt, kind?)` → `{approved: true}` or
  `{approved: false, reason}`; never fails. `kind` (`RUN_APPROVAL`, the
  default, or `OVERWRITE_APPROVAL`) changes only the checkbox's title and
  description. Form schema (`approvalSchemaFor(kind)`): one required boolean
  `approve`, `default: false`; only `accept` with content exactly
  `{approve: true}` approves. Not approved: `unsupported` (no form
  elicitation declared: nothing is sent; or the server says unsupported),
  `declined`, `cancelled`, `not-confirmed` (`approve: false`, e.g. a client
  that auto-fills defaults), `invalid-reply`, `timed-out` (default 10 min,
  `SECRETS_APPROVAL_TIMEOUT_SECONDS`, clamped 1-3600), `failed`. Only the
  reason is logged. No caching.

`src/mcp/run.ts` (`makeRunHandler({ defaultCwd, passEnv, parentEnv })`):
building it parses `SECRETS_PASS_ENV` (`parsePassEnv`); `InvalidPassEnv`
(exit code 78) fails the layer, so the server does not start. Per call:
freeze (with `presentPassEnv`) → cwd exists → one `list`
(every ref's secret exists, S8) → `Approval.ask` → resolve each distinct
ref once (C2) → refuse values with NUL/unpaired surrogates (S9) →
`Runner.run` (masking plan S5, env X3, spawn X1/X5, mask then cap S2-S4).
Labels in `[secret:LABEL]` are `NAME` for the `value` field, else
`NAME.field`; one secret bound to two variables is resolved once. Output cap
16 KiB per stream (`MAX_OUTPUT_BYTES`), chosen for the model's context.
Every error is fixed text plus validated names, ending in "Nothing was run."
where that holds. Cancelling the MCP call interrupts the handler: during
approval nothing runs; during the run the runner's scope kills the group.

E2E: `test/e2e/run.test.ts` (one test per non-accept outcome with a
sentinel file, C2 log snapshots, C3 prompt round-trip of hostile argv/cwd,
C5, X1, X3, X7 (minimal env, `SECRETS_PASS_ENV`, startup refusal), X5
timeout and cancellation, S1/S2, S5, S9, provider fail modes during resolve,
refusals before any prompt). Unit: `src/approval/*.test.ts`,
`src/mcp/run.test.ts` (C4 and call order with fakes).

Keep source files ASCII. Write test characters such as U+202E as `\u202E`
escapes (or `String.fromCodePoint`), never as literal characters: an
invisible character in source is a Trojan-Source hazard, and some editing
tools silently turn `\uXXXX` escapes into literals (check with
`grep -nP '[^\x00-\x7F]'`).

## Intake

`src/intake/` (used by `src/mcp/intake.ts`; see "Secret intake over MCP"):

- `IntakeSessions` (`IntakeSessions.ts`):
  - `create({ name, fields: FieldName[], reason, overwrite?, removedFields?, ttl? })` ->
    `IntakeSession` (`id`, `token: Redacted<string>`, `outcome`, `isPending`,
    `cancel`, plus the view fields) or `InvalidIntakeRequest{reason}` |
    `TooManyPendingIntakes{limit}` (at most `MAX_PENDING` = 8 pending per
    process). The agent gives field **names only**: whether a field is
    sensitive is the user's choice in the form (S5).
  - `view(token)` -> `Option<PageView>` (the view plus `pageKey:
    Redacted<Uint8Array>`, 32 random bytes per session); does not consume.
  - `submit(token, Submitted)` -> `stored | gone | invalid{fields} | exists |
    unavailable`. `Submitted` is `Map<name, { value: Redacted<string>,
    sensitive: boolean } | undefined>` (the user's choice per field).
  - `cancel(token)` -> `cancelled | gone` (the page's Cancel).
  - `pendingCount`. `IntakeOutcome` is `stored | expired | cancelled | exists`.
- `validate.ts`: `parseSubmittedFields(unknown)` (the `fields` object, for
  `secret_submit` too), `parseSubmitBody` / `parseChallengeBody` (localhost
  bodies), `validateSubmission(names, submitted)`. Problems: `required`
  (missing, empty or not exactly `{value: string, sensitive: boolean}`),
  `too_long`, `invalid_characters` (S9: NUL or unpaired surrogate),
  `too_short` (S5, against the user's choice), `unexpected`. The S9 check
  (`hasUnsafeText`: NUL or an unpaired surrogate) lives in
  `src/domain/unicode.ts` and is shared by the form (`IntakeForm.ts`), this
  validator and `run`.
- `proof.ts` (I10): `prove(pageKey, purpose, challenge, result)` =
  base64url HMAC-SHA-256 over `"secrets-intake/v1" LF purpose LF challenge LF
  result`. Purposes `hello` (result `ready`), `submit` (`stored`, `exists`,
  `unavailable`, `invalid:` + sorted `field=problem` joined by `,`), `cancel`
  (`cancelled`). The page side is `src/ui/proof.ts`; `src/ui/proof.test.ts`
  checks both agree.
- `IntakeServer` (`IntakeServer.ts`): `urlFor(session)` starts the localhost
  server on demand and returns `Redacted` `http://127.0.0.1:<port>/s/<token>`.
  The server stays bound until the latest `expiresAt` of every URL it handed
  out, answering `gone` for ended sessions, then stops (I7); it does not stop
  when the last session ends, so an open page never talks to whatever binds a
  freed port. `status` is `{running:false}` or `{running:true, port, until}`.
- Ports: `SecretSink` and `IntakePage` (`ports.ts`; `IntakePageInput` is
  `{ nonce, pageKey (base64url), name, fields: FieldName[], reason,
  expiresAt, overwrite }`), `IntakeListener` (`IntakeListener.ts`; Bun:
  `src/intake/bun.ts` `layerBun`, not re-exported from `index.ts` so Node
  never loads `@effect/platform-bun`; Node, tests only:
  `test/support/intake/node-listener.ts`).
- `http.ts` is one handler, no router; its header comment has the exact order
  of checks and the HTTP contract. It inspects `request.source` (Node
  `IncomingMessage` raw target/headers, or Bun's `Request`) because the
  Effect adapters normalize exactly what DNS-rebinding and request-smuggling
  checks need.

HTTP contract (all POSTs: `Origin` exactly ours, `Sec-Fetch-Site` absent or
`same-origin`, `Content-Type: application/json`, body at most 1 MiB; `C` is a
43-character base64url challenge the page picks fresh per request; `P` the
proof):

| Request | Body | Answers |
|---|---|---|
| `GET /s/<t>` | | 200 page (embeds the page key) / 404 "no longer valid" page |
| `POST /s/<t>/hello` | `{"challenge":C}` | 200 `{"status":"ready","proof":P}` |
| `POST /s/<t>` | `{"challenge":C,"fields":{"<f>":{"value":"..","sensitive":b}}}` | 200 `{"status":"stored","proof":P}`, 400 `{"error":"invalid","fields":{..},"proof":P}`, 409 `{"error":"exists","proof":P}`, 503 `{"error":"unavailable","proof":P}` |
| `POST /s/<t>/cancel` | `{"challenge":C}` | 200 `{"status":"cancelled","proof":P}` |
| any of the POSTs, ended/unknown token | | 404 `{"error":"gone"}` (no proof; identical for every such token, I5) |
| any of the POSTs, malformed body | | 400 `{"error":"invalid","fields":{}}` (no proof) |

Other methods: 405 (`Allow: GET, POST` on `/s/<t>`, `Allow: POST` on
`/hello` and `/cancel`).

Node vs Bun (both covered by `src/intake/localhost.blackbox.test.ts`, which
runs `test/support/intake/launcher.ts` under each runtime; the launcher's
`create` also returns the page key, test-only, so the suite can verify
proofs):

- Bun exposes no raw request-target. It resolves dot segments and `%2e`
  before we see the path, and builds the URL from `Host` while ignoring an
  absolute-form target's authority. Node gives the raw target; we refuse
  absolute-form and dot segments there. Both still require `Host` to be
  exactly `127.0.0.1:<port>`.
- Node keeps only the first of duplicate `Host`/`Content-Type`/`Content-Length`
  (we count `rawHeaders` and refuse); Bun joins duplicates with ", " (fails the
  exact comparisons).
- Some malformed requests are answered by the platform before our handler, so
  without our headers (all with empty or tiny bodies): Node 400 (no Host on
  HTTP/1.1, bad method, duplicate Content-Length), Bun 400/413/501/505, both
  431 for a header block over 16 KiB, or a closed connection.
- `BunHttpServer.make` defaults `idleTimeout` to 0 and Bun's
  `maxRequestBodySize` to 128 MiB; `layerBun` sets both. Bun has no
  per-server header limit: its process-wide `--max-http-header-size` defaults
  to 16 KiB (= `LISTEN.maxHeaderBytes`), and the black-box suite asserts 431
  above it on both runtimes.
- `ManagedRuntime`/`Layer.provide` of `References.*` only affects layer
  construction; to make a logger reference apply to the runtime use
  `Layer.provideMerge`.

## Secret intake over MCP

`src/mcp/intake.ts` registers `secret_request`, `secret_submit` and the App
resource directly with `McpServer.addTool`/`addResource` (not a `Toolkit`):
the Toolkit path cannot put `_meta` on a result, and it would decode
`secret_submit`'s arguments with a Schema whose `SchemaError` could quote a
value. Both handlers take the raw `arguments` record and parse it by hand.
`src/mcp/intakePorts.ts` adapts the ports: `SecretSink` -> the exclusive
provider's `put` (lock taken only for the store itself, never while the user
types), `IntakePage` -> `renderLocalPage`. `src/cli/main.ts` builds one
exclusive provider for both the tools and the sink, and provides
`IntakeServer.layer` + `IntakeSessions.layer` with `layerBun`; their
finalizers end pending sessions (`cancelled`) and close the listener on every
shutdown path (stdin close, SIGINT/SIGTERM, SIGHUP, fatal error).

`secret_request` order (each step fixed text, never quoting input):

1. Parse `name`, `fields` (default `["value"]`, at most 16, unique), `reason`
   (1-1000 chars). Unknown keys (e.g. `sensitive`) are refused: the user
   decides sensitivity in the form (S5).
2. Channel from the client's capabilities (`channelFor`): `app` when
   `extensions["io.modelcontextprotocol/ui"].mimeTypes` includes
   `text/html;profile=mcp-app`; else `url` when `elicitation.url` is
   declared; else an error with fixed guidance (vault, item title = name,
   field labels) and no provider call, no session.
3. Pending cap (`MAX_PENDING` = 8).
4. `exists` (metadata only). If it exists: one more `list` (metadata only)
   for the item's field hints; `removedFields` = hints minus the requested
   fields (at most 64). Then `Approval.ask(renderOverwritePrompt,
   OVERWRITE_APPROVAL)`. Not approved -> a non-error result, nothing created:
   `declined` (declined, `approve: false`), `cancelled`, `expired` (approval
   timeout), `exists` (invalid reply, failure); a client without form
   elicitation -> error "already exists ... cannot ask". Approved -> the
   session has `overwrite: true` and `removedFields`, which the form shows
   (App: in `_meta`; localhost: in the page's data block), and the store
   edits the item in place.
5. `IntakeSessions.create` (TTL `SECRETS_INTAKE_TTL_SECONDS`, default 600).
6. `app`: return at once, `status: "pending"`, token only in
   `_meta["secrets/intake"]` (`secretRequestResultMeta`). `url`: URL-mode
   elicitation (`ElicitRequestURLParams`, `elicitationId`
   `secrets-intake-<id>-<random>`, never derived from the token) via the raw
   reverse client. Decline/cancel/failure/timeout of the elicitation, or the
   tool call being cancelled while it is open, cancels the session. After an
   accept, a fiber in the layer scope sends
   `notifications/elicitation/complete` when the session ends, and the call
   waits up to `SECRETS_INTAKE_WAIT_SECONDS` (default 45, clamped 0-50, under
   common 60 s client timeouts) for the outcome, else returns `pending`.

What the model is told (`messages` in `intake.ts`): pending (App: "a form is
now shown to the user in this chat"; URL: "the user opened a local form and
has not finished"), stored (with how to reference it in `run`), declined,
cancelled, expired, exists; every text says nothing was stored where that
holds and that it must never ask for a value in chat.

`secret_submit` (`handleSubmit`): exactly `{token, cancel: true}` or
`{token, fields}`; anything else is `{error: "invalid", fields: {}}`;
`fields` goes through `parseSubmittedFields`. Unknown/expired/used/cancelled
tokens all give the same `{error: "gone"}` result. Unexpected causes become a
result without `structuredContent` (the App shows "not confirmed"); nothing
is logged. Effect's own RPC layer answers non-object `arguments` with a
generic `-32602 Invalid method parameters` and an unparseable line with
`-32700 Parse error` (`id: null`); neither quotes nor logs the input at
`--log-level all` (e2e-tested).

Tests: `test/e2e/intake.test.ts` (App and URL flows, I5 token placement and
indistinguishability, I6 every overwrite outcome, I1 cap/cancel/expiry/
shutdown, S1/I2 malformed shapes at `--log-level all`, concurrency with `run`,
same-name and submit-vs-cancel races, no-capability guidance),
`test/e2e/intake.browser.test.ts` (real Chromium on the URL from the real
server), `src/mcp/intake.test.ts` (capability detection, argument parsing).
Negative controls done by hand: token appended to `content`, `secret_submit`
arguments logged, an extra field in the approval schema; each made e2e tests
fail.

## UI

`src/ui/` is the intake form, built with Effect UI and shipped as two
self-contained HTML documents. Server code imports only `src/ui/index.ts`.

- `IntakeForm.ts`: the one component both hosts mount. Props are the session
  (`IntakeSession` in `session.ts`: `name`, `fields` (names), `reason`,
  `expiresAt`, `overwrite`, optional `removedFields` (I6: the overwrite
  callout says the whole item is replaced, lists them, and says any other
  field goes too and 1Password keeps history)). Hosts differ only in the Layer from
  `hostLayer({ submit: fields => Effect<SubmitOutcome>, cancel: () => Effect<void> })`
  (Commands `SubmitSecret`, args `{ fields: { <name>: { value: Redacted,
  sensitive } } }`, and `CancelSecret`). Values are `Schema.Redacted` in the
  Model, messages and Command args; inputs have no `name` attribute; final
  outcomes and `HidPage` drop the values. Validation is hand-written (S5 by
  code points, S9): `Validation.make` needs field names fixed when the
  component is defined.
- Sensitivity (S5): every field starts **Secret** (password input, masked,
  8+ characters, show/hide). A per-field "Secret" checkbox (accessible name
  `Secret (<field>)`) lets the user untick it for a value like a username:
  it becomes a text field that may be short, with a warning that a value
  under 8 characters can appear unmasked in command output. The reason note
  tells the user not to untick because the agent's text asks.
- Outcomes (`SubmitOutcome`): `Stored`, `Rejected{fields}`, `Gone`, `Exists`,
  `Unavailable`, `NotRunning` (localhost: the server did not prove itself,
  nothing was sent; final), `Unconfirmed` (values sent, no trustworthy answer;
  keeps the form and sets `uncertain`, after which no final screen says
  "nothing was stored"). Phases add `cancelling` and `notRunning`.
- Values are dropped on `pagehide` (unload or back/forward cache), not on
  `visibilitychange`: switching to the password manager to copy a value must
  not wipe the form.
- Submit is the button's `click` and Enter in a field, never the form's
  `submit` event: a sandboxed iframe without `allow-forms` (MCP Apps hosts
  only grant `allow-scripts allow-same-origin`) blocks submission before the
  event fires. Don't "fix" this back to `type="submit"`.
- `local/main.ts` (localhost entry: session and page key from a JSON data
  block that is read once and removed; the key is imported as a
  non-extractable verify-only WebCrypto key) and `mcp/main.ts` (MCP App
  entry) are browser bundles. `local/protocol.ts` is the page's
  conversation (hello, verify, then submit; cancel), `fetch`-free for unit
  tests. `page.ts` is `renderLocalPage({ nonce, pageKey, name, fields,
  reason, expiresAt, overwrite })` (server side). `mcp/bridge.ts` is a
  hand-written View side of the MCP Apps postMessage protocol (source check,
  origin pinned at the handshake, nothing logged); `mcp/contract.ts` has the
  resource URI, MIME type, tool name and the `_meta` key carrying the session.
- Build: `bun run build:ui` (`scripts/build-ui.ts`) bundles both entries with
  `Bun.build` and writes `src/ui/generated/assets.ts` (git-ignored) as string
  constants, so `bun build --compile` embeds them. `check`, `test`,
  `test:e2e` and `build` run it first. It must keep `conditions: ["production"]`:
  effect's default `#ui/dev`/`#ui/hot` modules add hot reload (state in
  `sessionStorage`) and a devtools hook on
  `window[Symbol.for("effect/ui/devtools")]` that receives the message log.
  The build's string checks (after joining `"a"+"b"` literals) refuse
  `</script`, `<!--`, `eval`, `Function(`, storage, cookie, `caches`,
  `navigator.storage`, `pushState`/`replaceState`, `window.name =`, that
  hook, and any request API in the MCP App. They are a cheap first line;
  the guarantee is the runtime guards below. The module records
  `BUNDLED_FILES` (the bundler's metafile inputs, `node_modules` included)
  and `BUN_VERSION`; `src/ui/assets.test.ts` fails when the hash over those,
  all of `src/ui` and `src/domain`, the build scripts, `package.json` and
  `bun.lock` changed, or when `bun --version` differs.
- The MCP App document carries its own `<meta>` CSP (`script-src` and
  `style-src` by sha256 of its one script and one stylesheet, everything else
  `'none'`). It narrows whatever the host applies. A host that injects its
  own script into the App's document would be blocked by it.
- Browser tests (`*.browser.test.ts`, in the unit project) use
  `playwright-core` (pinned to the version whose Chromium revision is
  installed) against `test/support/ui/local-server.ts` (real CSP headers, a
  page key per token, scripted hello/submit replies with valid, wrong or no
  proofs, dropped connections), `test/support/ui/mcp-host.ts` (a three-origin
  MCP Apps host: host, App, attacker frame), and the real server under Bun
  and Node (`real-server.browser.test.ts`, via the launcher with
  `startTarget(runtime, { page: "real" })`). `openPage()` installs runtime
  guards in every frame (`installGuards` in `test/support/ui/browser.ts`):
  any use of storage, `cookie`, `history.pushState/replaceState`,
  `window.name` writes, `eval`/`Function`, XHR/WebSocket/EventSource/
  `sendBeacon`/`window.open`/workers is recorded (`recorded.touches(frame)`),
  and every request is recorded (`recorded.requests`); tests of our
  documents expect no touches and only their own requests. Chrome retries a
  POST once when a reused connection closes before any answer: script a
  dropped reply twice. Tests fail on any CSP violation and any console
  output, except Chrome's own "Failed to load resource" line for statuses a
  test scripted. Setup: `bunx playwright-core install
  chromium-headless-shell`, plus system libraries (`install-deps` as root, or
  `sh scripts/setup-browser-libs.sh` without root; `browser.ts` picks up
  `~/.cache/secrets-browser-libs` or `$SECRETS_BROWSER_LIBS`).
- The browser entries use `/// <reference lib="dom" />`, which adds DOM types
  to the whole `tsc` program (the root tsconfig has no DOM lib). Don't use
  DOM globals outside `src/ui`.

### MCP Apps wiring (for `src/mcp`)

- Resource `ui://secrets/intake` (`INTAKE_APP_URI`), MIME
  `text/html;profile=mcp-app`, content `intakeAppHtml`; `_meta` is
  `intakeAppResourceMeta` (`{ ui: { prefersBorder: true } }`, deliberately
  no `csp`: omitting it gets the strictest host default, `connect-src 'none'`).
  `intakeAppResourceContents` is the whole `resources/read` result.
- `secret_request`: `_meta: secretRequestToolMeta`
  (`ui.resourceUri` + visibility `["model","app"]`). Input: `name`, field
  **names**, `reason` (no sensitivity: the user decides). Map
  `TooManyPendingIntakes` to a fixed tool error. Return immediately, with
  the session and token only in the result's `_meta`
  (`secretRequestResultMeta({ token, name, fields, reason, expiresAt, overwrite })`,
  `fields` as names, key `secrets/intake`). `content` (and
  `structuredContent`, if any) must not contain the token: hosts may give
  both to the model.
- `secret_submit`: `_meta: secretSubmitToolMeta` (visibility `["app"]`).
  Arguments (`SecretSubmitArguments`): `{ token, fields: { <f>: { value,
  sensitive } } }` -> parse `fields` with `parseSubmittedFields` (malformed:
  `{error:"invalid", fields:{}}`) and call `IntakeSessions.submit`; or
  `{ token, cancel: true }` -> `IntakeSessions.cancel`. `structuredContent`
  (`SecretSubmitResult`): `{status:"stored"}`, `{status:"cancelled"}`,
  `{error:"invalid", fields}`, `{error:"gone"|"exists"|"unavailable"}` (the
  localhost bodies without `proof`). Anything else, and any transport error,
  is shown as "sent, but not confirmed". No proof is involved: the App talks
  through the host, not HTTP.
- The App reports the outcome to the conversation itself with
  `ui/update-model-context` and `ui/message` (fixed text, the secret's name
  and `stored`/`cancelled` only).

## Masking and runner

### Masker (`src/masking`)

- `Masker.make(secrets: ReadonlyArray<{ label, value: Redacted<string> }>)`
  returns `Result<Masker, InvalidMaskLabel | SecretTooShortToMask |
  SecretTooLargeToMask | SecretCollidesWithMaskToken>`. Values over 16 KiB
  (`MAX_MASKABLE_VALUE_BYTES`, UTF-8) or over 32 KiB in all
  (`MAX_MASKABLE_TOTAL_BYTES`) are refused: the build is synchronous, about
  15 ms per KiB (~0.5 s at the limit). `masker.stream()` gives a `MaskStream`
  (`push(chunk)` / `end()`, both returning `MaskedSegment`s: `Text` or
  `Token`); `maskSegments(bytes)` / `mask(bytes)` are the whole-buffer forms
  (the stream fed one chunk, so S3 holds by construction). Use one stream per
  output stream.
- Matching is one byte-level Aho-Corasick automaton over every pattern of
  every secret (longest match per end position), plus two more run over
  decoded views of the input: percent-decoded (`%XX`) and JSON-unescaped
  (`\uXXXX` incl. surrogate pairs, a lone surrogate as U+FFFD, `\"` `\\`
  `\/` `\b` `\f` `\n` `\r` `\t`; malformed escapes pass through). A decoded
  byte remembers its input span, so a match masks the escapes it came from.
  Every match becomes a region, widened by up to 3 bytes on each side to
  whole UTF-8 characters (so masked valid UTF-8 stays valid); overlapping
  regions merge; a region becomes one token per distinct label
  (`[secret:A][secret:B]`). Bytes are released once no future match can reach
  them (hold-back = longest pattern, 3x the longest raw value for the percent
  view, 6x (+36) for the JSON view, +3 for the widening). Linear time.
- Forms masked, per value (and per ASCII-whitespace-trimmed value when that
  differs): raw; any JSON string escaping (the JSON view: JavaScript, Go's
  `\u003c`, Python's `ensure_ascii`, PHP's `\/`, every character escaped); base64 and base64url at byte offsets 0/1/2 of
  the value and of the value + `\n`: the full groups, plus the characters of
  the neighbouring partial groups whose bits come only from the value, plus
  the final group and `=` padding when the value ends the encoded data;
  base64 line-wrapped at 76 and 64 when the value starts the encoded data;
  hex lower/upper (and wrapped at 60 like `xxd -p`); percent-encoding with any
  subset of bytes escaped in either hex case (`encodeURIComponent`,
  `encodeURI`, all-escaped, ...), and form-urlencoding exactly as
  `URLSearchParams` writes it (`+` for space). A value that itself contains
  1-4 literal `%XX` sequences is also searched in the percent view with every
  combination of them decoded (a print that leaves them literal while
  escaping other bytes); variants shorter than 8 bytes are dropped.
  Extras: each line of a multi-line value of 16+ bytes (trimmed), and every
  16-byte window at every byte offset of a value of 24+ bytes (catches
  truncated and reflowed prints, `head -c 16` included); lines and windows
  are searched raw and in the JSON view.
- Not masked (say so in user docs): base64 characters that mix secret bits
  with a neighbouring byte (at most 4 bits of the value per side), base64
  wrapped at other widths or with the value not at the start of the wrapped
  data, base32/base58/UTF-16/reversed/compressed or any other transformation,
  hex with separators (`de:ad`, `\x41`), partial copies shorter than 16 bytes,
  short lines of a multi-line value when it is reflowed, encodings stacked on
  each other (JSON inside percent, `%25`-double-encoding), and, for a value
  with more than 4 literal `%XX` sequences, a percent print that leaves some
  but not all of them literal.
- Token collisions: a pattern that starts with the tail of a token or ends
  with its head is masked by its trimmed core (plus the untrimmed pattern), so
  a token can never complete it. A required form that contains a whole token
  or lies inside one makes the value unmaskable
  (`SecretCollidesWithMaskToken`). Labels must match
  `^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$` so tokens are inert.
- S4: `OutputCap` (`cap.ts`) takes segments: a token that does not fit is
  dropped whole, text is cut at a UTF-8 boundary (`utf8SafeCut`, which may
  cut to 0 when the cap falls inside a segment's first character),
  `truncated` is reported.

### Runner (`src/runner`)

- `Runner` service (`Runner.layer`, or `Runner.layerWith({ parentEnv,
  killGrace, drainGrace })`), needs `ChildProcessSpawner | FileSystem` (from
  `BunServices.layer` in the binary). `run(request, injections, {
  childEnvDenylist, passEnv? })` → `RunResult` or `RunError`; see `Runner.ts` for the
  types. Order: validate request, validate injections (runtime X4 re-check,
  no provider-denylisted or duplicate names, no NUL or unpaired surrogate in
  a value, S9; argv and cwd are refused with either too), `planMasking` (S5,
  `UnmaskableSecret` reasons `too-short`, `too-large`,
  `collides-with-mask-token`),
  check cwd, build env, spawn, collect, kill.
- Spawn: `ChildProcess.make(argv[0], rest, { shell: false, extendEnv: false,
  env, detached: true, stdin: "ignore", killSignal: "SIGTERM",
  forceKillAfter })`. `detached` makes the child a process-group (session)
  leader; Effect's spawner then signals `-pid` on `kill` and on scope release,
  escalating to SIGKILL after `forceKillAfter`. Without `forceKillAfter`,
  release waits for the leader to exit (forever if it ignores SIGTERM) and
  never escalates.
- After the leader exits, output pipes get `drainGrace` (500 ms) to close;
  then the scope closes and the whole group is killed, so background
  processes do not outlive the run. Interruption (cancelled MCP call) closes
  the same scope.
- Output: each stream is masked then capped (`OutputCollector`); valid UTF-8
  is returned as is; invalid UTF-8 is decoded with U+FFFD, re-masked and
  re-capped, and `invalidUtf8` is set.
- Errors carry no cause: a `PlatformError` message quotes the command line.
- Environment (X3, X7, `env.ts`): `buildChildEnv(parent, denylist,
  injections, passEnv)` copies only `DEFAULT_PASS_ENV` (exact names: `PATH`,
  `HOME`, `USER`, `LOGNAME`, `SHELL`, `LANG`, `LANGUAGE`, the `LC_*`
  categories by name, `TZ`, `TERM`, `TMPDIR`) and `passEnv` from the parent,
  skips provider-denylisted names whatever the lists say, then adds the
  injections (which win). Deliberately not default: `SSH_AUTH_SOCK` (signs
  with the user's keys), `XDG_RUNTIME_DIR`/`DBUS_SESSION_BUS_ADDRESS`
  (session bus, desktop keyring), `DISPLAY`/`WAYLAND_DISPLAY`/`XAUTHORITY`
  (X11 keystroke injection), proxies and CA bundles. `parsePassEnv(raw,
  providerDenylist)`: comma-separated, trimmed, empty entries skipped,
  duplicates and defaults dropped, at most 32 (`MAX_PASS_ENV`); invalid names
  and provider names are refused (`InvalidPassEnv`, which names a position,
  never quotes an entry, since a user may paste `NAME=value`).
  Pass-through values are not masked: they are the user's configuration, not
  secrets of this tool; masking them would refuse runs over unrelated limits
  (short or huge values) and mask ordinary words. The prompt says so.
- `buildChildEnv` returns a null-prototype object. The platform spawner
  copies it into a plain object, so `__proto__` would still be dropped there;
  X4 refuses that name (case-insensitively).
- Bun: `@effect/platform-bun`'s `BunChildProcessSpawner` (4.2.0) re-exports
  platform-node-shared's spawner, so the differences are in Bun's own
  `node:child_process`. `src/runner/Runner.bun.test.ts` runs
  `test/support/runner/bun-checks.ts` under `bun` with `BunServices.layer` and
  applies the same checks (`test/support/runner/checks.ts`) to every scenario
  in `scenarios.ts`; add new runner behaviour there so both runtimes cover it.
- Known gaps: a grandchild that calls `setsid` leaves the group and survives;
  if the server itself is SIGKILLed, running children are not killed.

## Process hardening

`src/bin.ts` imports `src/cli/startup.ts` before anything else. In order:

0. `runtime-env.ts`: refuse to start (exit 78, fixed text naming only the
   family) when a Bun runtime variable that can load code, open a debugger or
   redirect module resolution is set to a non-empty value: `BUN_OPTIONS`
   (any CLI option: `--preload`, `--inspect`, ...), `BUN_INSPECT*`
   (`BUN_INSPECT`, `_CONNECT_TO`, `_NOTIFY`, `_PRELOAD`: the debugger is
   listening before our code runs), `BUN_JSC_*` (VM options; some dump to
   stdio before the guard), `BUN_RUNTIME_TRANSPILER_CACHE_PATH` (cached
   transpiled modules, source entrypoint) and `NODE_PATH` (the compiled
   binary resolves a `require` of a module it does not embed through it;
   tested). Empty values are allowed so a client config can clear an
   inherited one. Checked and ignored by the binary, so not refused: `.env*`,
   `bunfig.toml`, `tsconfig.json`, `package.json`, `node_modules/` (all four
   `--no-compile-autoload-*` flags are passed), `NODE_OPTIONS`. Not
   refusable: `BUN_BE_BUN=1` turns the binary into the `bun` CLI, so our code
   never runs. Bun's own list of variables was taken from the 1.4.4 binary's
   strings; recheck it when Bun is upgraded.
1. `uncaughtException`/`unhandledRejection` handlers print fixed text
   (`internal error (<kind>: <ErrorClassName>)`, never the message), interrupt
   the server so finalizers kill running commands, and exit 70 (hard exit
   after 10 s). Every catchable signal whose default action terminates the
   process (`SHUTDOWN_SIGNALS`: SIGQUIT, SIGUSR1, SIGUSR2, SIGALRM,
   SIGVTALRM, SIGPROF, SIGXCPU, and on Linux SIGIO and SIGSTKFLT) does the
   same through the same hook (`onFatal(reason, code)`), exiting 128+signal.
   Not handled: SIGPIPE/SIGXFSZ (Bun ignores them), SIGILL/SIGTRAP/SIGABRT/
   SIGBUS/SIGFPE/SIGSEGV/SIGSYS/SIGPWR (Bun's crash and thread-suspension
   handlers; Bun on Linux catches SIGPWR and SIGSYS, see `/proc/<pid>/status`
   SigCgt, so never register for them), real-time signals (no JS handler),
   SIGKILL/SIGSTOP (cannot be caught).
2. If `mcp` is among the arguments: `--wizard`/`--completions` are refused
   (exit 64; they would use the protocol's stdin/stdout), then
   `stdout-guard.ts` takes stdout over. Under Bun on Linux/macOS fd 1 is
   duplicated to a private close-on-exec descriptor (Linux
   `fcntl(F_DUPFD_CLOEXEC)`, checked with `F_GETFD`; macOS
   `open("/dev/fd/1", O_CLOEXEC)`, then `ioctl(FIOCLEX)` and checked with
   `F_GETFD`), then fd 2 is `dup2`ed onto fd 1, so every other writer (all
   `console` methods, `process.stdout`, Effect `Console`/loggers, native code)
   lands on stderr. `process.stdout.write` is also pointed at stderr (Bun's
   `process.stdout` keeps its own descriptor if created before the swap).
   Elsewhere (Node, or if the swap fails) a JS fallback patches
   `process.stdout.write` and replaces `console` with a stderr-only
   `Console`. `main.ts` gives the MCP transport a `Stdio` whose stdout is the
   private writer (`protocolOutput()`, a Bun `FileSink`, which handles
   non-blocking pipes); `mcp` refuses to start without it. `--help`/`--version`
   under `mcp` therefore print to stderr.
3. `harden.ts` (via `bun:ffi`, `native.ts`): every `OP_*` value in the
   original environment block is overwritten with NULs in place (Linux:
   located via `/proc/self/stat` `env_start` and verified by re-reading
   `/proc/self/environ`; macOS: walking `_NSGetEnviron()` byte by byte to the
   NUL, since a value need not be UTF-8, and verified by reading our own
   `sysctl(KERN_PROCARGS2)`, which is what `ps eww` shows other processes).
   Bun's `process.env` is a separate copy, so `op` still gets its
   credentials. Then Linux `prctl(PR_SET_DUMPABLE, 0)` (verified with
   `PR_GET_DUMPABLE`): same-user processes can no longer open
   `/proc/<pid>/{environ,mem,maps,fd, task/*/environ}`, attach with ptrace or
   use `process_vm_readv`. Note: this also makes the server's own
   `/proc/self/environ` unreadable to itself, so anything that needs it must
   run before. Linux also `prctl(PR_SET_CHILD_SUBREAPER, 1)` (verified with
   `PR_GET_CHILD_SUBREAPER`), see below. macOS: `ptrace(PT_DENY_ATTACH)`.
   Refuses to start (exit 78) when credentials are present and the scrub
   failed or could not be verified, or on Linux when the dumpable flag could
   not be cleared or the subreaper flag not set. The macOS code paths are not
   exercised by the test suite (Linux only).
4. For `mcp`: `lock.ts` opens the per-user lock (below); no lock, no start
   (exit 78).

### The provider/run lock (`exclusive.ts`, `lock.ts`, `reaper.ts`)

The dumpable flag resets on exec, so while `op` runs (its environment holds
the token, its memory and stdout pipe the values) or while a command runs
(its environment holds that run's secrets), no other approved command may be
alive, in this server or in any other `secrets mcp` of the same user. Every
`SecretProvider` call and every `Runner.run` goes through one guard:

1. The in-process semaphore, then `flock(LOCK_EX|LOCK_NB)` polled every 50 ms
   on the per-user anchor directory. Both waits together are bounded by
   `LOCK_WAIT_MS` (60 s); then the call fails with `BUSY_TEXT` ("Another
   secrets server of this user ... has been using 1Password or running a
   command for over 60 seconds ...") and nothing runs. Polling, because a
   blocking `flock` would stop the event loop; so there is no fairness.
2. `clearDescendants()` (Linux): every descendant of the server is SIGKILLed
   and reaped. If that fails, `STUCK_TEXT` and nothing runs.
3. The operation.
4. `clearDescendants()` again (also on failure and interruption). If it
   fails, the `flock` is **kept** (other servers report busy) and this
   server refuses every operation until a later sweep succeeds. So the lock
   is only ever released with no descendant of the holder alive.

Errors: `ProviderGuardRefused` (a `ProviderUnavailable` with the text as its
whole message) and `RunGuardRefused` (a `SpawnFailed` whose message is the
text plus "Nothing was run."). Never held across an approval prompt or while
the user types (intake takes it only for the store). Cost: a `secrets_list`
or `run` in any session waits while another session's command runs.

The anchor (`lock.ts`) is a **directory**, flocked itself: `$XDG_RUNTIME_DIR`,
then `/run/user/<uid>` (Linux), each only if it is a real directory owned by
the user with mode 0700; otherwise `~/.local/state/secrets` (Linux) or
`~/Library/Application Support/secrets` (macOS), created 0700, with `~` from
`getpwuid(getuid())`, not `$HOME`, so servers started with different
environments agree. Opened `O_RDONLY|O_DIRECTORY|O_NOFOLLOW`, close-on-exec
(checked), and re-checked with `fstat` (owner, mode, same inode as the path).
Not a lock *file*: a file in a user-writable directory can be deleted or
replaced by any process of the user, including an approved command, after
which the next server locks a different inode. `/run/user/<uid>` sits in a
root-owned directory and cannot be renamed or replaced by the user; the
fallback directory can (known gap, macOS and systems without a runtime
directory). The kernel drops the lock when the holder dies. A hostile process
of the user can hold it forever: every server then reports busy after 60 s
(denial of service only).

The sweep (`reaper.ts`): the server is a child subreaper, so a process that
escapes a run or `op` (setsid, double fork, a daemon) is re-parented to it
rather than to init. `clearWith` SIGKILLs the server's **direct** children,
reaps them (`waitpid(pid, WNOHANG)`), and repeats; the children of a killed
process are re-parented to the server, so the tree is peeled top down. Only
direct children are signalled: their PIDs cannot be reused until we reap
them, so there is no PID-reuse race; a fork during a pass shows up in the
next. A process with SIGKILL pending (`SigPnd`/`ShdPnd`) counts as gone (it
never returns to user space). Bounded at 3 s; a set-uid descendant (EPERM)
or a fork bomb that outruns it makes it fail (fail closed, above). Safe to
reap anything because the guard runs it only when the server has no
legitimate child (under the lock, the previous `op`/command already exited
and was reaped by the spawner). Not covered: processes started outside the
tree through another daemon (`systemd-run --user`, a tmux/screen server,
`at`, D-Bus activation), and everything once the server itself is SIGKILLed
(an approved command can do that: it then survives, and can read the
environment of a later `op` of any `secrets` server of the user). macOS has
no subreaper: the spawner kills each command's and each `op`'s process group
(SIGTERM, then SIGKILL while any member remains), and processes that leave
the group (`setsid`) survive.

`op` (`OpCli.ts`) runs with `OP_CACHE=false` on top of the inherited
environment: by default `op` starts a cache daemon on UNIX-like systems
(1Password CLI reference, "Caching"; `--cache`/`OP_CACHE`) that would outlive
the call. `op` already leads its own process group and session (the
spawner's default `detached`). Whatever `op` leaves behind is killed by the
sweep after the call.

Signals: SIGINT/SIGTERM are handled by `runMain` (interrupt, exit 130);
SIGHUP fails the main effect with `Shutdown` (exit 129); the other
terminating signals above with `Shutdown` (exit 128+n); stdin closing
interrupts and exits 0. In all cases the runner's scope kills the command's
process group (SIGTERM, then SIGKILL after the grace). SIGKILL of the server
still leaves children running (known gap; `PR_SET_PDEATHSIG` would need to
be set in the child between fork and exec, which Bun's spawn cannot do, and
would cover only the direct child, not what it forks).

SIGSTOP (decision): an approved command can stop its server and so outlive
its timeout. Nothing of the same user can enforce the timeout instead: a
command that can stop the server can stop or kill any watchdog too
(`kill(-1, SIGSTOP)` stops every process of the user but the caller), and
can SIGKILL the server outright. What holds: the stopped server keeps the
per-user lock, so no `op` of any server overlaps the command; when the
server runs again it kills the command at once (its timeout has passed) and
sweeps before releasing the lock.

Tests: `test/e2e/process.test.ts` and `test/e2e/process-guard.test.ts` (both
entrypoints), `src/cli/*.test.ts` (unit; `lock.test.ts` and
`reaper.test.ts` also run real `flock`/subreaper checks under Bun). The
approved command in `process.test.ts` is `test/support/e2e/parent-probe.py`,
which tries every route against its parent; a negative control runs it
against an unhardened process and must find the canary. Negative controls
done by hand: with the in-process lock only (`lock: undefined` in
`exclusive.layer`) the cross-server tests fail (red-team "per process",
"SIGSTOP", e2e "two servers"); with a no-op sweep the escape tests fail
(red-team "escaped a finished run", e2e "left behind" and "op leaves
behind"). The original single-process lock test was checked to fail with the
lock removed.

## Release and supply chain

- `bun run build:release` (`scripts/release-build.ts`): all four binaries
  into `dist/release/`. The Bun running it must be the pinned build for the
  machine (`scripts/bun-runtimes.sha256`; fatal with `--tag`, else a
  warning), and every target is compiled against the pinned, verified
  runtime (`scripts/bun-runtimes.ts`: downloads the official zip, checks the
  zip's and the binary's SHA-256, caches it under `dist/bun-runtimes/`,
  passes `--compile-executable-path`), never one the compiler fetches.
- macOS signatures: Bun leaves `secrets-darwin-x64` with the runtime's own
  Developer ID signature, which does not cover our code (darwin-arm64 gets a
  valid ad-hoc signature from Bun itself). Only macOS can sign. On Linux the
  build strips a stale signature (`scripts/macho.ts`), writes
  `dist/release/UNSIGNED` and **no** `SHA256SUMS`, and says so. On macOS
  `scripts/release-sign.ts` signs both darwin binaries ad hoc with the
  hardened runtime and `scripts/entitlements.plist` (JIT only; no
  `get-task-allow`, no DYLD variables), checks `codesign --verify --strict`
  and our own page-hash check, then writes `SHA256SUMS`.
  `writeSums` refuses unless every darwin binary is validly signed.
- `.github/workflows/release.yml`: build (Linux) -> sign (macOS, writes
  SHA256SUMS) -> smoke (each platform; `codesign --verify --strict` on
  macOS) -> attest -> draft release. Whether Bun's JIT runs under the
  hardened runtime with only those entitlements is unverified until the
  first macOS smoke run; if it crashes, add the entitlement it needs
  (likely `com.apple.security.cs.disable-executable-page-protection`), not
  `get-task-allow`.
- CI installs Bun with `scripts/ci-install-bun.sh` (pinned version, zip and
  binary SHA-256 checked) instead of `oven-sh/setup-bun`, which downloads
  without a hash. Trusted: the hashes in `bun-runtimes.sha256`, taken from
  the oven-sh/bun GitHub release's `SHASUMS256.txt` on 2026-12-04 (its GPG
  signature was not checked), GitHub's action pins (by SHA), npm packages
  through `bun.lock` and `minimumReleaseAge`.
- `scripts/install.sh` ends with `{ main "$@"; }`, so a download cut short
  anywhere is a syntax error or runs nothing (a cut right after `main` used
  to run it without the pinned version). `SECRETS_DOWNLOAD_BASE` is parsed
  strictly (characters `[A-Za-z0-9._~/:%-]` only, so no userinfo, query or
  fragment; digits-only port; `http` only to exactly `127.0.0.1` or
  `localhost`). A symlink at the destination is refused even with
  `SECRETS_OVERWRITE=1`, and after the final `mv` the binary must be a
  regular file at the destination or the install fails.
- Tests: `bun run test:release` (`test/release/`), and the red-team suite
  `test/redteam/process` (also against `dist/secrets` in `verify`).
