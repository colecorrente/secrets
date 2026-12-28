# Effect notes (4.2, verified)

Non-obvious facts about the Effect 4.2 and Bun APIs this project uses, each
checked against the installed packages or by running it. Most of what is used
here (`effect/ai`, `effect/cli`, `effect/process`, `effect/http`)
is marked unstable and is newer than most training data: check
`node_modules/effect/dist/*.d.ts` and `node_modules/effect/ai-docs/` before
relying on anything not listed.

Where the code depends on one of these facts, the source comment says so; this
page collects them so they are not rediscovered.

## Imports and services

- Imports: `effect` (core), `effect/ai` (`McpServer`, `McpProtocol`,
  `McpSchema`, `McpTest`, `Tool`, `Toolkit`), `effect/cli` (`Command`,
  `Flag`, `Argument`), `effect/process` (`ChildProcess`,
  `ChildProcessSpawner`), `effect/http`, `@effect/platform-bun`
  (`BunRuntime`, `BunServices`, `BunHttpServer`), `@effect/platform-node`
  (`NodeServices`, tests only).
- The shipped code imports `@effect/platform-bun` only in `src/cli/`;
  everything below the CLI depends on platform-neutral services
  (`ChildProcessSpawner`, `FileSystem`, `Stdio`, `IntakeListener`). Tests run
  under Node and provide `NodeServices.layer`.
- Services: `class X extends Context.Service<X, Shape>()("id") {}`, built with
  `Layer.effect(X, Effect.gen(...))` and `X.of({...})`.
- Errors: `Schema.TaggedError<E>()("Tag", fields)`. Do not name an error field
  `name` (it shadows `Error.name`); override `get message()` for a safe
  message.
- A `Result` is not an `Effect`. `yield*` of a `Result` inside `Effect.gen`
  dies with "Not a valid effect" (its iterator is for `Result.gen`). Lift it
  first: `yield* Effect.fromResult(result)`.

## Schema

- `Schema.String.check(Schema.isPattern(re)).pipe(Schema.brand("B"))`;
  `Schema.decodeUnknownResult(schema)(u)` returns a `Result`.
- A `SchemaError` message can quote the input it failed on. Never surface one
  for data that may hold a value (`op` output, elicitation content, tool
  arguments of `secret_submit`). The code parses such data by hand or maps
  every decode failure to one fixed message ([design.md, 8.1](design.md#81-errors)).

## WebCrypto

Checked on Bun 1.4.5 (also inside a compiled binary) and Node 24:

- ECDH on P-256, AES-GCM with associated data and HMAC-SHA-256 work, and a
  private key made with `extractable: false` cannot be exported.
- `importKey("raw", ...)` of a P-256 key refuses a point off the curve and the
  point at infinity, but takes a compressed point (Chromium 156 too, and Node a
  hybrid one), so the length and the first byte are checked by hand
  (`src/domain/hpke.ts`).
- An HMAC key of zero bytes is refused. HKDF's empty salt is 32 zero bytes
  instead, which HMAC pads to the same key.
- `crypto.subtle` is `undefined` in a browser outside a secure context.

## MCP server (`effect/ai`)

- Toolkit tools: `Tool.make("name", { description, parameters?, success, failure })`
  (plus `.annotate(Tool.Readonly, true)` and the like), `Toolkit.make(...)`,
  `Toolkit.toLayer(Effect.gen(... Toolkit.of({ name: handler })))`, then
  `McpServer.toolkit(kit).pipe(Layer.provide(handlers))` as a registration of
  `McpServer.layerStdio({ name, version, protocols, registrations, onStdinEnd: "interrupt" })`
  (`src/mcp/server.ts`). With `onStdinEnd: "interrupt"`, the client closing
  stdin ends the protocol's stdout stream, and the protocol then interrupts
  the fiber that built it, with `Runtime.InterruptExitCode` 0
  (`makeProtocolStdio` in `effect/dist/rpc/RpcServer.js`). `main.ts` builds
  the server in a scope (`Layer.build`, then `Effect.never`, raced against
  `shutdownRequested`), so that interruption ends the wait, the scope closes
  (finalizers run: a running command is killed), `reportEnd` leaves an
  interruption to the runtime, and `runMain` exits 0. Proof:
  `test/e2e/mcp.test.ts` ("X5: with nothing running, the server exits 0 when
  the client closes stdin") and `test/e2e/process-shutdown.test.ts` ("X5:
  when the client closes stdin the server kills a running command and exits
  0").
- A declared failure that is an `Error` with a message becomes
  `{ isError: true, content: [{ type: "text", text: message }] }`. Any other
  cause (a defect) is logged with `Effect.logError(cause)` and replaced by a
  generic message. So: map provider errors to a safe declared failure, and
  never let a defect carry a value (it would reach stderr).
- A Toolkit tool's parameter decode failure becomes a JSON-RPC
  `InvalidParams` error whose message quotes the agent's own input. Arguments
  the schema does not have are dropped before the handler runs, and
  `tools/list` says `additionalProperties: true`; with `Tool.Strict` they are
  refused, in an error that names them.
- `Tool.dynamic("name", { parameters: <a raw JSON Schema>, ... })` decodes
  nothing: the handler gets the arguments as they were sent, as `unknown`, and
  `tools/list` shows the schema as given (`Schema.toJsonSchemaDocument(schema,
  { onExcessProperty: "error" })` makes a closed one). It takes no
  `dependencies`: use `.addDependency(tag)`. `run` is one (`src/mcp/run.ts`).
- Request-level services: `McpSchema.McpRequestContext` is there in every call
  of every revision (the client's capabilities, the revision, and in
  2026-07-28 `inputResponses` and `requestState`). `McpServerClient`, which can
  send the client a request, exists only with a session. A server that offers
  2026-07-28 too cannot declare it in `dependencies`: the types of
  `layerStdio` then no longer meet it. A call of a session has it all the same,
  so read it with `Effect.serviceOption` (`src/mcp/bridge.ts`).
- The `McpServer` service (`const registry = yield* McpServer.McpServer`) has
  `addTool({ tool: new McpSchema.Tool({...}), annotations, handle })`, which
  registers a tool with a hand-written JSON input schema and full control of
  the `CallToolResult`, `_meta` included; `handle` gets the raw `arguments`
  record. Tools of a `Toolkit` are registered through the same `addTool`, so a
  registry that wraps it sees every call. `registry.addResource` does
  the same for resources (`McpServer.resource` cannot set `_meta`).
- `registry.addToolSource({ owns, list, call })` is for tools whose description
  depends on the request: `list` runs for every `tools/list` and `call` for
  every call of a name it `owns`, both with `McpRequestContext`. A
  registered tool of the same name wins, also a hidden one, so all of a tool
  comes from the source. `EnabledWhen` (an annotation) hides a tool or
  resource from calls and reads too; so does `McpServer.visibility`, unless its
  check looks at `method`. A raw registration gets the middleware
  of its layer only through `services: yield* Effect.context<never>()`. The
  intake tools use a source and a visibility (`src/mcp/intake/index.ts`).
- `registry.notifyElicitationComplete({ clientId, elicitationId })` sends
  `notifications/elicitation/complete`. `ClientCapabilities` keeps
  `extensions` (keys must look like `vendor/name`).
- Protocols: `[v2026_07_28, v2025_11_25, v2025_06_18, v2025_03_26]` of
  `McpProtocol`, in the order `server/discover` lists them. Each request is
  served by the revision its `_meta` claims
  (`io.modelcontextprotocol/protocolVersion`), whatever the connection did
  before; one without a claim by the session's, and with neither it is
  refused (`-32602 Invalid request metadata`). `initialize` with a revision
  that has no session, or an unknown one, gets the first that has one.
- 2026-07-28 has no session ([Questions without a session](#questions-without-a-session)).
- `McpTest.makeClient` is an in-process client under `TestClock`. On
  2026-07-28 it fails with `McpSchema.InputRequired`, so questions can be
  tested with it (`src/mcp/bridge.test.ts`). With a session it answers every
  request of the server with "method not found", so approval and intake over a
  session belong in e2e.

## Elicitation outcomes

Verified against the official SDK client over stdio.
`McpServer.elicit({ message, schema })`:

| Client does | `McpServer.elicit` |
|---|---|
| accept, content matches the schema | returns the decoded content |
| accept, content does not match | **dies** with a `SchemaError` that quotes the content |
| decline | fails with `ElicitationDeclined` |
| did not declare elicitation | fails with `ElicitationDeclined` (`cause._tag: "McpReverseOperationUnsupported"`) |
| cancel | **interrupts** the handler |

`src/approval` therefore does not use `McpServer.elicit`. It calls
`(yield* McpSchema.McpServerClient).getClient` and
`client.elicit(new McpSchema.ElicitRequestFormParams(...))` (scoped;
`src/approval/elicit.ts`) and inspects the raw `ElicitResult` itself. A reply
that fails Effect's own `ElicitResult` decode arrives as a failure of that call
and is not logged. Interrupting the call (the approval timeout, or the tool call
being cancelled) sends the client `notifications/cancelled` for the
elicitation. `McpServer.clientCapabilities` reads the client's declared
capabilities.

## Questions without a session

Verified in 4.2.1 over stdio and with `McpTest`, on `McpProtocol.v2026_07_28`.

- A handler asks by returning `new McpSchema.InputRequired({ inputRequests,
  requestState })` as its result: the call ends with
  `resultType: "input_required"`. The client sends the call again with
  `inputResponses` and `requestState`, and the handler starts from the
  beginning. Effect keeps nothing between the two; `src/mcp/bridge.ts` does.
- `inputRequests` needs only the capability: an `elicitation/create` the
  client did not declare ends the call with a protocol error. `elicitation: {}`
  counts as form mode. `ElicitRequestURLParams` has an `elicitationId` that
  this revision's schema lacks: leave it out (encoding drops it too).
- `inputResponses` are decoded before any handler runs, by the adapter's
  `payloadCodecs(rpc).decode`. One that is not an `ElicitResult` ends the call
  with `-32602 Invalid method parameters`. To see such a call, wrap
  `payloadCodecs`, which sees every request and notification of the revision
  whose metadata and method are good. The `rpc` it gets has a prefixed `_tag`
  (`@effect/mcp/2026-07-28/tools/call`). Before that, `prepareRequest` refuses
  bad metadata and an unknown revision; an adapter's `profileFromRequestMetadata`
  sees only the `_meta` there.
- `notifications/cancelled` interrupts the handler's fiber, and is ignored for
  a call that has ended, also one that ended with a question.
- The revision has no requests of the server and no
  `notifications/elicitation/complete`, so do not call
  `notifyElicitationComplete` for one of its calls.
- Effect adds `resultType`, the server's name and version in `_meta`, and for
  `server/discover`, the lists and `resources/read` `ttlMs: 0` and
  `cacheScope: "private"`.
- There is no `ping`; `server/discover` says that the server answers.

## JSON-RPC quirks of Effect's RPC layer

In 4.2.1 (`effect/src/rpc/RpcServer.ts` and `ai/McpServer.ts`), not reachable
for a fix from `McpServer.layerStdio`, so left as is:

- A request whose `id` is an object or an array is never served. One that is
  otherwise good gets `-32603 Internal error` with `id: null` and no data. One
  that is refused before that gets its own `id` back as it was, so the answer is
  no valid JSON-RPC: an unknown method (`-32601`, which names the method),
  `Invalid method parameters`, `Invalid request metadata`, and an unsupported
  revision (`-32022`, which names the revision). Nothing of it is logged.
- A request whose `id` repeats that of one still in flight interrupts the
  reader of stdin, which starts again after half a second. Neither the request
  nor the rest of the chunk it came in is ever read, a
  `notifications/cancelled` in it included; what comes later is. The first
  request goes on and is answered. Only a client that breaks JSON-RPC's rule of
  unique ids gets there, and what it loses is its own.
- The `jsonrpc` member is not checked: `"1.0"` or a missing member is served
  like `"2.0"`.
- Non-object `arguments` get a generic `-32602 Invalid method parameters`, and
  an unparseable line `-32700 Parse error` with `id: null`. Neither quotes nor
  logs the input, at any log level.

None of these carries server data. `test/e2e/mcp.test.ts` pins what is said here
about ids that are objects or arrays, that nothing is logged, and that the
server keeps working.

## Logging and layers

- The default logger writes to **stdout** unless `References.LogToStderr` is
  `true` (set in `src/cli/main.ts`). A test server built without it fails the
  e2e harness's stdout check.
- Providing a `References.*` value with `ManagedRuntime` or `Layer.provide`
  only affects layer construction. To make a logger reference apply to the
  running program, use `Layer.provideMerge` (or provide it to the program
  effect, as `main.ts` does).

## Child processes (`effect/process`)

- `ChildProcess.make(cmd, args, { extendEnv, env, stdin, stdout, stderr, detached, killSignal, forceKillAfter })`.
  `env` values may be `Redacted` (unwrapped only for the child); `stdin` may
  be `"ignore"` or a `Stream<Uint8Array>`, which the child gets on a UNIX
  socket, not a pipe (Node and Bun both). Without `extendEnv: true`, `env`
  replaces the environment (no `PATH`).
- `spawner.spawn(cmd)` needs a `Scope` and gives `stdout`/`stderr` streams and
  `exitCode`. Spawn failures are `PlatformError` with `reason._tag`
  (`"NotFound"` for a missing executable); their message quotes the command
  line, so the runner maps them to fixed text.
- `detached: true` makes the child a process-group leader; the spawner then
  signals `-pid` on `kill` and on scope release, escalating to SIGKILL after
  `forceKillAfter`. Without `forceKillAfter`, release waits for the leader to
  exit (forever, if it ignores SIGTERM) and never escalates.
- `@effect/platform-bun`'s `BunChildProcessSpawner` (4.2.1) re-exports the
  shared Node spawner, so differences come from Bun's own
  `node:child_process`. The runner's behaviour is therefore tested under both
  runtimes ([testing.md](testing.md#runner-on-node-and-bun)).
- `Redacted.make(v, { label })` prints as `<redacted:label>` in `String`, JSON
  and inspect.

## CLI (`effect/cli`)

`Command.make("name", { flags }, handler)`, `Command.withSubcommands`,
`Command.run({ version })`, provided `BunServices.layer`, run with
`BunRuntime.runMain`. Every command also gets `--help`, `--version`,
`--log-level`, `--completions` and `--wizard` for free, unless a
`CliConfig.layer({ builtIns })` names fewer. `src/cli/commands/usage.ts` leaves
out `--wizard`, which picks a command after `src/cli/startup.ts` has prepared
the process for the one on the command line. `--completions` prints to stdout,
so `startup.ts` refuses it under `secrets mcp`.

## HTTP on Bun

`BunHttpServer.make` defaults `idleTimeout` to 0 (none) and Bun's
`maxRequestBodySize` to 128 MiB; `intakeListenerBun` in `src/cli/layers.ts`
sets both. Bun has no per-server header limit: its process-wide
`--max-http-header-size` defaults to 16 KiB, which is the intake limit, and the
black-box suite asserts the 431 above it. How Node and Bun differ in what the
handler sees is described at `rawFacts` in `src/intake/http.ts`.

## Effect in the browser bundles

- The intake form's scripts use Effect for data and effects only (`Redacted`,
  `Data`, `Schema`, `Option`, `Clock`, `Effect.runFork`); React draws the form.
  Nothing imports `effect/ui`.
- `scripts/build-ui.ts` keeps `conditions: ["production"]` and defines
  `process.env.NODE_ENV` as `"production"`, so React's, React DOM's and Base
  UI's development builds (warnings on the console, devtools support) stay
  out of the bundles.
- React DOM's production build looks for the devtools extension's global hook
  (`__REACT_DEVTOOLS_GLOBAL_HOOK__`) and would hand it every render. The
  build defines the name as `undefined`, which drops that code, and fails if
  the name is still there.
- `Redacted` prints as `<redacted>` in `JSON.stringify`, `String` and Node's
  `inspect`, and holds its value in a registry, not in a property: a walk
  over React's props and state does not find it (`test/support/ui/traces.ts`).
- Submit is the button's `click` and Enter in a field, never only the form's
  `submit` event: a sandboxed iframe without `allow-forms` (MCP Apps hosts
  grant only `allow-scripts allow-same-origin`) blocks form submission before
  the event fires (`src/ui/IntakeForm.tsx`). Do not change it back to
  `type="submit"`.
- The browser entries use `/// <reference lib="dom" />`, which adds DOM types
  to the whole `tsc` program (the root `tsconfig.json` has no DOM lib). Do not
  use DOM globals outside `src/ui`.

## Testing with Effect

`it.effect` from `@effect/vitest`, `it.effect.each`, layers through
`Effect.provide(layer)`, `TestClock` for anything time-dependent. Property
tests use fast-check inside `it` (`fc.assert(fc.property(...))`).
