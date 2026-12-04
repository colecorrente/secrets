# Working on `secrets`

`secrets` is a CLI and MCP server (`secrets mcp`) that lets AI agents use
credentials from a password manager (1Password, through `op`) without ever
seeing them: the agent names a secret, the user approves the exact command,
and the value goes only into that command's environment.

Read [docs/security.md](docs/security.md) before changing anything. Security
is the first priority; convenience never outranks an invariant listed there.
How the system works is in [docs/design.md](docs/design.md).

## Rules

- **No secret value leaves the process.** Not in a tool result, an error, a
  log line, a file, or a subprocess argument. Carry values as `Redacted` and
  unwrap them only at the point of use (the child's env, the provider's
  stdin).
- **Fail closed.** If approval, capability detection, validation or the
  provider is in doubt, do nothing and return an error with fixed text.
- **Every invariant has a test** that names its ID in the title (`S3: ...`).
  A new behaviour that touches secrets, consent, execution or intake needs a
  new or updated invariant in `docs/security.md` and a test for it.
- **Tests use canaries**, never realistic-looking credentials: `makeCanary()`
  (`test/support/canary.ts`), so the leak scanner knows them.
- **No reveal path.** Do not add a tool, flag, env var or provider that
  returns or prints a secret value, not even for debugging.
- **Check Effect APIs** against the `.d.ts` files in `node_modules/effect` and
  `node_modules/effect/ai-docs/` before using them: most of what is used here
  is unstable and newer than most training data. Verified facts:
  [docs/effect-notes.md](docs/effect-notes.md).
- **Dependencies** are a supply-chain risk. Add one only when needed, pin the
  exact version, say why in the commit. `bunfig.toml` refuses versions younger
  than 14 days (`minimumReleaseAge`); its exceptions are exact `name@version`
  entries (never a bare name) that expire on 2026-12-16, after which
  `test/redteam/intake/cli-build.redteam.test.ts` fails on purpose: empty the
  list and remove its comment. When upgrading Bun, update
  `scripts/bun-runtimes.sha256` and recheck the refused variables in
  `src/process/runtimeEnv.ts` against the new binary.
- **Nothing but MCP frames on stdout** in `secrets mcp`. Logs go to stderr
  (`References.LogToStderr`); every other writer is redirected at the
  descriptor level (`src/process/stdoutGuard.ts`); oxlint forbids `console`
  in `src/`.
- **Sources are ASCII-only.** Write U+202E as `\u202E` or
  `String.fromCodePoint(...)`: an invisible character in source is a Trojan
  Source hazard, and some editing tools silently turn `\uXXXX` escapes into
  literals. Check with `grep -nP '[^\x00-\x7F]'`.
- **Lint and format** with oxlint (warnings fail `check`) and oxfmt (TS,
  JSON, CSS). Markdown, YAML, TOML and shell are not formatted: keep them tidy
  by hand. Suppress with `// oxlint-disable-next-line <rule> -- <reason>`.
  oxfmt sorts imports around a side-effect import, so one that must run first
  (`./cli/startup.ts` in `src/bin.ts`) goes at the very top.
- **Commit** with the `commit` skill (`.agents/skills/commit/SKILL.md`).

## Code map

```
src/
  bin.ts      entrypoint: cli/startup.ts first, then cli/main.ts
  domain/     pure kernel: names, X4 denylist, env lists, limits, errors
  provider/   SecretProvider port, InMemory (tests only), onepassword/ (op)
  masking/    streaming redaction of command output; the output cap
  runner/     spawns one argv in a minimal env; masks, caps, kills its group
  approval/   freezes a run request, renders prompts, asks the user
  intake/     intake sessions, validation, proofs, localhost HTTP handler
  ui/         the intake form (Effect UI): MCP App and localhost page
  guard/      per-user lock around provider calls and runs, with the sweep
  mcp/        tools, resources, handlers, the stdio server
  process/    OS level: hardening, stdout guard, user lock, reaper
  cli/        boot sequence, configuration, layer wiring, command line
test/         support/ (harnesses, fakes), e2e/, redteam/, release/
scripts/      UI, binary and release builds, signing, install.sh
```

`src/layering.test.ts` (`ALLOWED`) enforces the dependency rule: `domain`
imports nothing of ours; `provider`, `masking`, `intake`, `approval`, `ui`
import only `domain`; `runner` adds `masking`; `guard` adds `provider` and
`runner`; `mcp` adds `intake`, `approval`, `ui`, `provider`, `runner`; only
`cli` imports `process` and `guard`. It also checks that `cli/startup.ts`
loads only `node:`/`bun:` builtins and that the browser bundles take no server
policy from `domain`. No DOM globals outside `src/ui`.

## Commands

Times are for a small (2-core) Linux machine.

| Command | What it does | Time |
|---|---|---|
| `bun run check` | UI build, `tsc`, oxlint, oxfmt check | ~5 s |
| `bun run format` | oxfmt, then `oxlint --fix` | seconds |
| `bun run test` | UI build, `unit` project: the inner loop | ~1 min |
| `bun run test:integration` | the `integration` project | ~1.5 min |
| `bun run test:e2e` | the `e2e` project, from source | ~3.5 min |
| `bun run test:redteam` | every `redteam-*` project | ~3 min |
| `bun run test:release` | the `release` project | ~5 s |
| `bun run test:all` | every project | ~9 min |
| `bun run test:bin` | build, then e2e, `redteam-mcp`, `redteam-process` on `dist/secrets` (also `test:e2e:bin`, `test:redteam:bin`) | ~6 min |
| `bun run build` | `build:ui` (the UI bundle), then `dist/secrets` | seconds |
| `bun run build:release` | the four release binaries in `dist/release/` | |
| `bun run verify` | frozen install, check, build, all projects, binary pass (CI) | ~15 min |

One file: `bunx vitest run <path>`; one project: `bunx vitest run --project
<name>`. Calling Vitest directly, run `bun run build:ui` first after changing
`src/ui`, `src/domain`, `scripts/` or `package.json`.

## Testing

- Projects: `unit` (next to the code), `integration` (`*.browser`,
  `*.blackbox`, `*.bun`, `*.live` tests), `e2e` (`test/e2e/`),
  `redteam-core|intake|mcp|process` (`test/redteam/`), `release`. A new test
  goes in the one that can show the behaviour.
- Titles: `ID: what holds` (`"C5: every run prompts"`); otherwise plain
  behaviour, or `install:` / `release:` for that tooling. Only IDs that exist
  in `docs/security.md`; never history.
- E2E: `startServer()` (`test/support/e2e/harness.ts`), helpers in
  `run-helpers.ts` (`APPROVE`, `touch`, `output`) and `prompt.ts`
  (`parsePrompt`). Every e2e test is scanned for leaks automatically.
- Everything else: [docs/testing.md](docs/testing.md).

## How to

**Add or change an invariant.** Edit `docs/security.md` first (statement,
details, **Proof**). Write the test in the project that can show it (e2e when
it must hold against the real server), titled with the ID. Then remove the
protection in a scratch copy and see the test fail
([negative controls](docs/testing.md#negative-controls)).

**Add a provider.** Implement `SecretProviderService`
(`src/provider/SecretProvider.ts`) in `src/provider/<name>/`: metadata-only
`list`/`exists`, `resolve` the only value-returning call, values on stdin,
inputs re-validated (`checkName`, `checkRef`, `checkPutFields`), and a
`childEnvDenylist` of its variables (a pure list like
`src/provider/onepassword/env.ts`). Run `providerContract`
(`test/support/provider-contract.ts`) on it with a fake backend that records
calls. See [design.md 7.3](docs/design.md#73-adding-another-password-manager).

**Add an MCP tool.** Arguments that never carry a value: a `Tool` in
`src/mcp/tools.ts`, errors through `SecretsToolError`. Arguments that may, or
a result that needs `_meta`: raw `McpServer.addTool` with hand-parsed
arguments, like `src/mcp/intake/index.ts`. Update the tool-list test in
`test/e2e/mcp.test.ts`, the README and design.md §1.

**Add an `op` call.** Build argv only with `itemCommand`
(`src/provider/onepassword/OnePassword.ts`). A metadata-only call goes on
`isMetadataOnlyOpCall` (`test/support/fake-op/index.ts`); a value-returning
one runs only after approval (C2, S8). Teach the fake `op` the command
([testing.md](docs/testing.md#the-fake-op)) and list it under
[design.md 7.4](docs/design.md#74-unverified-against-a-real-op) until it has
run against a real `op`.

## Documents

- [README.md](README.md): for users (install, setup, configuration, limits).
- [docs/security.md](docs/security.md): what is promised, and the proofs.
- [docs/design.md](docs/design.md): how it works, and why.
- [docs/testing.md](docs/testing.md): running and writing tests.
- [docs/effect-notes.md](docs/effect-notes.md): verified Effect and Bun facts.
