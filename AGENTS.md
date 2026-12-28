# Working on `secrets`

`secrets` is a CLI and MCP server (`secrets mcp`) that lets AI agents use
credentials without ever seeing them: the agent names a secret, the user
approves the exact command, and the value goes only into that command's
environment. Secrets are kept in one of two stores (providers): the **local
store** (`src/provider/local/`, the default: owner-only files in a private
per-user directory, every entry expiring) or **1Password** (through `op`,
enabled with `SECRETS_PROVIDERS`). The user, never the agent, picks the store
and the lifetime in the intake form. `secrets add` and `remove` manage the
local store from the user's terminal; `secrets list` lists every enabled
store.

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
- **No reveal path.** Do not add a tool, command, flag, env var or provider
  that returns or prints a secret value, not even for debugging. On the
  command line (T9) a value enters only through the hidden prompt of
  `secrets add`: never add a flag, argument, environment variable or stdin
  mode that takes a value, a `--json` or `--show` that prints one, or an
  error that quotes what was typed (`commands/usage.ts` keeps `effect/cli`
  from echoing arguments, for every command).
- **Failures are one line of fixed text.** `secrets mcp` ends a failure
  through `reportEnd` (`src/cli/serverEnd.ts`): `secrets: <fixed text>` on
  stderr, exit 78 for a refusal to start, 70 for a defect; the store
  commands through `runCommand` (`src/cli/commands/shared.ts`). A new error
  that can end the server must be fixed text and be added to `reportEnd`'s
  list, or it is reported as an internal error.
- **A handler asks the user only through its `UserChannel`**
  (`src/approval/UserChannel.ts`), and knows nothing of the MCP revision:
  `src/mcp/bridge.ts` carries the question, and what waits for the answer
  stays in memory (C7). Never put state into `requestState`, read anything but
  the answer from the call that brings it, or answer such a call from what it
  says.
- **The agent never chooses the store or the lifetime** (I11). Do not add a
  `secret_request` argument for either, or anything that preselects one from
  agent input.
- **Check Effect APIs** against the `.d.ts` files in `node_modules/effect` and
  `node_modules/effect/ai-docs/` before using them: most of what is used here
  is unstable and newer than most training data. Verified facts:
  [docs/effect-notes.md](docs/effect-notes.md).
- **No typed value reaches React** (I9). An input or textarea for a value is
  `ValueInput` or `ValueTextarea` (`src/ui/form/valueControl.tsx`), never one
  with a `value` or `defaultValue`, and never Base UI's: React would put the
  text into the page's markup and its own props. Nor is React given the
  Model or a `Redacted`, which it would keep after the form has dropped it:
  the view draws a `ViewState` (`form/viewState.ts`), and what it needs to know
  about a value is worked out there. What is kept per field is read with `own`
  (`form/model.ts`), since the agent may name a field `constructor`. No
  component may inject a style or script (I4): check what a new one from the
  registry renders.
- **What the in-chat form sends is encrypted** (I12). The MCP client relays
  and may log `secret_submit`, so what the user entered goes into it only
  through `sealSubmit`. Never add an argument, a fallback or an error path
  that sends any of it in the clear; without encryption the form takes no
  input.
- **Dependencies** are a supply-chain risk. Add one only when needed, pin the
  exact version, say why in the commit. `bunfig.toml` refuses versions younger
  than 14 days (`minimumReleaseAge`), with no exceptions. One that cannot
  wait is an exact `name@version` entry (never a bare name) with an
  `# exclusions-expire:` date, after which
  `test/redteam/intake/cli-build.redteam.test.ts` fails on purpose: empty the
  list and remove the date. When upgrading Bun, update
  `scripts/bun-runtimes.sha256` (the one place that says which version; every
  build script refuses another), run `bun scripts/runtime-notices.ts` with
  the new Bun, and recheck the refused variables in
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
- **One heavy command at a time on a machine.** Several sessions often
  share one (4 cores, no swap), and side by side their suites run each
  other into time limits or out of memory. Run every build, `check`, test
  project and render as `bun run heavy <command>` (`scripts/heavy.sh`),
  which queues on a lock shared by every checkout and waits for free
  memory.
  While working, run the test files the change touches; the whole e2e
  and red-team projects once, at the end. Start a long run in the
  background and wait for its end, never with a `sleep` loop on its log.
  Put big files on disk, not in `/tmp`, which is memory on many Linux
  machines.
- **Commit** with the `commit` skill (`.agents/skills/commit/SKILL.md`). Run
  `gitleaks git --no-banner --redact` before a push (CI does, over the full
  history); only a finding that is not a secret goes in `.gitleaksignore`.

## Code map

```
src/
  bin.ts      entrypoint: cli/startup.ts first, then cli/main.ts
  domain/     pure kernel: names, X4 denylist, env lists, limits, errors,
              store ids and expiry policy (storage.ts), SECRETS_PROVIDERS
              parsing (providerSettings.ts), the canonical form of a
              value of several lines (lines.ts), the time a tool call has
              until the user is asked (callBudget.ts; C6), how the in-chat
              form's submit is encrypted (sealedSubmit.ts on hpke.ts, used by the
              App and the server; I12)
  provider/   SecretProvider port, Registry (every enabled store; P5, C4),
              local/ (the local store and its file format), onepassword/
              (op), InMemory (tests only)
  masking/    streaming redaction of command output; the output cap
  runner/     spawns one argv in a minimal env; masks, caps, kills its group
  approval/   freezes a run request, renders prompts (layout.ts: a message
              and a note, in a short or a long form, C3), asks the user: one
              prompt at a time, none while a command runs (the gate, C6);
              UserChannel.ts: the port a question goes through
  intake/     intake sessions, validation, proofs, localhost HTTP handler
  ui/         the intake form (React, shadcn/ui base-mira, Tailwind): MCP App
              and localhost page. form/ (update.ts: pure behaviour;
              store.ts: holds the values, runs its effects; viewState.ts:
              what React is given, no value; valueControl.tsx: the only
              controls a typed value goes through, I9), components/ui/ (from
              the shadcn registry, components.json), browser/ (mounting)
  guard/      per-user lock around every store call and run, with the sweep
  mcp/        tools, resources, handlers, the stdio server; bridge.ts: how
              a question ends a call and the next one answers it in MCP
              2026-07-28 (C7)
  process/    OS level: hardening, stdout guard, user lock, reaper,
              shutdown.ts (what runs is stopped at once when the server
              ends, X5), terminal.ts (type-ahead before secrets add's first
              prompt, input left on the terminal at exit)
  cli/        boot sequence, configuration, layer wiring, command line
              (serverEnd.ts: reportEnd, how secrets mcp ends; spawner.ts:
              reaps what a command leaves dead);
              commands/: secrets add, list, remove (T9; each sweeps the
              stores once before its work; hiddenPrompt.ts refuses a
              value of more than one line, or takes one with
              --multiline)
test/         support/ (harnesses, fakes), e2e/, redteam/, release/
scripts/      UI (build-ui.ts; ui-safety.ts: what its scripts may not
              contain), binary and release builds, signing, install.sh,
              install-local.ts (this checkout through install.sh),
              the pinned Bun and gitleaks for CI (ci-install-*.sh),
              heavy.sh (one heavy command at a time on a machine),
              runtime-notices.ts and runtime-packages.ts
              (THIRD_PARTY_NOTICES_RUNTIME.md),
              screenshots.ts (the intake form, for the docs)
docs/         security.md, design.md, testing.md, releasing.md and effect-notes.md
              stay here; the rest is the documentation site (Starlight), a
              package of its own (package.json, bun.lock, bunfig.toml), not
              a workspace of the root: astro.config.ts (the sidebar);
              src/content/docs/ the pages (start/, guides/, reference/,
              project/, what-it-protects.md, index.md); src/md-links.ts the
              link rewriting (tested in the root unit project);
              src/assets/screenshots/ (made by scripts/screenshots.ts);
              scripts/check-links.mjs; dist/ is ignored
```

`src/layering.test.ts` (`ALLOWED`) enforces the dependency rule: `domain`
imports nothing of ours; `provider`, `masking`, `intake`, `approval`, `ui`
import only `domain`; `runner` adds `masking`; `guard` adds `provider` and
`runner`; `mcp` adds `intake`, `approval`, `ui`, `provider`, `runner`; only
`cli` imports `process` and `guard`. It also checks that `cli/startup.ts`
loads only `node:`/`bun:` builtins, that the browser bundles take no server
policy from `domain`, and that the server reaches no component and none of the
form's libraries. No DOM globals outside `src/ui`.

## Commands

Times are for a small (2-core) Linux machine.

| Command | What it does | Time |
|---|---|---|
| `bun run dev -- <args>` | UI build, then `secrets <args>` from source, on your real stores (only the tool itself writes to stdout, so `dev -- mcp` works) | ~1 s |
| `bun run check` | UI build, `tsc`, oxlint, oxfmt check | ~5 s |
| `bun run format` | oxfmt, then `oxlint --fix` | seconds |
| `bun run test` | UI build, `unit` project: the inner loop | ~1 min |
| `bun run test:integration` | the `integration` project | ~1.5 min |
| `bun run test:e2e` | the `e2e` and `e2e-2026` projects, from source | ~7 min |
| `bun run test:redteam` | every `redteam-*` project | ~7.5 min |
| `bun run test:release` | the `release` project | ~5 s |
| `bun run test:all` | every project | ~17 min |
| `bun run test:bin` | build, then `e2e`, `redteam-mcp`, `redteam-process` and their `-2026` twins on `dist/secrets` (also `test:e2e:bin`, `test:redteam:bin`) | ~13.5 min |
| `bun run build` | `build:ui` (the UI bundle), then `dist/secrets` | seconds |
| `bun run build:release` | the four release binaries in `dist/release/` | |
| `bun run install:local` | build, then `scripts/install.sh` on that build (`dist/local/`): installs to `~/.local/bin` or `SECRETS_INSTALL_DIR` | seconds |
| `bun run heavy <command>` | the command when no other heavy one runs on this machine (`scripts/heavy.sh`: a lock in `~/.cache`, or `HEAVY_LOCK`); on macOS, without `flock`, it only runs it | |
| `bun run verify` | frozen install, check, build, all projects, binary pass (CI) | ~31 min |
| `bun run docs:dev` | the documentation site with hot reload (Astro's dev server; run `bun install --frozen-lockfile` in `docs/` first) | |
| `bun run docs:build` | the documentation site into `docs/dist/`, then every internal link and anchor checked (not part of `verify`; CI: `docs.yml`) | ~15 s |
| `bun run docs:screenshots` | the intake form's screenshots for the README and the site; fails unless the embedded fonts drew the form; look at every image before committing | |

One file: `bunx vitest run <path>`; one project: `bunx vitest run --project
<name>`. Calling Vitest directly, run `bun run build:ui` first after changing
`src/ui`, `src/domain`, `scripts/` or `package.json`.

## Testing

- Projects: `unit` (next to the code), `integration` (`*.browser`,
  `*.blackbox`, `*.bun`, `*.live` tests), `e2e` (`test/e2e/`),
  `redteam-core|intake|mcp|process` (`test/redteam/`), `release`. A new test
  goes in the one that can show the behaviour. `e2e-2026`, `redteam-mcp-2026`
  and `redteam-process-2026` are files of the projects without the year again
  with a client of MCP 2026-07-28 (`test/support/e2e/client.ts`), so every test
  must hold in both; the harness fails one whose client spoke the other. Where
  only the wire differs, branch on `isStateless`; what one generation does not
  have is `it.skipIf(isStateless)` or `it.runIf(isStateless)`, with the reason
  in a comment.
- Titles: `ID: what holds` (`"C5: every run prompts"`); otherwise plain
  behaviour, or `install:` / `release:` for that tooling. Only IDs that exist
  in `docs/security.md`; never history.
- E2E: `startServer()` (`test/support/e2e/harness.ts`), helpers in
  `run-helpers.ts` (`APPROVE`, `touch`, `output`, `writeLocal`;
  `statelessCall`, a raw call of MCP 2026-07-28),
  `app-form.ts` (`submitForm`: `secret_submit` as the App sends it) and
  `prompt.ts` (`parsePrompt`, `shownPrompt`). Every e2e test is scanned for leaks
  automatically. `startServer` enables `providers: ["onepassword"]` unless
  told otherwise; pass `["local"]` (store at `server.storeDir`) or
  `"unset"` (the user's true default). The commands: `runCli`, `runPty` in
  `test/support/e2e/cli.ts` (a real pseudo-terminal through
  `pty-driver.py`; an `expect` step with `stream: "stderr"` matches stderr,
  `untilNoEcho` waits for echo to go off). Red-team helpers for the local
  store in-process: `test/redteam/core/support-localstore.ts`.
- **Never touch the developer's real runtime directory.** Any test that
  starts the server or a command sets its own private 0700
  `XDG_RUNTIME_DIR` (the harness and `makeCliHome` do), or it would lock
  and create `/run/user/<uid>/secrets/store` on the developer's machine.
- After a change to `src/provider/onepassword/OpCli.ts`, and with each new
  version of `op`, run the real one, without an account:
  `SECRETS_REAL_OP=/path/to/op bunx vitest run src/provider/onepassword/OpCli.real.test.ts`
  ([testing.md](docs/testing.md#a-real-op-without-an-account)).
- Everything else: [docs/testing.md](docs/testing.md).

## How to

**Add or change an invariant.** Edit `docs/security.md` first (statement,
details, **Proof**). Write the test in the project that can show it (e2e when
it must hold against the real server), titled with the ID. Then remove the
protection in a scratch copy and see the test fail
([negative controls](docs/testing.md#negative-controls)).

**Add a provider.** Implement `SecretProviderService`
(`src/provider/SecretProvider.ts`) in `src/provider/<name>/`: an `info`
(`id`, fixed `label`, `location`, `expiry` policy or `undefined`,
`removable`), metadata-only `list`/`exists` (every entry a run can use has a
`revision`, C4; a name the store holds twice is listed once, as `duplicate`
and without one, which the registry turns into `ambiguous`, P5), `resolve` the
only value-returning call (it must honour the frozen `link` and `revision`, C4),
`put` (values on stdin or in owner-only files, never argv; `ttlSeconds`
exactly when it expires entries), optional `remove` and `sweep`, inputs
re-validated (`checkName`, `checkRef`, `checkPutContent`,
`checkExpectation`, `checkTtlSeconds`), and a `childEnvDenylist` of its
variables (a pure list like `src/provider/onepassword/env.ts`). Then: add
its id and label to `PROVIDER_IDS`/`PROVIDER_LABELS`
(`src/domain/storage.ts`), construct it in `enabledProviders`
(`src/cli/layers.ts`) so it is built only when enabled and always behind the
guard, and give the form its sentence (`src/ui/form/text.ts`). Every rule
between stores (P5 ambiguity, routing to the frozen store) lives in
`src/provider/Registry.ts`; never let a consumer reach a provider directly.
Run `providerContract` (`test/support/provider-contract.ts`) on it with a
fake backend that records calls, or, for a file store, a fresh private temp
directory (`src/provider/local/LocalStore.contract.test.ts`). Inject file
failures through a seam like `LocalStore.makeWithIo`. Document it for users
in `docs/src/content/docs/` (a page of its own in `guides/`, its variables
in `reference/configuration.md`, its messages in
`reference/troubleshooting.md`, and the sidebar in `docs/astro.config.ts`).
See
[design.md 7.5](docs/design.md#75-adding-another-store).

**Add an MCP tool.** Arguments that never carry a value: a `Tool` in
`src/mcp/tools.ts`, errors through `SecretsToolError`. Arguments that may, or
a result that needs `_meta`: raw `McpServer.addTool` (or `addToolSource`, when
what is listed depends on the client) with hand-parsed arguments, like
`src/mcp/intake/index.ts`. Update the tool-list test in
`test/e2e/mcp.test.ts`, the tool table in
`docs/src/content/docs/start/how-it-works.md` (and the README's "What it
does" if the tool changes what it says) and design.md §1.

**Add an `op` call.** Build argv only with `itemCommand`
(`src/provider/onepassword/OnePassword.ts`). A metadata-only call goes on
`isMetadataOnlyOpCall` (`test/support/fake-op/index.ts`); a value-returning
one runs only after approval (C2, S8). Teach the fake `op` the command
([testing.md](docs/testing.md#the-fake-op)) and list it under
[design.md 7.4](docs/design.md#74-unverified-against-a-real-op) until it has
run against a real `op`.

## Documents

- [README.md](README.md): what it is, getting started, contributing. Keep it
  short; details belong in the site.
- [docs/src/content/docs/](docs/src/content/docs/index.md): the user
  documentation (install, setup, the stores, configuration, troubleshooting,
  limits), plain `.md` pages in folders that match the sidebar, which also
  read on GitHub. Link pages with relative `.md` links. The rest of `docs/`
  besides the contributor documents below is the Starlight site that builds them
  ([docs/README.md](docs/README.md)): its own package, not a workspace of
  the root (`docs/package.json`, `bun.lock`, `bunfig.toml`: exact versions,
  14 days old, no exceptions), so the tool's lockfile never holds Astro's
  packages; nothing deploys it yet. A change a user can see
  (a message, a variable, a default, a limit, a tool) updates the page that
  documents it in the same change, and a fixed message quoted there stays
  byte-identical to the code.
- [docs/security.md](docs/security.md): what is promised, and the proofs.
- [.github/SECURITY.md](.github/SECURITY.md): how to report a vulnerability.
  In `.github/` because GitHub looks there first, and would otherwise show
  `docs/security.md` as the policy.
- [docs/design.md](docs/design.md): how it works, and why.
- [docs/testing.md](docs/testing.md): running and writing tests.
- [docs/releasing.md](docs/releasing.md): the steps of a release (tagging and
  publishing need the owner's explicit go-ahead), the manual test in a real
  client, and the statements to change on release day.
- [docs/effect-notes.md](docs/effect-notes.md): verified Effect and Bun facts.
- [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md): the copyright notices
  and licenses of every package and font in the intake form and the server;
  [THIRD_PARTY_NOTICES_RUNTIME.md](THIRD_PARTY_NOTICES_RUNTIME.md): those of
  the Bun runtime, written by `scripts/runtime-notices.ts`. Both ship beside
  the release binaries. Adding or upgrading a package updates the first, a
  new Bun the second (`test/release/release-tools.test.ts` checks them
  against what the builds bundle and the pinned Bun).
