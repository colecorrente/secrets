import { availableParallelism } from "node:os"
import { configDefaults, defineConfig } from "vitest/config"

/**
 * Every test suite is one Vitest project. Run one with
 * `vitest run --project <name>` (the `bun run test*` scripts in package.json
 * build the intake UI first), one file with `vitest run <path>`, and all of
 * them with `vitest run`.
 *
 * Projects that start the real server (e2e, redteam-mcp, redteam-process)
 * drive the source entrypoint by default and the compiled binary when
 * `SECRETS_BIN` names it (`bun run test:bin`).
 *
 * `e2e-2026`, `redteam-mcp-2026` and `redteam-process-2026` are files of the
 * projects without the year again, with a client that speaks MCP 2026-07-28
 * (test/support/e2e/client.ts).
 */

/**
 * Tests next to the code that are not unit tests; the file name says which
 * kind. Everything else under src/ is in-process and fast ("unit").
 */
const INTEGRATION = [
  // Real headless Chromium against the intake page and the MCP App.
  "src/**/*.browser.test.ts",
  // Black-box HTTP against Node- and Bun-hosted intake servers.
  "src/**/*.blackbox.test.ts",
  // Spawn Bun: the Bun runner, the real flock(2) lock and subreaper sweep,
  // and the UI asset freshness check (asks Bun for its version).
  "src/**/*.bun.test.ts",
  // The live-provider wiring (against the fake `op`; real `op` only with SECRETS_LIVE_OP=1).
  "src/**/*.live.test.ts",
]

/**
 * Files whose outcome does not depend on SECRETS_BIN (they never start the
 * server under test, or start a fixture instead). With SECRETS_BIN set they
 * would only rerun identically, so the binary pass leaves them out.
 */
const MODE_INDEPENDENT = [
  "test/e2e/harness-elicitation.test.ts",
  "test/e2e/harness-negative.test.ts",
  "test/e2e/process-probe-control.test.ts",
  "test/e2e/startup-fatal-errors.test.ts",
  "test/redteam/process/install.redteam.test.ts",
]

/**
 * Files that never open an MCP connection with the harness's client, or only
 * to a fixture of the older protocol: the same in every revision.
 */
const PROTOCOL_INDEPENDENT = [
  "test/e2e/cli.test.ts",
  "test/e2e/harness-elicitation.test.ts",
  "test/e2e/harness-negative.test.ts",
  "test/e2e/process-probe-control.test.ts",
  "test/e2e/startup-fatal-errors.test.ts",
]

/** Which client the harness takes. */
const STATELESS_ENV = { SECRETS_TEST_PROTOCOL: "2026-07-28" }

/**
 * Which revision the harness then demands of what was sent (`setup.ts`). Said
 * apart from the variable, so that a project that loses it fails.
 */
const SPEAKS_2025 = { mcpRevision: "2025-11-25" } as const
const SPEAKS_2026 = { mcpRevision: "2026-07-28" } as const

const binaryMode = (process.env.SECRETS_BIN ?? "") !== ""

const excluding = (globs: ReadonlyArray<string>) => [...configDefaults.exclude, ...globs]

/** Closes each test's servers and fails it on any leak in what they wrote (test/support/e2e/setup.ts). */
const E2E_SETUP = ["test/support/e2e/setup.ts"]

/**
 * A limit ends a test that hangs; it says nothing about speed. Many tests
 * start processes or a browser, which take seconds on a busy machine.
 */
const TIMEOUTS = { testTimeout: 30_000, hookTimeout: 30_000 }
const RED_TEAM_TIMEOUTS = { testTimeout: 60_000, hookTimeout: 60_000 }

/**
 * How many test files run at once on a developer's machine: half the cores,
 * rounded up (2 on 4 cores), where Vitest's default is all cores but one.
 * Most files start servers, commands or a browser beside their own worker,
 * and other work shares the machine; more at once ran tests into their time
 * limits. CI's machine does nothing else and keeps the default.
 * `--maxWorkers=<n>` on the command line wins.
 */
const WORKERS =
  (process.env.CI ?? "") === ""
    ? { maxWorkers: Math.max(1, Math.ceil(availableParallelism() / 2)) }
    : {}

export default defineConfig({
  test: {
    ...WORKERS,
    projects: [
      {
        test: {
          name: "unit",
          // The docs site's link rewriting (docs/src/md-links.ts) imports
          // nothing of the site's own dependencies, so it is tested here.
          include: ["src/**/*.test.ts", "test/support/**/*.test.ts", "docs/src/md-links.test.ts"],
          exclude: excluding(INTEGRATION),
          ...TIMEOUTS,
        },
      },
      {
        test: {
          name: "integration",
          include: INTEGRATION,
          ...TIMEOUTS,
        },
      },
      {
        test: {
          name: "e2e",
          include: ["test/e2e/**/*.test.ts"],
          exclude: excluding(binaryMode ? MODE_INDEPENDENT : []),
          provide: SPEAKS_2025,
          setupFiles: E2E_SETUP,
          ...TIMEOUTS,
        },
      },
      {
        test: {
          name: "e2e-2026",
          include: ["test/e2e/**/*.test.ts"],
          exclude: excluding(PROTOCOL_INDEPENDENT),
          env: STATELESS_ENV,
          provide: SPEAKS_2026,
          setupFiles: E2E_SETUP,
          ...TIMEOUTS,
        },
      },
      {
        // Masking, runner, provider and domain.
        test: {
          name: "redteam-core",
          include: ["test/redteam/core/**/*.test.ts"],
          ...RED_TEAM_TIMEOUTS,
        },
      },
      {
        // Intake, UI, CLI and the UI build.
        test: {
          name: "redteam-intake",
          include: ["test/redteam/intake/**/*.test.ts"],
          ...RED_TEAM_TIMEOUTS,
        },
      },
      {
        // src/approval and src/mcp through the real server (the hostile agent's view).
        test: {
          name: "redteam-mcp",
          include: ["test/redteam/mcp/**/*.test.ts"],
          provide: SPEAKS_2025,
          setupFiles: E2E_SETUP,
          ...RED_TEAM_TIMEOUTS,
        },
      },
      {
        test: {
          name: "redteam-mcp-2026",
          include: ["test/redteam/mcp/**/*.test.ts"],
          env: STATELESS_ENV,
          provide: SPEAKS_2026,
          setupFiles: E2E_SETUP,
          ...RED_TEAM_TIMEOUTS,
        },
      },
      {
        // Process hardening, the provider/run lock, the stdout guard,
        // shutdown, configuration, the install script and the release build.
        test: {
          name: "redteam-process",
          include: ["test/redteam/process/**/*.test.ts"],
          exclude: excluding(binaryMode ? MODE_INDEPENDENT : []),
          provide: SPEAKS_2025,
          setupFiles: E2E_SETUP,
          ...RED_TEAM_TIMEOUTS,
          // Several tests scan every process's /proc entries for canaries:
          // one file at a time, and only after every other project has
          // finished (a later group), so no other test's server or child
          // shows up in a scan.
          fileParallelism: false,
          sequence: { groupOrder: 1 },
        },
      },
      {
        // Those of them that drive the server through a client: shutdown, the
        // lock and what a command can reach go through other code in this
        // revision. Alone too, after the project above.
        test: {
          name: "redteam-process-2026",
          include: [
            "test/redteam/process/process.redteam.test.ts",
            "test/redteam/process/localstore.redteam.test.ts",
          ],
          env: STATELESS_ENV,
          provide: SPEAKS_2026,
          setupFiles: E2E_SETUP,
          ...RED_TEAM_TIMEOUTS,
          fileParallelism: false,
          sequence: { groupOrder: 2 },
        },
      },
      {
        // The release tooling: scripts/install.sh, pinned runtimes, signing.
        test: {
          name: "release",
          include: ["test/release/**/*.test.ts"],
          ...TIMEOUTS,
        },
      },
    ],
  },
})
