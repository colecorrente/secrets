/**
 * Test-side helpers for the fake `op`: build a temp dir with an `op` shim,
 * a state file and a log file, seed state, and read the invocation log.
 */
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import { fileURLToPath } from "node:url"
import type { LogRecord } from "./cli.ts"
import { buildState, type FakeOpState, readState, type SeedState, writeState } from "./state.ts"

export type { LogRecord } from "./cli.ts"
export * from "./state.ts"

export const FAKE_OP_MAIN = join(dirname(fileURLToPath(import.meta.url)), "main.ts")

export type FailMode = "not-signed-in" | "stderr-leak" | "malformed-json" | "crash"

export interface FakeOp {
  /** Temp dir holding everything below; removed by `cleanup()`. */
  readonly dir: string
  /** Directory to put first on PATH. Contains only `op`. */
  readonly binDir: string
  /** Absolute path of the `op` shim. */
  readonly opPath: string
  readonly statePath: string
  readonly logPath: string
  /** FAKE_OP_* variables for a child process environment. */
  readonly env: Readonly<Record<string, string>>
  readonly state: () => FakeOpState
  readonly seed: (seed: SeedState) => FakeOpState
  readonly setFailMode: (mode: FailMode | undefined) => void
  /** Every invocation so far, oldest first. */
  readonly log: () => ReadonlyArray<LogRecord>
  readonly cleanup: () => void
}

const shellQuote = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`

/**
 * Create a fake `op` environment.
 *
 * The shim bakes in absolute paths to `node` (the one running the tests) and
 * to the state/log files, so it works from any PATH and any cwd, including
 * when the compiled binary spawns it. Explicit FAKE_OP_* variables in the
 * environment still override the baked defaults.
 */
export const setupFakeOp = (
  seed: SeedState = { vaults: { Agents: [] } },
  parent?: string,
): FakeOp => {
  const dir = mkdtempSync(join(parent ?? tmpdir(), "secrets-fake-op-"))
  const binDir = join(dir, "bin")
  mkdirSync(binDir)
  const statePath = join(dir, "op-state.json")
  const logPath = join(dir, "op-log.jsonl")
  const opPath = join(binDir, "op")

  writeState(statePath, buildState(seed))
  writeFileSync(logPath, "")

  const writeShim = (failMode: FailMode | undefined) => {
    writeFileSync(
      opPath,
      [
        "#!/bin/sh",
        `: "\${FAKE_OP_STATE:=${statePath}}"`,
        `: "\${FAKE_OP_LOG:=${logPath}}"`,
        failMode === undefined ? "" : `: "\${FAKE_OP_FAIL:=${failMode}}"`,
        "export FAKE_OP_STATE FAKE_OP_LOG FAKE_OP_FAIL",
        `exec ${shellQuote(process.execPath)} --no-warnings ${shellQuote(FAKE_OP_MAIN)} "$@"`,
        "",
      ].join("\n"),
    )
    chmodSync(opPath, 0o755)
  }
  writeShim(undefined)

  return {
    dir,
    binDir,
    opPath,
    statePath,
    logPath,
    env: { FAKE_OP_STATE: statePath, FAKE_OP_LOG: logPath },
    state: () => readState(statePath),
    seed: (s) => {
      const state = buildState(s)
      writeState(statePath, state)
      return state
    },
    setFailMode: (mode) => {
      writeShim(mode)
    },
    log: () =>
      readFileSync(logPath, "utf8")
        .split("\n")
        .filter((l) => l !== "")
        .map((l) => JSON.parse(l) as LogRecord),
    cleanup: () => rmSync(dir, { recursive: true, force: true }),
  }
}
