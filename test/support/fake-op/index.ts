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
export const OP_RECORDER_MAIN = join(dirname(fileURLToPath(import.meta.url)), "recorder.ts")

/**
 * Where Node keeps the fake compiled, types stripped, between calls. Loading
 * its type stripper takes longer than all the rest of a call, and a test makes
 * dozens.
 */
const COMPILE_CACHE = fileURLToPath(
  new URL("../../../node_modules/.cache/fake-op", import.meta.url),
)

/**
 * S8: `op` invocations that cannot return a secret value (an allowlist; the
 * provider always puts the command path first). `item get`, `item create`,
 * `item edit` (JSON output includes values) and `read` are not on it.
 */
export const isMetadataOnlyOpCall = (argv: ReadonlyArray<string>): boolean => {
  const [a, b] = argv
  if (a === "--version" || a === "whoami") return true
  if (a === "item" && (b === "list" || b === "ls")) return true
  if (a === "vault" && (b === "list" || b === "ls")) return true
  return false
}

/** The value of the one `--vault` in an `op` argv (P1 assertions); undefined if none or several. */
export const vaultOf = (argv: ReadonlyArray<string>): string | undefined => {
  const values: Array<string> = []
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i] as string
    if (a === "--") break
    if (a === "--vault") values.push(argv[i + 1] ?? "")
    else if (a.startsWith("--vault=")) values.push(a.slice("--vault=".length))
  }
  return values.length === 1 ? values[0] : undefined
}

/**
 * How the fake fails. Each applies to every command except `--version`.
 *  - no-account, not-signed-in, app-unreachable, not-approved, bad-token: fail as the
 *                   real CLI does without an account, without a session, without its
 *                   desktop app, when the user dismisses the app's prompt, and with a
 *                   service account token it cannot read
 *  - stderr-leak:   print every stored value on stderr, then fail (tests S6 sanitizing)
 *  - malformed-json: exit 0 with truncated JSON that contains stored values
 *  - wrong-shape:   exit 0 with valid JSON of the wrong shape that contains stored values
 *                   (a schema decode error would quote it)
 *  - crash:         exit 2 with no output
 *  - killed:        do as told, then end by SIGKILL without a word
 */
export type FailMode =
  | "no-account"
  | "not-signed-in"
  | "app-unreachable"
  | "not-approved"
  | "bad-token"
  | "stderr-leak"
  | "malformed-json"
  | "wrong-shape"
  | "crash"
  | "killed"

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
  /** Fail every command, or only those starting with `on` (e.g. "item get"). */
  readonly setFailMode: (mode: FailMode | undefined, on?: string) => void
  /** Every invocation so far, oldest first. */
  readonly log: () => ReadonlyArray<LogRecord>
  readonly cleanup: () => void
}

const shellQuote = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`

export interface OpRecorder {
  readonly dir: string
  /** Absolute path of the recording `op` shim. */
  readonly opPath: string
  readonly log: () => ReadonlyArray<LogRecord>
  readonly cleanup: () => void
}

const readLog = (logPath: string): ReadonlyArray<LogRecord> =>
  readFileSync(logPath, "utf8")
    .split("\n")
    .filter((l) => l !== "")
    .map((l) => JSON.parse(l) as LogRecord)

/**
 * Wrap a real `op` so every invocation's argv is logged (for the live
 * contract run). The log has the fake's `LogRecord` shape with `stdin: null`.
 */
export const setupOpRecorder = (realOp: string): OpRecorder => {
  const dir = mkdtempSync(join(tmpdir(), "secrets-op-recorder-"))
  const logPath = join(dir, "op-log.jsonl")
  const opPath = join(dir, "op")
  writeFileSync(logPath, "")
  writeFileSync(
    opPath,
    [
      "#!/bin/sh",
      `OP_RECORDER_TARGET=${shellQuote(realOp)} FAKE_OP_LOG=${shellQuote(logPath)}`,
      "export OP_RECORDER_TARGET FAKE_OP_LOG",
      `exec ${shellQuote(process.execPath)} --no-warnings ${shellQuote(OP_RECORDER_MAIN)} "$@"`,
      "",
    ].join("\n"),
  )
  chmodSync(opPath, 0o755)
  return {
    dir,
    opPath,
    log: () => readLog(logPath),
    cleanup: () => rmSync(dir, { recursive: true, force: true }),
  }
}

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

  const writeShim = (failMode: FailMode | undefined, on?: string) => {
    writeFileSync(
      opPath,
      [
        "#!/bin/sh",
        `: "\${FAKE_OP_STATE:=${statePath}}"`,
        `: "\${FAKE_OP_LOG:=${logPath}}"`,
        failMode === undefined ? "" : `: "\${FAKE_OP_FAIL:=${failMode}}"`,
        on === undefined ? "" : `: "\${FAKE_OP_FAIL_ON:=${on}}"`,
        `NODE_COMPILE_CACHE=${shellQuote(COMPILE_CACHE)}`,
        "export FAKE_OP_STATE FAKE_OP_LOG FAKE_OP_FAIL FAKE_OP_FAIL_ON NODE_COMPILE_CACHE",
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
    setFailMode: (mode, on) => {
      if (on !== undefined && !/^[a-z]+( [a-z]+)*$/.test(on)) throw new Error("bad fail-on command")
      writeShim(mode, on)
    },
    log: () => readLog(logPath),
    cleanup: () => rmSync(dir, { recursive: true, force: true }),
  }
}
