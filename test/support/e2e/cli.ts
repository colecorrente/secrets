/**
 * E2E helpers for the store commands (`secrets add`, `list`, `remove`, T9):
 * run them as the e2e servers run (`bun src/bin.ts`, or `$SECRETS_BIN`) in
 * a clean environment, on pipes or on a pseudo-terminal, and read the local
 * store they wrote with the real `src/provider/local/` code.
 *
 * Every test gets its own private runtime directory (`XDG_RUNTIME_DIR`), so
 * the per-user lock and the local store are the test's own, never the
 * developer's `/run/user/<uid>`.
 *
 * The pseudo-terminal is Python's `pty` (`pty-driver.py`, the same `python3`
 * the hardening probes use): it types what a test scripts, records every
 * byte written to the terminal, and reports the terminal's echo and
 * canonical-input modes while a prompt is open and after the command exits.
 */
import { spawn, spawnSync } from "node:child_process"
import { chmodSync, mkdirSync, mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { delimiter, join } from "node:path"
import { Effect, Redacted } from "effect"
import type { FieldName, SecretName, SecretRef } from "../../../src/domain/names.ts"
import { LOCAL_EXPIRY_POLICY } from "../../../src/domain/storage.ts"
import * as LocalStore from "../../../src/provider/local/LocalStore.ts"
import { scanForLeaks } from "../leak-scanner.ts"
import { resolveOne } from "../resolve.ts"
import { noTranspilerCacheEnv, REPO_ROOT, secretsCommand } from "./harness.ts"

/** argv of `secrets` (no subcommand) in the current mode. */
export const cliCommand = (): ReadonlyArray<string> => secretsCommand().slice(0, -1)

export interface CliHome {
  /** The test's private directory; `cleanup` removes it. */
  readonly dir: string
  /** `XDG_RUNTIME_DIR` (0700): the per-user lock's anchor. */
  readonly runtimeDir: string
  /** The local store inside it. */
  readonly storeDir: string
  /** A clean environment for a command: no inherited variables. */
  readonly env: (extra?: Readonly<Record<string, string>>) => Record<string, string>
  readonly cleanup: () => void
}

export const makeCliHome = (options: { readonly pathFirst?: string } = {}): CliHome => {
  const dir = mkdtempSync(join(tmpdir(), "secrets-e2e-cli-"))
  const runtimeDir = join(dir, "runtime")
  const home = join(dir, "home")
  mkdirSync(runtimeDir, { mode: 0o700 })
  chmodSync(runtimeDir, 0o700)
  mkdirSync(home)
  return {
    dir,
    runtimeDir,
    storeDir: join(runtimeDir, "secrets", "store"),
    env: (extra = {}) => ({
      PATH: [
        ...(options.pathFirst === undefined ? [] : [options.pathFirst]),
        "/usr/bin",
        "/bin",
      ].join(delimiter),
      HOME: home,
      TMPDIR: dir,
      LANG: "C.UTF-8",
      TERM: "xterm",
      XDG_RUNTIME_DIR: runtimeDir,
      ...noTranspilerCacheEnv(),
      ...extra,
    }),
    cleanup: () => rmSync(dir, { recursive: true, force: true }),
  }
}

export interface CliRun {
  readonly status: number | null
  readonly signal: string | number | null
  readonly stdout: string
  readonly stderr: string
}

/** Run `secrets <args>` on pipes (stdin from `input`, default empty). */
export const runCli = (
  args: ReadonlyArray<string>,
  env: Record<string, string>,
  input = "",
): CliRun => {
  const [cmd, ...rest] = cliCommand()
  const r = spawnSync(cmd as string, [...rest, ...args], {
    encoding: "utf8",
    input,
    env,
    cwd: REPO_ROOT,
    timeout: 30_000,
  })
  return { status: r.status, signal: r.signal, stdout: r.stdout, stderr: r.stderr }
}

/**
 * `runCli` without blocking: also says when the command ended (epoch ms), and
 * calls `onStderr` with everything on stderr so far, each time more arrives.
 */
export const runCliAsync = (
  args: ReadonlyArray<string>,
  env: Record<string, string>,
  onStderr: (stderr: string) => void = () => {},
): Promise<CliRun & { readonly endedAt: number }> => {
  const [cmd, ...rest] = cliCommand()
  return new Promise((resolve) => {
    const child = spawn(cmd as string, [...rest, ...args], { env, cwd: REPO_ROOT })
    let stdout = ""
    let stderr = ""
    child.stdout.on("data", (d: Buffer) => (stdout += d.toString()))
    child.stderr.on("data", (d: Buffer) => {
      stderr += d.toString()
      onStderr(stderr)
    })
    child.stdin.end()
    const kill = setTimeout(() => child.kill("SIGKILL"), 30_000)
    child.on("close", (status, signal) => {
      clearTimeout(kill)
      resolve({ status, signal, stdout, stderr, endedAt: Date.now() })
    })
  })
}

export type PtyStep =
  | { readonly expect: string; readonly timeout?: number; readonly stream?: "stderr" }
  | { readonly send: string }
  | { readonly signal: string }
  | { readonly probe: true }
  | { readonly untilNoEcho: number }
  | { readonly sleep: number }
  | { readonly touch: string }

export interface PtyRun {
  /** Every byte written to the terminal (or the stdout pipe). */
  readonly output: Buffer
  readonly stderr: Buffer
  readonly status: number | null
  readonly signal: number | null
  /** Index of an `expect` step that timed out, or null. */
  readonly failedStep: number | null
  /** The terminal's modes after the command exited. */
  readonly echo: boolean
  readonly icanon: boolean
  /** The modes at each `probe` step. */
  readonly probes: ReadonlyArray<{ readonly echo: boolean; readonly icanon: boolean }>
  /**
   * With the `pending` option: the input still queued on the terminal after
   * the command exited, which the user's shell would read next. Else empty.
   */
  readonly pending: Buffer
  /** `output` as text. */
  readonly text: string
}

/** Run `secrets <args>` on a pseudo-terminal, typing as `steps` say. */
export const runPty = (
  args: ReadonlyArray<string>,
  env: Record<string, string>,
  steps: ReadonlyArray<PtyStep>,
  options: {
    readonly stdin?: "pty" | "pipe"
    readonly stdout?: "pty" | "pipe"
    readonly input?: string
    /** Seconds to wait after the command exits before reading `pending`. */
    readonly pending?: number
  } = {},
): PtyRun => {
  const spec = {
    argv: [...cliCommand(), ...args],
    env,
    cwd: REPO_ROOT,
    steps,
    timeout: 40,
    stdin: options.stdin ?? "pty",
    stdout: options.stdout ?? "pty",
    input: options.input ?? "",
    ...(options.pending === undefined ? {} : { pending: options.pending }),
  }
  const r = spawnSync(
    "python3",
    ["-I", join(REPO_ROOT, "test", "support", "e2e", "pty-driver.py"), JSON.stringify(spec)],
    { encoding: "utf8", timeout: 60_000 },
  )
  if (r.status !== 0) throw new Error(`pty-driver failed (${r.status}): ${r.stderr}`)
  const j = JSON.parse(r.stdout) as {
    output: string
    stderr: string
    status: number | null
    signal: number | null
    failed_step: number | null
    echo: boolean
    icanon: boolean
    probes: Array<{ echo: boolean; icanon: boolean }>
    pending: string
  }
  const output = Buffer.from(j.output, "base64")
  return {
    output,
    stderr: Buffer.from(j.stderr, "base64"),
    status: j.status,
    signal: j.signal,
    failedStep: j.failed_step,
    echo: j.echo,
    icanon: j.icanon,
    probes: j.probes,
    pending: Buffer.from(j.pending, "base64"),
    text: output.toString("utf8"),
  }
}

/** Every canary finding in these bytes, as `where: form` strings (empty when clean). */
export const leaksIn = (where: string, ...chunks: ReadonlyArray<Buffer | string>) =>
  chunks.flatMap((c) => scanForLeaks(c).map((f) => `${where}: ${f.form}`))

const uid = () => {
  const id = process.getuid?.()
  if (id === undefined) throw new Error("e2e cli: no uid on this platform")
  return id
}

/** The local store at `dir`, opened with the real code (`LocalStore.make`). */
const store = (dir: string) => LocalStore.make({ dir, uid: uid(), ttl: LOCAL_EXPIRY_POLICY })

/** What `list` of the local store at `dir` returns (metadata only). */
export const listStore = (dir: string) =>
  Effect.runPromise(Effect.flatMap(store(dir), (s) => s.list))

/** One field's value from the local store at `dir`, through `resolve` with the listed revision. */
export const readStored = (dir: string, name: string, field = "value") =>
  Effect.runPromise(
    Effect.gen(function* () {
      const s = yield* store(dir)
      const entry = (yield* s.list).find((m) => m.name === name)
      const resolved = yield* resolveOne(
        s,
        { name: name as SecretName, field: field as FieldName } as SecretRef,
        { link: null, revision: entry?.revision ?? null },
      )
      return Redacted.value(resolved.value)
    }),
  )
