/**
 * Argument parsing, output and failure helpers shared by fake `op` commands.
 *
 * Parsing follows the real CLI (cobra): flags may appear anywhere after the
 * command path, as `--flag value` or `--flag=value`; `--` ends flag parsing;
 * unknown flags are an error. Being strict here is deliberate: a provider bug
 * that passes a wrong flag should fail in tests the way it would against `op`.
 */
import { appendFileSync, fstatSync, readFileSync } from "node:fs"
import type { FakeOpState } from "./state.ts"
import { readState, writeState } from "./state.ts"

export interface FlagSpec {
  /** Flags that take a value. */
  readonly values?: ReadonlyArray<string>
  /** Flags that are booleans (optionally `--flag=true|false`). */
  readonly booleans?: ReadonlyArray<string>
}

/** Global flags accepted by every `op` command. */
export const GLOBAL_FLAGS: Required<FlagSpec> = {
  values: ["account", "cache", "config", "encoding", "format", "session"],
  booleans: ["debug", "iso-timestamps", "no-color", "help"],
}

export interface Parsed {
  readonly positionals: ReadonlyArray<string>
  readonly flags: ReadonlyMap<string, string | true>
}

export class OpError extends Error {
  readonly exitCode: number
  constructor(message: string, exitCode = 1) {
    super(message)
    this.exitCode = exitCode
  }
}

export const parseArgs = (args: ReadonlyArray<string>, spec: FlagSpec): Parsed => {
  const values = new Set([...GLOBAL_FLAGS.values, ...(spec.values ?? [])])
  const booleans = new Set([...GLOBAL_FLAGS.booleans, ...(spec.booleans ?? [])])
  const positionals: Array<string> = []
  const flags = new Map<string, string | true>()
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string
    if (arg === "--") {
      positionals.push(...args.slice(i + 1))
      break
    }
    if (arg.startsWith("--")) {
      const eq = arg.indexOf("=")
      const name = eq === -1 ? arg.slice(2) : arg.slice(2, eq)
      if (values.has(name)) {
        if (eq !== -1) flags.set(name, arg.slice(eq + 1))
        else {
          const next = args[i + 1]
          if (next === undefined) throw new OpError(`flag needs an argument: --${name}`)
          flags.set(name, next)
          i++
        }
      } else if (booleans.has(name)) {
        flags.set(name, eq === -1 ? true : arg.slice(eq + 1))
      } else {
        throw new OpError(`unknown flag: --${name}`)
      }
    } else if (arg.startsWith("-") && arg !== "-") {
      throw new OpError(`unknown shorthand flag: '${arg.slice(1, 2)}' in ${arg}`)
    } else {
      positionals.push(arg)
    }
  }
  return { positionals, flags }
}

export const flagValue = (p: Parsed, name: string): string | undefined => {
  const v = p.flags.get(name)
  return typeof v === "string" ? v : undefined
}

export const flagBool = (p: Parsed, name: string): boolean => {
  const v = p.flags.get(name)
  return v === true || v === "true"
}

export const isJson = (p: Parsed): boolean =>
  (flagValue(p, "format") ?? process.env.OP_FORMAT ?? "human") === "json"

// ---------------------------------------------------------------------------
// Context handed to each command
// ---------------------------------------------------------------------------

export interface Context {
  readonly argv: ReadonlyArray<string>
  readonly failMode: string | undefined
  readonly state: () => FakeOpState
  readonly save: (next: FakeOpState) => void
  /**
   * All of stdin, for a command that takes a template there. Like `op`, only a
   * pipe counts: from a socket (what Node and Bun give a child for "pipe"), a
   * file or a terminal nothing is read, and the answer is undefined.
   */
  readonly readStdin: () => string | undefined
  readonly out: (text: string) => void
  readonly err: (text: string) => void
}

export const makeContext = (
  argv: ReadonlyArray<string>,
): Context & { stdinRead: () => string | null } => {
  const statePath = process.env.FAKE_OP_STATE
  let stdin: string | null = null
  return {
    argv,
    failMode: process.env.FAKE_OP_FAIL || undefined,
    state: () => {
      if (statePath === undefined)
        throw new OpError("FAKE_OP_STATE is not set (fake op misconfigured)", 99)
      return readState(statePath)
    },
    save: (next) => {
      if (statePath === undefined)
        throw new OpError("FAKE_OP_STATE is not set (fake op misconfigured)", 99)
      writeState(statePath, next)
    },
    readStdin: () => {
      // Not `process.stdin`: that opens the descriptor without blocking, and a
      // read before the first byte is there then fails with EAGAIN.
      if (stdin === null && fstatSync(0).isFIFO()) stdin = readFileSync(0, "utf8")
      return stdin === null || stdin.trim() === "" ? undefined : stdin
    },
    stdinRead: () => stdin,
    out: (text) => process.stdout.write(text),
    err: (text) => process.stderr.write(text),
  }
}

/** One JSONL record per invocation at `FAKE_OP_LOG`. */
export interface LogRecord {
  readonly argv: ReadonlyArray<string>
  /** Everything read from stdin, or null if the command did not read stdin. */
  readonly stdin: string | null
  /** Names (never values) of OP_* variables in the fake's environment. */
  readonly opEnv: ReadonlyArray<string>
  readonly exitCode: number
}

export const appendLog = (record: LogRecord): void => {
  const path = process.env.FAKE_OP_LOG
  if (path !== undefined && path !== "") appendFileSync(path, `${JSON.stringify(record)}\n`)
}

const pad = (n: number) => String(n).padStart(2, "0")

/** `[ERROR] 2006/01/02 15:04:05 message`, as the real CLI prints errors. */
export const formatError = (message: string): string => {
  const d = new Date()
  const ts = `${d.getFullYear()}/${pad(d.getMonth() + 1)}/${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
  return `[ERROR] ${ts} ${message}\n`
}

export const json = (value: unknown): string => `${JSON.stringify(value, null, 2)}\n`
