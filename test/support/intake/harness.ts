/**
 * Starts `launcher.ts` under Node or Bun and gives the black-box suite a
 * small control handle. Everything the launcher writes to stderr is recorded
 * for the leak scan.
 */
import { type ChildProcessWithoutNullStreams, spawn } from "node:child_process"
import { dirname, join } from "node:path"
import { createInterface } from "node:readline"
import { fileURLToPath } from "node:url"
import { bunExecutable } from "../bun.ts"
import type { SinkMode, StoredDigest } from "./fakes.ts"
import {
  challenge,
  expectedProof,
  type ProofOutcome,
  type ProofPurpose,
  outcomeText,
} from "./proof.ts"

export { challenge }

export type Runtime = "node" | "bun"

/**
 * One JSON line for the launcher's protocol. U+2028 and U+2029 are escaped:
 * JSON allows them raw, but readline ends a line at them.
 */
const jsonLine = (value: unknown): string =>
  JSON.stringify(value).replaceAll("\u2028", "\\u2028").replaceAll("\u2029", "\\u2029")

const LAUNCHER = join(dirname(fileURLToPath(import.meta.url)), "launcher.ts")
const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..")

export interface SessionSpec {
  readonly name: string
  /**
   * The agent sends the names only. `sensitive` is what the simulated user
   * chooses in the form ("Secret" ticked or not); `submitBody` sends it with
   * each value. Default: secret.
   */
  readonly fields: ReadonlyArray<{ readonly name: string; readonly sensitive?: boolean }>
  readonly reason?: string
  readonly overwrite?: boolean
  /** I6: the store holding the secret an overwrite replaces. */
  readonly provider?: string
  readonly ttlMs?: number
  /** L1: the client can show the link approval (the session offers linking if the sink does). */
  readonly link?: boolean
}

export interface CreatedSession {
  readonly session: number
  readonly url: string
  readonly token: string
  readonly port: number
  /** `/s/<token>` */
  readonly path: string
  /** The page key the real page would embed (base64url), to verify proofs (I10). */
  readonly pageKey: string
  /** The simulated user's "Secret" choice per field (from the spec). */
  readonly choices: Readonly<Record<string, boolean>>
  /** I11: the session's storage offer, as the page receives it. */
  readonly storage: OfferedStorage
}

/** I11: a session's storage offer as the server sends it to the page. */
export interface OfferedStorage {
  readonly providers: ReadonlyArray<{
    readonly id: string
    readonly label: string
    readonly location?: string
    readonly expiry?: { readonly defaultSeconds: number }
    readonly links: boolean
  }>
  readonly defaultProvider: string
}

/** Send no `storage` key at all (`submitBody`'s fourth argument). */
export const NO_STORAGE: unique symbol = Symbol("no storage")

/**
 * I11: what the real form sends when the user keeps the preselection: the
 * default store, with its default lifetime when it expires.
 */
export const defaultChoice = (offer: OfferedStorage): Record<string, unknown> => {
  const store = offer.providers.find((p) => p.id === offer.defaultProvider)
  return store?.expiry === undefined
    ? { provider: offer.defaultProvider }
    : { provider: offer.defaultProvider, ttlSeconds: store.expiry.defaultSeconds }
}

/**
 * A submit body. A string value becomes `{ value, sensitive: <user's choice> }`;
 * anything else is sent as given (to test malformed entries, or a link as
 * `{ reference }`). `storage` defaults to what the form sends when the user
 * keeps the preselected store and lifetime (I11); pass a value to send that
 * instead, or `NO_STORAGE` to leave the key out.
 */
export const submitBody = (
  s: Pick<CreatedSession, "choices" | "storage">,
  fields: Record<string, unknown>,
  withChallenge: string = challenge(),
  storage: unknown = defaultChoice(s.storage),
): string =>
  JSON.stringify({
    challenge: withChallenge,
    fields: Object.fromEntries(
      Object.entries(fields).map(([name, value]) => [
        name,
        typeof value === "string" ? { value, sensitive: s.choices[name] ?? true } : value,
      ]),
    ),
    ...(storage === NO_STORAGE ? {} : { storage }),
  })

/**
 * Whether `proof` is the server's proof for this purpose, challenge and
 * result (I10), checked with the independent oracle in `./proof.ts`, not the
 * server's own `prove`.
 */
export const verifyProof = (
  s: Pick<CreatedSession, "pageKey">,
  purpose: ProofPurpose,
  withChallenge: string,
  result: ProofOutcome,
  proof: unknown,
): boolean =>
  typeof proof === "string" &&
  proof === expectedProof(s.pageKey, purpose, withChallenge, outcomeText(result))

export type ServerStatus =
  | { readonly running: false }
  | { readonly running: true; readonly port: number; readonly until: number }

export interface IntakeTarget {
  readonly runtime: Runtime
  create(spec: SessionSpec): Promise<CreatedSession>
  outcome(session: number): Promise<string>
  cancel(session: number): Promise<void>
  /** L1: settle a confirming session's link approval; resolves to its outcome. */
  settle(session: number, approved: boolean): Promise<string>
  status(): Promise<ServerStatus>
  pending(): Promise<number>
  sink(options: {
    mode?: SinkMode
    existing?: ReadonlyArray<string>
    linking?: boolean
    /** I11: the enabled stores and the preselected one. */
    stores?: ReadonlyArray<string>
    defaultProvider?: string
  }): Promise<void>
  stored(): Promise<{ stored: ReadonlyArray<StoredDigest>; calls: number }>
  /** Everything written to stderr so far. */
  stderr(): Buffer
  close(): Promise<void>
}

/**
 * Starts the launcher. `page: "real"` serves the real page (`renderLocalPage`)
 * instead of the minimal test page, for real-browser tests.
 */
export const startTarget = async (
  runtime: Runtime,
  options: { readonly page?: "test" | "real" } = {},
): Promise<IntakeTarget> => {
  const command = runtime === "bun" ? bunExecutable() : process.execPath
  const child: ChildProcessWithoutNullStreams = spawn(command, [LAUNCHER], {
    cwd: REPO_ROOT,
    stdio: ["pipe", "pipe", "pipe"],
    env: {
      PATH: process.env.PATH ?? "",
      HOME: process.env.HOME ?? "",
      ...(options.page === "real" ? { INTAKE_LAUNCHER_PAGE: "real" } : {}),
    },
  })
  const stderr: Array<Buffer> = []
  child.stderr.on("data", (d: Buffer) => stderr.push(d))
  const waiting = new Map<number, (reply: Record<string, unknown>) => void>()
  let nextId = 1
  let ready: (() => void) | undefined
  const readyPromise = new Promise<void>((resolve, reject) => {
    ready = resolve
    child.on("exit", (code) => reject(new Error(`launcher exited early (${code})`)))
    setTimeout(() => reject(new Error("launcher did not start")), 15_000)
  })
  createInterface({ input: child.stdout }).on("line", (line) => {
    const reply = JSON.parse(line) as Record<string, unknown> & { id: number }
    if (reply.id === 0) return ready?.()
    waiting.get(reply.id)?.(reply)
    waiting.delete(reply.id)
  })
  await readyPromise

  const call = (op: string, args: Record<string, unknown> = {}) =>
    new Promise<Record<string, unknown>>((resolve, reject) => {
      const id = nextId++
      waiting.set(id, (reply) =>
        reply.ok === true ? resolve(reply) : reject(new Error(`launcher ${op}: ${reply.error}`)),
      )
      child.stdin.write(`${jsonLine({ id, op, ...args })}\n`)
    })

  return {
    runtime,
    create: async (spec) => {
      const reply = await call("create", {
        reason: "test",
        ...spec,
        fields: spec.fields.map((f) => f.name),
      })
      const url = new URL(reply.url as string)
      return {
        session: reply.session as number,
        url: reply.url as string,
        token: reply.token as string,
        port: Number(url.port),
        path: url.pathname,
        pageKey: reply.pageKey as string,
        choices: Object.fromEntries(spec.fields.map((f) => [f.name, f.sensitive ?? true])),
        storage: reply.storage as OfferedStorage,
      }
    },
    outcome: async (session) => (await call("outcome", { session })).outcome as string,
    cancel: async (session) => {
      await call("cancel", { session })
    },
    settle: async (session, approved) =>
      (await call("settle", { session, approved })).outcome as string,
    status: async () => {
      const { id: _id, ok: _ok, ...status } = await call("status")
      return status as unknown as ServerStatus
    },
    pending: async () => (await call("pending")).count as number,
    sink: async (sinkOptions) => {
      await call("sink", sinkOptions)
    },
    stored: async () => {
      const reply = await call("stored")
      return { stored: reply.stored as ReadonlyArray<StoredDigest>, calls: reply.calls as number }
    },
    stderr: () => Buffer.concat(stderr),
    close: () =>
      new Promise<void>((resolve) => {
        if (child.exitCode !== null) return resolve()
        const timer = setTimeout(() => child.kill("SIGKILL"), 5000)
        child.on("exit", () => {
          clearTimeout(timer)
          resolve()
        })
        child.stdin.end()
      }),
  }
}
