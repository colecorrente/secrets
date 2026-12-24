/**
 * An MCP stdio client transport that spawns the server itself and records
 * every raw byte it writes to stdout and stderr, before any parsing.
 *
 * The official SDK's StdioClientTransport parses stdout as it arrives, so a
 * byte that fails to parse (or is written between frames) would never be
 * seen by a scan of parsed messages. Recording here closes that gap.
 */
import { type ChildProcess, spawn } from "node:child_process"
import { ReadBuffer } from "@modelcontextprotocol/sdk/shared/stdio.js"
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js"
import { type JSONRPCMessage, JSONRPCMessageSchema } from "@modelcontextprotocol/sdk/types.js"

export interface TranscriptChunk {
  readonly stream: "stdout" | "stderr" | "stdin"
  readonly bytes: Buffer
}

/** The arguments of `secret_submit`. Written out, not imported. */
const APP_ARGUMENTS: ReadonlySet<string> = new Set(["token", "sealed", "cancel"])

export class Transcript {
  readonly chunks: Array<TranscriptChunk> = []
  /** What the official client sent, in order, without the frames a test wrote by hand. */
  readonly sent: Array<Record<string, unknown>> = []

  record(stream: TranscriptChunk["stream"], bytes: Buffer): void {
    this.chunks.push({ stream, bytes: Buffer.from(bytes) })
  }

  /** Every byte the server wrote to the given stream. */
  bytes(stream: "stdout" | "stderr" | "stdin"): Buffer {
    return Buffer.concat(this.chunks.filter((c) => c.stream === stream).map((c) => c.bytes))
  }

  stdout(): string {
    return this.bytes("stdout").toString("utf8")
  }

  stderr(): string {
    return this.bytes("stderr").toString("utf8")
  }

  /**
   * Problems with stdout as an MCP stdio stream: every byte must belong to a
   * newline-terminated line holding exactly one valid JSON-RPC message.
   */
  frameProblems(): ReadonlyArray<string> {
    const text = this.stdout()
    if (text === "") return []
    const problems: Array<string> = []
    const lines = text.split("\n")
    const last = lines.pop()
    if (last !== "") problems.push(`stdout ends with an unterminated line (${last?.length} bytes)`)
    lines.forEach((line, i) => {
      let parsed: unknown
      try {
        parsed = JSON.parse(line)
      } catch {
        problems.push(`stdout line ${i + 1} is not JSON (${line.length} bytes)`)
        return
      }
      if (
        !JSONRPCMessageSchema.safeParse(parsed).success &&
        !isNullIdError(parsed) &&
        !this.isEchoOfInvalidId(parsed)
      ) {
        problems.push(`stdout line ${i + 1} is not a JSON-RPC message`)
      }
    })
    return problems
  }

  /**
   * An error for a request whose own id is an object or an array, which some
   * of Effect's errors carry back as it was (docs/effect-notes.md). Only for an
   * id that was sent: nothing of the server's gets out this way.
   */
  private isEchoOfInvalidId(u: unknown): boolean {
    const m = u as { id?: unknown }
    if (typeof m.id !== "object" || m.id === null || !isNullIdError({ ...m, id: null }))
      return false
    const id = JSON.stringify(m.id)
    return this.stdinLines().some((frame) => JSON.stringify(frame.id) === id)
  }

  private stdinLines(): ReadonlyArray<Record<string, unknown>> {
    return parsedLines(this.bytes("stdin").toString("utf8"))
  }

  /**
   * The parameters of every question the server asked the user, whoever got
   * it: its own `elicitation/create` requests, and the `inputRequests` a call
   * ended with (MCP 2026-07-28).
   */
  elicitations(): ReadonlyArray<Record<string, unknown>> {
    const inResults = this.questions().flatMap((result) =>
      Object.values((result.inputRequests ?? {}) as Record<string, Record<string, unknown>>),
    )
    return [...this.jsonLines().filter((f) => f.method === "elicitation/create"), ...inResults].map(
      (request) => (request.params ?? {}) as Record<string, unknown>,
    )
  }

  /**
   * Every line the client sent that names `secret_submit`, as it was sent:
   * what a client that logs its tool calls would have (I12). A line need not
   * be valid JSON.
   */
  submitFrames(): ReadonlyArray<string> {
    return this.bytes("stdin")
      .toString("utf8")
      .split("\n")
      .filter((line) => line.includes("secret_submit"))
  }

  /**
   * How many of `submitFrames()` have an argument that no App sends: anything
   * but the token, what is sealed, and a cancel (I12). The server refuses such
   * a submit, so a test that sends one by mistake proves nothing.
   */
  plainSubmitCount(): number {
    return this.submitFrames().filter((line) => {
      try {
        const frame = JSON.parse(line) as { params?: { arguments?: object } }
        return Object.keys(frame.params?.arguments ?? {}).some((key) => !APP_ARGUMENTS.has(key))
      } catch {
        return false
      }
    }).length
  }

  /**
   * MCP 2026-07-28: every question the server ended a call with, as its
   * result has it (`inputRequests`, `requestState`), in order.
   */
  questions(): ReadonlyArray<Record<string, unknown>> {
    return this.jsonLines().flatMap((frame) => {
      const result = frame.result as Record<string, unknown> | undefined
      return result?.resultType === "input_required" ? [result] : []
    })
  }

  /** All stdout frames, parsed (only valid once `frameProblems()` is empty). */
  frames(): ReadonlyArray<JSONRPCMessage> {
    return this.stdout()
      .split("\n")
      .filter((l) => l !== "")
      .map((l) => JSON.parse(l) as JSONRPCMessage)
  }

  /**
   * Every stdout line that parses as JSON, in order; lines that do not are
   * skipped. Usable while a test is still running and whatever
   * `frameProblems()` says (the after-test check reports those).
   */
  jsonLines(): ReadonlyArray<Record<string, unknown>> {
    return parsedLines(this.stdout())
  }
}

/** The lines of `text` that hold a JSON object. */
const parsedLines = (text: string): ReadonlyArray<Record<string, unknown>> =>
  text
    .split("\n")
    .filter((l) => l.trim() !== "")
    .flatMap((l) => {
      try {
        const parsed: unknown = JSON.parse(l)
        return typeof parsed === "object" && parsed !== null
          ? [parsed as Record<string, unknown>]
          : []
      } catch {
        return []
      }
    })

/**
 * JSON-RPC 2.0 (section 5) answers a request it could not parse with an error
 * whose `id` is `null`. The MCP SDK's schema has no such message, but it is a
 * valid JSON-RPC frame, not noise (e2e tests that send broken frames get it).
 */
const isNullIdError = (u: unknown): boolean => {
  if (typeof u !== "object" || u === null) return false
  const m = u as { jsonrpc?: unknown; id?: unknown; error?: { code?: unknown; message?: unknown } }
  return (
    m.jsonrpc === "2.0" &&
    m.id === null &&
    Object.keys(m).length === 3 &&
    typeof m.error?.code === "number" &&
    typeof m.error.message === "string"
  )
}

export interface SpawnSpec {
  readonly command: string
  readonly args: ReadonlyArray<string>
  readonly env: Readonly<Record<string, string>>
  readonly cwd: string
}

export class RecordingStdioTransport implements Transport {
  onclose?: () => void
  onerror?: (error: Error) => void
  onmessage?: (message: JSONRPCMessage) => void

  readonly transcript = new Transcript()
  private child: ChildProcess | undefined
  private readonly readBuffer = new ReadBuffer()
  private exited: Promise<{ code: number | null; signal: NodeJS.Signals | null }> | undefined
  exitStatus: { code: number | null; signal: NodeJS.Signals | null } | undefined

  private readonly spec: SpawnSpec

  constructor(spec: SpawnSpec) {
    this.spec = spec
  }

  start(): Promise<void> {
    return new Promise((resolve, reject) => {
      const child = spawn(this.spec.command, [...this.spec.args], {
        env: { ...this.spec.env },
        cwd: this.spec.cwd,
        stdio: ["pipe", "pipe", "pipe"],
      })
      this.child = child
      this.exited = new Promise((done) => {
        child.on("close", (code, signal) => {
          this.exitStatus = { code, signal }
          done({ code, signal })
          this.onclose?.()
        })
      })
      child.on("error", (error) => {
        reject(error)
        this.onerror?.(error)
      })
      child.on("spawn", () => resolve())
      child.stdout?.on("data", (chunk: Buffer) => {
        this.transcript.record("stdout", chunk)
        this.readBuffer.append(chunk)
        for (;;) {
          let message: JSONRPCMessage | null
          try {
            message = this.readBuffer.readMessage()
          } catch (error) {
            this.onerror?.(error as Error)
            continue
          }
          if (message === null) break
          this.onmessage?.(message)
        }
      })
      child.stderr?.on("data", (chunk: Buffer) => this.transcript.record("stderr", chunk))
      child.stdin?.on("error", (error) => this.onerror?.(error))
    })
  }

  private readonly replacements = new Map<string | number, unknown>()
  private readonly answers = new Map<string, unknown>()

  /**
   * Send `result` instead of whatever the client answers to request `id`
   * (once). Lets tests act as a client that skips the SDK's validation.
   */
  replaceResult(id: string | number, result: unknown): void {
    this.replacements.set(id, result)
  }

  /**
   * The same for MCP 2026-07-28, where the answer comes with the next call:
   * send `result` where the client puts an answer whose content is
   * `{ placeholder }`.
   */
  replaceAnswer(placeholder: string, result: unknown): void {
    this.answers.set(placeholder, result)
  }

  private withAnswers(message: JSONRPCMessage): unknown {
    const params = (message as { params?: { inputResponses?: Record<string, unknown> } }).params
    if (this.answers.size === 0 || params?.inputResponses === undefined) return message
    const inputResponses = Object.fromEntries(
      Object.entries(params.inputResponses).map(([key, answer]) => {
        const placeholder = (answer as { content?: { placeholder?: string } }).content?.placeholder
        if (placeholder === undefined || !this.answers.has(placeholder)) return [key, answer]
        const result = this.answers.get(placeholder)
        this.answers.delete(placeholder)
        return [key, result]
      }),
    )
    return { ...message, params: { ...params, inputResponses } }
  }

  send(message: JSONRPCMessage): Promise<void> {
    let outgoing = this.withAnswers(message)
    if ("result" in message && "id" in message && this.replacements.has(message.id)) {
      outgoing = { ...message, result: this.replacements.get(message.id) }
      this.replacements.delete(message.id)
    }
    const data = `${JSON.stringify(outgoing)}\n`
    this.transcript.record("stdin", Buffer.from(data))
    this.transcript.sent.push(outgoing as Record<string, unknown>)
    return new Promise((resolve) => {
      if (this.child?.stdin?.write(data)) resolve()
      else this.child?.stdin?.once("drain", resolve)
    })
  }

  /**
   * Write raw bytes to the server's stdin, bypassing the SDK (a broken or
   * hostile host: malformed frames, wrong shapes). Recorded as stdin.
   */
  writeRaw(data: string): Promise<void> {
    this.transcript.record("stdin", Buffer.from(data))
    return new Promise((resolve) => {
      if (this.child?.stdin?.write(data)) resolve()
      else this.child?.stdin?.once("drain", resolve)
    })
  }

  /**
   * Close stdin and wait for the server to exit, escalating to SIGTERM and
   * SIGKILL if it does not. Resolves once all output has been recorded.
   */
  async close(): Promise<void> {
    const child = this.child
    if (child === undefined || this.exited === undefined) return
    if (this.exitStatus !== undefined) return
    child.stdin?.end()
    const timeout = (ms: number) =>
      new Promise<"timeout">((r) => setTimeout(() => r("timeout"), ms))
    if ((await Promise.race([this.exited, timeout(5000)])) === "timeout") {
      child.kill("SIGTERM")
      if ((await Promise.race([this.exited, timeout(2000)])) === "timeout") child.kill("SIGKILL")
      await this.exited
    }
  }

  get pid(): number | undefined {
    return this.child?.pid
  }
}
