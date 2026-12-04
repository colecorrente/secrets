/**
 * In MCP stdio mode stdout belongs to the protocol (S1). A stray write (a
 * `console` method, `process.stdout.write`, Effect's `Console` or a logger
 * misconfigured to stdout, native code) would corrupt the stream, and text an
 * attacker influences could forge JSON-RPC frames.
 *
 * Structural fix, not a list of methods:
 *
 * - Under Bun on Linux and macOS, file descriptor 1 is duplicated to a
 *   private close-on-exec descriptor that only the MCP transport writes to,
 *   and then fd 2 (stderr) is duplicated onto fd 1. Everything else that
 *   writes to "stdout", by any route, lands on stderr.
 * - `process.stdout.write` is also pointed at stderr: Bun's `process.stdout`
 *   keeps its own descriptor if it was created before the swap.
 * - Elsewhere (Node, used by tests; or if the swap fails), `process.stdout.write`
 *   is pointed at stderr and `console` is replaced by a `Console` whose both
 *   streams are stderr, which covers every console method.
 *
 * The transport gets the private writer via `protocolOutput()` (see
 * `layerProtocolStdio` in main.ts). Children never get fd 1: the runner gives
 * them pipes, and the private descriptor is close-on-exec.
 */

import { Console } from "node:console"
import { closeSync, openSync } from "node:fs"
import {
  DARWIN_O_CLOEXEC,
  F_DUPFD_CLOEXEC,
  F_GETFD,
  FD_CLOEXEC,
  native,
  setCloexec,
} from "./native.ts"

export interface ProtocolOutput {
  /** How stdout was taken over: `fd` (descriptor swap) or `js` (stream patching). */
  readonly mode: "fd" | "js"
  /** Write one chunk to the real stdout; resolves once it is handed to the OS. */
  readonly write: (chunk: string | Uint8Array) => Promise<void>
}

let installed: ProtocolOutput | undefined

/** The protocol writer, once `guardStdout` ran. */
export const protocolOutput = (): ProtocolOutput | undefined => installed

const redirectProcessStdout = (): void => {
  const stderr = process.stderr
  process.stdout.write = stderr.write.bind(stderr) as typeof process.stdout.write
}

const swapDescriptors = (): number | undefined => {
  const n = native()
  if (n === undefined) return undefined
  let fd: number
  if (n.platform === "linux") {
    fd = n.libc.fcntl(1, F_DUPFD_CLOEXEC, 3)
    if (fd < 3 || (n.libc.fcntl(fd, F_GETFD, 0) & FD_CLOEXEC) === 0) return undefined
  } else {
    // macOS: /dev/fd/N duplicates the descriptor (fdesc). O_CLOEXEC is asked
    // for, then set again explicitly (ioctl FIOCLEX) and checked (F_GETFD):
    // a child must never inherit the protocol descriptor. Not run by the
    // test suite (Linux only).
    fd = openSync("/dev/fd/1", DARWIN_O_CLOEXEC | 1 /* O_WRONLY */)
    if (fd < 3) return undefined
    if (!setCloexec(n, fd)) {
      closeSync(fd)
      return undefined
    }
  }
  if (n.libc.dup2(2, 1) !== 1) return undefined
  return fd
}

const fdOutput = (fd: number): ProtocolOutput => {
  // Bun's FileSink handles non-blocking pipes and sockets (EAGAIN) itself.
  const sink = Bun.file(fd).writer()
  let chain: Promise<void> = Promise.resolve()
  return {
    mode: "fd",
    write: (chunk) => {
      chain = chain.then(async () => {
        sink.write(chunk)
        await sink.flush()
      })
      return chain
    },
  }
}

const jsOutput = (): ProtocolOutput => {
  const stdout = process.stdout
  const original = stdout.write.bind(stdout)
  redirectProcessStdout()
  globalThis.console = new Console({
    stdout: process.stderr,
    stderr: process.stderr,
  }) as unknown as typeof globalThis.console
  return {
    mode: "js",
    write: (chunk) =>
      new Promise((resolve, reject) => {
        original(chunk, (error) => (error ? reject(error) : resolve()))
      }),
  }
}

/**
 * Take stdout over for the protocol. Call before anything else touches
 * `process.stdout` (bin.ts does, for `secrets mcp`). Idempotent.
 */
export const guardStdout = (): ProtocolOutput => {
  if (installed !== undefined) return installed
  let fd: number | undefined
  try {
    fd = typeof Bun === "undefined" ? undefined : swapDescriptors()
  } catch {
    fd = undefined
  }
  if (fd !== undefined) {
    redirectProcessStdout()
    installed = fdOutput(fd)
  } else {
    installed = jsOutput()
  }
  return installed
}

/** The JS-only guard, exported so tests can exercise the fallback under Bun. */
export const guardStdoutJsOnly = (): ProtocolOutput => {
  if (installed !== undefined) return installed
  installed = jsOutput()
  return installed
}
