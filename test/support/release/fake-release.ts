/**
 * Helpers for running `scripts/install.sh` for real: a local HTTP server that
 * stands in for GitHub's release downloads (SECRETS_DOWNLOAD_BASE points at
 * it), a process runner, and `which`.
 * Shared by test/release/install.test.ts and
 * test/redteam/process/install.redteam.test.ts.
 */
import { execFileSync, spawn } from "node:child_process"
import { createHash } from "node:crypto"
import { createServer, type IncomingMessage, type ServerResponse } from "node:http"
import type { AddressInfo } from "node:net"

/** The absolute path of a command on the host's PATH, or undefined. */
export const which = (name: string): string | undefined => {
  try {
    const path = execFileSync("/bin/sh", ["-c", 'command -v "$0"', name], {
      encoding: "utf8",
    }).trim()
    return path.startsWith("/") ? path : undefined
  } catch {
    return undefined
  }
}

export const sha256 = (data: Buffer) => createHash("sha256").update(data).digest("hex")

/** A fake release binary: a shell script that prints `secrets v<version>`. */
export const fakeBinary = (version: string, extra = "") =>
  Buffer.from(`#!/bin/sh\n${extra}echo "secrets v${version}"\n`)

export type Route =
  | { readonly kind: "body"; readonly body: Buffer }
  | { readonly kind: "status"; readonly status: number }
  | { readonly kind: "redirect"; readonly location: string }
  /** Announces the full length, sends half, then drops the connection. */
  | { readonly kind: "cut"; readonly body: Buffer }
  /** Never answers (until `reset` or `close`). */
  | { readonly kind: "hang" }

export interface FakeRelease {
  /** `http://127.0.0.1:<port>/releases`, the value for SECRETS_DOWNLOAD_BASE. */
  readonly base: string
  /** Request path -> what to serve. Anything else gets a 404 HTML page. */
  readonly routes: Map<string, Route>
  /** Every request path, in order. */
  readonly requests: Array<string>
  /** Called with each request path before it is answered. */
  onRequest: ((path: string) => void) | undefined
  /** Serve `body` at `path`. */
  serve(path: string, body: Buffer): void
  /** The body served at `path` (throws when it is not a body route). */
  body(path: string): Buffer
  /** Forget routes, requests and the hook; drop hanging responses. */
  reset(): void
  close(): Promise<void>
}

export const startFakeRelease = async (): Promise<FakeRelease> => {
  const routes = new Map<string, Route>()
  const requests: Array<string> = []
  const hanging = new Set<ServerResponse>()
  let onRequest: ((path: string) => void) | undefined
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const path = req.url ?? ""
    requests.push(path)
    onRequest?.(path)
    const route = routes.get(path)
    if (route === undefined) {
      res.writeHead(404, { "content-type": "text/html" }).end("<html>Not Found</html>")
    } else if (route.kind === "status") {
      res.writeHead(route.status).end()
    } else if (route.kind === "redirect") {
      res.writeHead(302, { location: route.location }).end()
    } else if (route.kind === "hang") {
      hanging.add(res)
    } else if (route.kind === "cut") {
      res.writeHead(200, { "content-length": String(route.body.length) })
      res.write(route.body.subarray(0, route.body.length >> 1), () => res.destroy())
    } else {
      res.writeHead(200, { "content-length": String(route.body.length) }).end(route.body)
    }
  })
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve))
  const dropHanging = () => {
    for (const res of hanging) res.destroy()
    hanging.clear()
  }
  return {
    base: `http://127.0.0.1:${(server.address() as AddressInfo).port}/releases`,
    routes,
    requests,
    get onRequest() {
      return onRequest
    },
    set onRequest(hook) {
      onRequest = hook
    },
    serve: (path, body) => {
      routes.set(path, { kind: "body", body })
    },
    body: (path) => {
      const route = routes.get(path)
      if (route?.kind !== "body") throw new Error(`fake release: no body at ${path}`)
      return route.body
    },
    reset: () => {
      routes.clear()
      requests.length = 0
      onRequest = undefined
      dropHanging()
    },
    close: async () => {
      dropHanging()
      await new Promise<void>((resolve) => server.close(() => resolve()))
    },
  }
}

export interface Exited {
  readonly code: number | null
  readonly signal: NodeJS.Signals | null
  readonly stdout: string
  readonly stderr: string
}

/**
 * Run `argv` to completion with exactly `env`, feeding `stdin` (default:
 * nothing) and collecting its output. `detached` makes it a process group
 * leader (so a test can signal the group); `onSpawn` gets its pid.
 */
export const runProcess = (
  argv: ReadonlyArray<string>,
  options: {
    readonly env: Record<string, string>
    readonly cwd: string
    readonly stdin?: string | undefined
    readonly detached?: boolean
    readonly onSpawn?: (pid: number) => void
  },
): Promise<Exited> =>
  new Promise((resolve, reject) => {
    const [command, ...args] = argv
    if (command === undefined) throw new Error("runProcess: empty argv")
    const child = spawn(command, args, {
      env: options.env,
      cwd: options.cwd,
      detached: options.detached ?? false,
    })
    if (child.pid !== undefined) options.onSpawn?.(child.pid)
    let stdout = ""
    let stderr = ""
    child.stdout.on("data", (d: Buffer) => {
      stdout += d.toString()
    })
    child.stderr.on("data", (d: Buffer) => {
      stderr += d.toString()
    })
    // The script may exit before reading stdin (a truncated script, an early refusal).
    child.stdin.on("error", () => {})
    child.stdin.end(options.stdin ?? "")
    child.on("error", reject)
    child.on("close", (code, signal) => resolve({ code, signal, stdout, stderr }))
  })
