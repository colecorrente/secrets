/**
 * Red team: scripts/install.sh, run for real against a local release server
 * (SECRETS_DOWNLOAD_BASE, the script's only test hook) with fake release
 * assets: shell scripts that print a version, with real SHA256SUMS.
 */
import { execFileSync, spawn } from "node:child_process"
import { createHash } from "node:crypto"
import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs"
import { createServer } from "node:http"
import type { AddressInfo } from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest"
import { REPO_ROOT } from "../../support/e2e/harness.ts"

const SCRIPT = join(REPO_ROOT, "scripts", "install.sh")
const SCRIPT_TEXT = readFileSync(SCRIPT)
const ASSET = `secrets-${process.platform}-${process.arch}`
const which = (name: string): string | undefined => {
  try {
    return execFileSync("/bin/sh", ["-c", 'command -v "$0"', name], { encoding: "utf8" }).trim()
  } catch {
    return undefined
  }
}
const SHELL = which("dash") ?? "/bin/sh"

const routes = new Map<string, Buffer>()
const requests: Array<string> = []
const server = createServer((req, res) => {
  requests.push(req.url ?? "")
  const body = routes.get(req.url ?? "")
  if (body === undefined) res.writeHead(404).end()
  else res.writeHead(200, { "content-length": String(body.length) }).end(body)
})
let base = ""
beforeAll(async () => {
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r))
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}/releases`
})
afterAll(() => new Promise<void>((r) => server.close(() => r())))

const publish = (dir: string, version: string) => {
  const body = Buffer.from(`#!/bin/sh\necho "secrets v${version}"\n`)
  routes.set(`/releases/${dir}/${ASSET}`, body)
  routes.set(
    `/releases/${dir}/SHA256SUMS`,
    Buffer.from(`${createHash("sha256").update(body).digest("hex")}  ${ASSET}\n`),
  )
}

let work = ""
beforeEach(() => {
  routes.clear()
  requests.length = 0
  work = mkdtempSync(join(tmpdir(), "secrets-rt-install-"))
  mkdirSync(join(work, "home"))
  mkdirSync(join(work, "tmp"))
  return () => rmSync(work, { recursive: true, force: true })
})

const run = (cmd: string, args: ReadonlyArray<string>, env: Record<string, string>) =>
  new Promise<{ code: number | null; stdout: string; stderr: string }>((resolve) => {
    const child = spawn(cmd, args, {
      cwd: work,
      env: {
        PATH: process.env.PATH ?? "/usr/bin:/bin",
        HOME: join(work, "home"),
        TMPDIR: join(work, "tmp"),
        SECRETS_DOWNLOAD_BASE: base,
        ...env,
      },
    })
    let stdout = ""
    let stderr = ""
    child.stdout.on("data", (d: Buffer) => (stdout += d.toString()))
    child.stderr.on("data", (d: Buffer) => (stderr += d.toString()))
    child.stdin.end()
    child.on("close", (code) => resolve({ code, stdout, stderr }))
  })

describe("install.sh", () => {
  it.runIf(ASSET === "secrets-linux-x64" || ASSET === "secrets-linux-arm64")(
    "FINDING install: `curl | sh -s -- v0.1.0` cut short at any byte never installs a version other than the pinned one (cut right after `main` installs the latest instead)",
    async () => {
      publish("download/v0.1.0", "0.1.0")
      publish("latest/download", "0.2.0")
      const scriptCopy = join(work, "install.sh")
      writeFileSync(scriptCopy, SCRIPT_TEXT)
      const dest = join(work, "home", ".local", "bin", "secrets")
      // One shell loop over every prefix of the script, piped to `sh -s -- v0.1.0`.
      const driver = [
        'n=$(wc -c <"$1")',
        "i=0",
        'while [ "$i" -le "$n" ]; do',
        `  head -c "$i" "$1" | ${SHELL} -s -- v0.1.0 >/dev/null 2>&1`,
        '  if [ -e "$2" ]; then echo "$i $("$2" --version)"; rm -f "$2"; fi',
        "  i=$((i + 1))",
        "done",
      ].join("\n")
      const r = await run("/bin/sh", ["-c", driver, "driver", scriptCopy, dest], {})
      const installs = r.stdout
        .trim()
        .split("\n")
        .filter((l) => l !== "")
        .map((l) => {
          const [at, ...v] = l.split(" ")
          return {
            at: Number(at),
            version: v.join(" "),
            cut: JSON.stringify(SCRIPT_TEXT.subarray(Number(at) - 12, Number(at)).toString()),
          }
        })
      // Sanity: the complete script installed the pinned version.
      expect(installs.some((i) => i.version === "secrets v0.1.0")).toBe(true)
      expect(installs.filter((i) => i.version !== "secrets v0.1.0")).toEqual([])
    },
    600_000,
  )

  it.runIf(process.platform === "linux")(
    "FINDING install: with SECRETS_OVERWRITE=1 and a symlink to a directory at the destination, it reports success but leaves the binary as a hidden temp file inside the link's target",
    async () => {
      publish("download/v0.1.0", "0.1.0")
      const bin = join(work, "home", ".local", "bin")
      const other = join(work, "elsewhere")
      mkdirSync(bin, { recursive: true })
      mkdirSync(other)
      symlinkSync(other, join(bin, "secrets"))
      const r = await run(SHELL, [SCRIPT, "v0.1.0"], { SECRETS_OVERWRITE: "1" })
      const stray = readdirSync(other)
      if (r.code === 0) {
        // If it claims success, the binary must be at the destination.
        expect(lstatSync(join(bin, "secrets")).isFile(), r.stdout).toBe(true)
        expect(stray).toEqual([])
      } else {
        expect(stray).toEqual([])
      }
    },
  )

  it.each([
    ["CRLF line endings", (h: string) => `${h}  ${ASSET}\r\n`],
    ["a path before the name", (h: string) => `${h}  ./${ASSET}\n`],
    ["a directory before the name", (h: string) => `${h}  x/${ASSET}\n`],
    ["leading whitespace", (h: string) => `  ${h}  ${ASSET}\n`],
    ["uppercase hex", (h: string) => `${h.toUpperCase()}  ${ASSET}\n`],
    ["a look-alike name", (h: string) => `${h}  ${ASSET}-musl\n`],
    [
      "the right hash under another asset's name only",
      (h: string) => `${h}  secrets-other-asset\n`,
    ],
    ["one tab separator", (h: string) => `${h}\t${ASSET}\n`],
  ])(
    "install: SHA256SUMS with %s is refused (fail closed) and nothing is installed",
    async (_label, line) => {
      publish("download/v0.1.0", "0.1.0")
      const body = routes.get(`/releases/download/v0.1.0/${ASSET}`) as Buffer
      const h = createHash("sha256").update(body).digest("hex")
      routes.set(`/releases/download/v0.1.0/SHA256SUMS`, Buffer.from(line(h)))
      const r = await run(SHELL, [SCRIPT, "v0.1.0"], {})
      expect(r.code).not.toBe(0)
      expect(existsSync(join(work, "home", ".local", "bin", "secrets"))).toBe(false)
      expect(readdirSync(join(work, "tmp"))).toEqual([])
    },
  )

  it("install: the binary is never executed before its checksum is verified", async () => {
    publish("download/v0.1.0", "0.1.0")
    const ran = join(work, "ran-before-verify")
    // A binary that would record its execution, served with a wrong checksum.
    routes.set(
      `/releases/download/v0.1.0/${ASSET}`,
      Buffer.from(`#!/bin/sh\ntouch ${JSON.stringify(ran)}\necho "secrets v0.1.0"\n`),
    )
    const r = await run(SHELL, [SCRIPT, "v0.1.0"], {})
    expect(r.code).not.toBe(0)
    expect(r.stderr).toMatch(/checksum mismatch/)
    expect(existsSync(ran)).toBe(false)
  })

  it.each([
    ["IFS", { IFS: "s/" }],
    ["CDPATH", { CDPATH: "/" }],
    ["ENV (sh startup file)", { ENV: "/nonexistent/evil.sh" }],
    ["a version with shell syntax", { SECRETS_VERSION: "v1.2.3$(touch pwned)" }],
    ["a version with a newline", { SECRETS_VERSION: "v1.2.3\nv0.2.0" }],
    [
      "a base with a fragment that hides the path",
      { SECRETS_DOWNLOAD_BASE: "https://example.invalid#" },
    ],
    [
      "a base with userinfo and no port",
      { SECRETS_DOWNLOAD_BASE: "http://127.0.0.1@example.invalid/" },
    ],
  ])("install: hostile %s does not run code or fetch from elsewhere", async (_label, env) => {
    publish("download/v0.1.0", "0.1.0")
    publish("latest/download", "0.1.0")
    const r = await run(SHELL, [SCRIPT], env as Record<string, string>)
    expect(existsSync(join(work, "pwned"))).toBe(false)
    if (r.code === 0) {
      expect(
        execFileSync(join(work, "home", ".local", "bin", "secrets"), ["--version"], {
          encoding: "utf8",
        }),
      ).toMatch(/^secrets v0\.1\.0/)
    }
  })

  it.each([
    "http://127.0.0.1:x@example.invalid/releases",
    "http://localhost:80@example.invalid/releases",
  ])(
    "FINDING install: SECRETS_DOWNLOAD_BASE=%s passes the 'https, or http to 127.0.0.1/localhost' check and downloads over plain http from another host",
    async (hostileBase) => {
      const r = await run(SHELL, [SCRIPT, "v0.1.0"], { SECRETS_DOWNLOAD_BASE: hostileBase })
      expect(r.code).not.toBe(0)
      // Refused up front, not after trying example.invalid over plain http.
      expect(r.stderr).toMatch(/must be an https URL/)
    },
  )
})
