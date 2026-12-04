/**
 * scripts/install.sh, run for real against a local HTTP server that serves
 * fake release assets (shell scripts that print a version, with real
 * SHA256SUMS). The only test hook is SECRETS_DOWNLOAD_BASE, which replaces
 * the URL base and nothing else: verification runs exactly as for GitHub.
 *
 * Each run gets a sandbox PATH holding only the tools the script may use
 * (symlinks to the host's), so a dependency on anything else fails here.
 * Shells: dash and `bash --posix` when installed, else /bin/sh.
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
import { createServer, type IncomingMessage, type ServerResponse } from "node:http"
import type { AddressInfo } from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest"

const ROOT = join(import.meta.dirname, "..", "..")
const SCRIPT = join(ROOT, "scripts", "install.sh")
const SCRIPT_TEXT = readFileSync(SCRIPT, "utf8")

const which = (name: string): string | undefined => {
  try {
    const path = execFileSync("/bin/sh", ["-c", 'command -v "$0"', name], {
      encoding: "utf8",
    }).trim()
    return path.startsWith("/") ? path : undefined
  } catch {
    return undefined
  }
}

/** Every external command install.sh is allowed to use. */
const ALLOWED = [
  "curl",
  "wget",
  "uname",
  "sha256sum",
  "shasum",
  "mktemp",
  "mkdir",
  "chmod",
  "mv",
  "rm",
]
const HOST_TOOLS = new Map(
  ALLOWED.flatMap((name) => {
    const path = which(name)
    return path === undefined ? [] : [[name, path] as const]
  }),
)
const has = (name: string) => HOST_TOOLS.has(name)

const DASH = which("dash")
const BASH = which("bash")
/** [label, argv prefix] for every shell the matrix runs under. */
const SHELLS: ReadonlyArray<readonly [string, ReadonlyArray<string>]> = [
  ...(DASH ? [["dash", [DASH]] as const] : []),
  ...(BASH ? [["bash --posix", [BASH, "--posix"]] as const] : []),
  ...(!DASH && !BASH ? [["/bin/sh", ["/bin/sh"]] as const] : []),
]
const SHELL = SHELLS[0]![1]

const HOST_ASSET = `secrets-${process.platform}-${process.arch}`
const PLATFORMS = ["linux-x64", "linux-arm64", "darwin-arm64", "darwin-x64"]

const fakeBinary = (version: string, extra = "") =>
  Buffer.from(`#!/bin/sh\n${extra}echo "secrets v${version}"\n`)
const sha256 = (data: Buffer) => createHash("sha256").update(data).digest("hex")

// ---------------------------------------------------------------------------
// The release server
// ---------------------------------------------------------------------------

type Route =
  | { readonly kind: "body"; readonly body: Buffer }
  | { readonly kind: "status"; readonly status: number }
  /** Announces the full length, sends half, then drops the connection. */
  | { readonly kind: "cut"; readonly body: Buffer }
  /** Never answers (until the test ends). */
  | { readonly kind: "hang" }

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
  } else if (route.kind === "hang") {
    hanging.add(res)
  } else if (route.kind === "cut") {
    res.writeHead(200, { "content-length": String(route.body.length) })
    res.write(route.body.subarray(0, route.body.length >> 1), () => res.destroy())
  } else {
    res.writeHead(200, { "content-length": String(route.body.length) }).end(route.body)
  }
})
let base = ""

beforeAll(async () => {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve))
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}/releases`
})
afterAll(async () => {
  for (const res of hanging) res.destroy()
  await new Promise<void>((resolve) => server.close(() => resolve()))
})

const dirFor = (tag: string | "latest") =>
  tag === "latest" ? "/releases/latest/download" : `/releases/download/${tag}`

/**
 * Publishes a release: a fake binary per platform and a matching SHA256SUMS.
 * `override` replaces individual files (the sums are computed first).
 */
const publish = (
  tag: string | "latest",
  version: string,
  override: Record<string, Route | Buffer> = {},
) => {
  const files = new Map<string, Buffer>()
  for (const p of PLATFORMS) files.set(`secrets-${p}`, fakeBinary(version))
  const sums = [...files]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([name, body]) => `${sha256(body)}  ${name}\n`)
    .join("")
  files.set("SHA256SUMS", Buffer.from(sums))
  for (const [name, body] of files) routes.set(`${dirFor(tag)}/${name}`, { kind: "body", body })
  for (const [name, route] of Object.entries(override)) {
    routes.set(
      `${dirFor(tag)}/${name}`,
      Buffer.isBuffer(route) ? { kind: "body", body: route } : route,
    )
  }
}
const unpublish = (tag: string | "latest", name: string) => routes.delete(`${dirFor(tag)}/${name}`)

// ---------------------------------------------------------------------------
// Running the installer
// ---------------------------------------------------------------------------

let work = ""
let home = ""
let tmp = ""
let installDir = ""

beforeEach(() => {
  routes.clear()
  requests.length = 0
  onRequest = undefined
  work = mkdtempSync(join(tmpdir(), "secrets-install-test-"))
  home = join(work, "home")
  tmp = join(work, "tmp")
  installDir = join(home, ".local", "bin")
  mkdirSync(home)
  mkdirSync(tmp)
})
afterEach(() => {
  for (const res of hanging) res.destroy()
  hanging.clear()
  rmSync(work, { recursive: true, force: true })
})

interface RunOptions {
  readonly shell?: ReadonlyArray<string>
  readonly args?: ReadonlyArray<string>
  readonly env?: Record<string, string>
  /** Tools on the sandbox PATH (default: every allowed tool the host has). */
  readonly tools?: ReadonlyArray<string>
  /** A fake `uname`: [`-s` output, `-m` output]. */
  readonly uname?: readonly [string, string]
  /** Feed this text on stdin to `sh -s` instead of running the file. */
  readonly stdin?: string
  readonly extraPath?: ReadonlyArray<string>
  /** Called with the child's pid when the server sees this request path suffix. */
  readonly onRequest?: { readonly suffix: string; readonly act: (pid: number) => void }
}

interface RunResult {
  readonly code: number | null
  readonly signal: NodeJS.Signals | null
  readonly stdout: string
  readonly stderr: string
}

let sandboxCount = 0
const sandboxBin = (tools: ReadonlyArray<string>, uname?: readonly [string, string]) => {
  const bin = join(work, `bin${sandboxCount++}`)
  mkdirSync(bin)
  for (const name of tools) {
    if (name === "uname" && uname !== undefined) continue
    const target = HOST_TOOLS.get(name)
    if (target === undefined) throw new Error(`host has no ${name}`)
    symlinkSync(target, join(bin, name))
  }
  if (uname !== undefined) {
    writeFileSync(
      join(bin, "uname"),
      `#!/bin/sh\ncase "$1" in -s) echo '${uname[0]}' ;; -m) echo '${uname[1]}' ;; *) exit 1 ;; esac\n`,
      { mode: 0o755 },
    )
  }
  return bin
}

const install = (options: RunOptions = {}): Promise<RunResult> => {
  const tools = options.tools ?? [...HOST_TOOLS.keys()]
  const bin = sandboxBin(tools, options.uname)
  const env: Record<string, string> = {
    HOME: home,
    PATH: [bin, ...(options.extraPath ?? [])].join(":"),
    TMPDIR: tmp,
    SECRETS_DOWNLOAD_BASE: base,
    ...options.env,
  }
  const shell = options.shell ?? SHELL
  const argv =
    options.stdin === undefined
      ? [...shell.slice(1), SCRIPT, ...(options.args ?? [])]
      : [...shell.slice(1), "-s", "--", ...(options.args ?? [])]
  return new Promise((resolve, reject) => {
    const child = spawn(shell[0]!, argv, { env, cwd: work, detached: true })
    let stdout = ""
    let stderr = ""
    child.stdout.on("data", (d: Buffer) => {
      stdout += d.toString()
    })
    child.stderr.on("data", (d: Buffer) => {
      stderr += d.toString()
    })
    if (options.onRequest !== undefined) {
      const { suffix, act } = options.onRequest
      onRequest = (path) => {
        if (path.endsWith(suffix) && child.pid !== undefined) act(child.pid)
      }
    }
    // The script may exit before reading stdin (a truncated script, an early refusal).
    child.stdin.on("error", () => {})
    child.stdin.end(options.stdin ?? "")
    child.on("error", reject)
    child.on("close", (code, signal) => resolve({ code, signal, stdout, stderr }))
  })
}

const dest = () => join(installDir, "secrets")

/** Nothing installed, no staging file left in the install dir, temp dir empty. */
const expectNothingInstalled = () => {
  expect(existsSync(dest())).toBe(false)
  expectClean()
}
const expectClean = () => {
  expect(readdirSync(tmp)).toEqual([])
  if (existsSync(installDir)) {
    expect(readdirSync(installDir).filter((f) => f.startsWith(".secrets."))).toEqual([])
  }
}
const installedVersion = () => execFileSync(dest(), ["--version"], { encoding: "utf8" }).trim()

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe("install.sh", () => {
  it("is POSIX sh: parses under every available shell with -n", () => {
    for (const [, shell] of SHELLS) {
      execFileSync(shell[0]!, [...shell.slice(1), "-n", SCRIPT])
    }
  })

  it("calls main only on its last line, inside braces, and nothing runs before it", () => {
    const lines = SCRIPT_TEXT.trimEnd().split("\n")
    expect(lines.at(-1)).toBe('{ main "$@"; }')
    expect(lines.filter((l) => /^\{? ?main\b(?!\(\))/.test(l))).toEqual(['{ main "$@"; }'])
  })

  it("a script cut right after `main` (or anywhere in the last line) runs nothing, so a pinned install never becomes a latest one", async () => {
    publish("latest", "0.2.0")
    publish("v0.1.0", "0.1.0")
    const lastLine = SCRIPT_TEXT.trimEnd().lastIndexOf("\n") + 1
    const end = SCRIPT_TEXT.trimEnd().length
    for (let at = lastLine; at < end; at++) {
      const r = await install({ stdin: SCRIPT_TEXT.slice(0, at), args: ["v0.1.0"] })
      expect(requests, `cut at ${at}: ${JSON.stringify(SCRIPT_TEXT.slice(lastLine, at))}`).toEqual(
        [],
      )
      expect(r.code === 0 && existsSync(dest())).toBe(false)
      expectNothingInstalled()
    }
  })

  it("defines the repository placeholder exactly once and refuses to run with it", async () => {
    expect(SCRIPT_TEXT.match(/^SECRETS_REPO=/gm)).toHaveLength(1)
    if (!/^SECRETS_REPO="OWNER\//m.test(SCRIPT_TEXT)) return // the owner has set it
    publish("latest", "0.1.0")
    const r = await install({ env: { SECRETS_DOWNLOAD_BASE: "" } })
    expect(r.code).toBe(1)
    expect(r.stderr).toContain("placeholder")
    expect(requests).toEqual([])
    expectNothingInstalled()
  })

  describe.each(SHELLS)("under %s", (_label, shell) => {
    it("happy path: installs the latest release for this platform", async () => {
      publish("latest", "0.1.0")
      const r = await install({ shell })
      expect(r.stderr).toBe("")
      expect(r.code).toBe(0)
      expect(installedVersion()).toBe("secrets v0.1.0")
      expect(lstatSync(dest()).mode & 0o777).toBe(0o755)
      expect(requests).toEqual([
        "/releases/latest/download/SHA256SUMS",
        `/releases/latest/download/${HOST_ASSET}`,
      ])
      expect(r.stdout).toContain(`Installed secrets v0.1.0 to ${dest()}`)
      expect(r.stdout).toContain("claude mcp add secrets --")
      expect(r.stdout).toContain("1Password CLI (op)")
      expectClean()
    })

    it("checksum mismatch: refuses and installs nothing", async () => {
      publish("latest", "0.1.0", { [HOST_ASSET]: fakeBinary("0.1.0", "# tampered\n") })
      const r = await install({ shell })
      expect(r.code).toBe(1)
      expect(r.stderr).toContain("checksum mismatch")
      expectNothingInstalled()
    })
  })

  it("runs when piped to `sh -s` (curl | sh), with a pinned version as argument", async () => {
    publish("v0.2.0", "0.2.0")
    const r = await install({ stdin: SCRIPT_TEXT, args: ["v0.2.0"] })
    expect(r.code).toBe(0)
    expect(installedVersion()).toBe("secrets v0.2.0")
  })

  it("a truncated script runs nothing: no request, nothing installed", async () => {
    publish("latest", "0.1.0")
    const lastLine = SCRIPT_TEXT.trimEnd().lastIndexOf("\n")
    for (const at of [200, 1500, SCRIPT_TEXT.length >> 1, lastLine - 10, lastLine]) {
      await install({ stdin: SCRIPT_TEXT.slice(0, at) })
      expect(requests, `cut at ${at}`).toEqual([])
      expectNothingInstalled()
    }
  })

  describe("pinned version", () => {
    it.each([
      ["SECRETS_VERSION=v0.2.0", { env: { SECRETS_VERSION: "v0.2.0" } }],
      ["SECRETS_VERSION=0.2.0 (v added)", { env: { SECRETS_VERSION: "0.2.0" } }],
      ["argument 0.2.0", { args: ["0.2.0"] }],
    ])("%s downloads from that release", async (_label, options: RunOptions) => {
      publish("latest", "0.3.0")
      publish("v0.2.0", "0.2.0")
      const r = await install(options)
      expect(r.code).toBe(0)
      expect(installedVersion()).toBe("secrets v0.2.0")
      expect(requests.every((p) => p.startsWith("/releases/download/v0.2.0/"))).toBe(true)
    })

    it("refuses a binary that reports a different version than requested", async () => {
      publish("v0.2.0", "0.1.0")
      const r = await install({ args: ["v0.2.0"] })
      expect(r.code).toBe(1)
      expect(r.stderr).toContain("asked for v0.2.0")
      expectNothingInstalled()
    })

    it.each(["latest", "v1.2", "v1.2.3/../../x", "v1.2.3?x", "v1.2.3 x"])(
      "refuses the malformed version %j without any request",
      async (version) => {
        const r = await install({ args: [version] })
        expect(r.code).toBe(1)
        expect(requests).toEqual([])
        expectNothingInstalled()
      },
    )

    it("refuses an unpublished version", async () => {
      publish("latest", "0.1.0")
      const r = await install({ args: ["v9.9.9"] })
      expect(r.code).toBe(1)
      expect(r.stderr).toContain("could not download SHA256SUMS")
      expectNothingInstalled()
    })
  })

  describe("download failures (fail closed)", () => {
    it("missing asset for this platform (404)", async () => {
      publish("latest", "0.1.0")
      unpublish("latest", HOST_ASSET)
      const r = await install()
      expect(r.code).toBe(1)
      expect(r.stderr).toContain(`could not download ${HOST_ASSET}`)
      expectNothingInstalled()
    })

    it("missing SHA256SUMS (404): does not even fetch the binary", async () => {
      publish("latest", "0.1.0")
      unpublish("latest", "SHA256SUMS")
      const r = await install()
      expect(r.code).toBe(1)
      expect(requests).toEqual(["/releases/latest/download/SHA256SUMS"])
      expectNothingInstalled()
    })

    it("SHA256SUMS without an entry for this platform", async () => {
      publish("latest", "0.1.0", { SHA256SUMS: Buffer.from(`${"a".repeat(64)}  secrets-other\n`) })
      const r = await install()
      expect(r.code).toBe(1)
      expect(r.stderr).toContain(`0 entries for ${HOST_ASSET}`)
      expectNothingInstalled()
    })

    it("SHA256SUMS with two entries for this platform", async () => {
      const body = fakeBinary("0.1.0")
      const line = `${sha256(body)}  ${HOST_ASSET}\n`
      publish("latest", "0.1.0", { SHA256SUMS: Buffer.from(line + line) })
      const r = await install()
      expect(r.code).toBe(1)
      expect(r.stderr).toContain(`2 entries for ${HOST_ASSET}`)
      expectNothingInstalled()
    })

    it("SHA256SUMS entry that is not a digest", async () => {
      publish("latest", "0.1.0", { SHA256SUMS: Buffer.from(`${"A".repeat(64)}  ${HOST_ASSET}\n`) })
      const r = await install()
      expect(r.code).toBe(1)
      expect(r.stderr).toContain("not a SHA-256 digest")
      expectNothingInstalled()
    })

    it("an HTML error page (status 200) instead of the files", async () => {
      const html = Buffer.from("<!doctype html><html><body>Rate limited</body></html>\n")
      publish("latest", "0.1.0", { SHA256SUMS: html, [HOST_ASSET]: html })
      const r = await install()
      expect(r.code).toBe(1)
      expect(r.stderr).toContain("may not be a checksum file")
      expectNothingInstalled()
    })

    it("an HTML page instead of the binary only", async () => {
      publish("latest", "0.1.0", { [HOST_ASSET]: Buffer.from("<html>error</html>\n") })
      const r = await install()
      expect(r.code).toBe(1)
      expect(r.stderr).toContain("checksum mismatch")
      expectNothingInstalled()
    })

    it("an empty file", async () => {
      publish("latest", "0.1.0", { [HOST_ASSET]: Buffer.alloc(0) })
      const r = await install()
      expect(r.code).toBe(1)
      expect(r.stderr).toContain(`could not download ${HOST_ASSET}`)
      expectNothingInstalled()
    })

    it("a server error (500)", async () => {
      publish("latest", "0.1.0", { [HOST_ASSET]: { kind: "status", status: 500 } })
      const r = await install()
      expect(r.code).toBe(1)
      expectNothingInstalled()
    })

    it("a truncated file served whole (checksum mismatch)", async () => {
      const body = fakeBinary("0.1.0", `# ${"x".repeat(200)}\n`)
      const sums = `${sha256(body)}  ${HOST_ASSET}\n`
      publish("latest", "0.1.0", {
        SHA256SUMS: Buffer.from(sums),
        [HOST_ASSET]: body.subarray(0, 100),
      })
      const r = await install()
      expect(r.code).toBe(1)
      expect(r.stderr).toContain("checksum mismatch")
      expectNothingInstalled()
    })

    it.each([
      ["curl", ["curl"]],
      ["wget", ["wget"]],
    ])("a connection dropped mid-download (%s)", async (_label, fetcher) => {
      if (!has(fetcher[0]!)) return
      const body = fakeBinary("0.1.0", `# ${"x".repeat(4000)}\n`)
      const tools = [...HOST_TOOLS.keys()].filter((t) => t !== "curl" && t !== "wget")
      publish("latest", "0.1.0", {
        SHA256SUMS: Buffer.from(`${sha256(body)}  ${HOST_ASSET}\n`),
        [HOST_ASSET]: { kind: "cut", body },
      })
      const r = await install({ tools: [...tools, ...fetcher] })
      expect(r.code).toBe(1)
      expectNothingInstalled()
    })

    it("refuses a non-https download base", async () => {
      for (const url of [
        "http://example.com/releases",
        "ftp://127.0.0.1/x",
        "file:///tmp/x",
        // userinfo that makes another host the real one
        "http://127.0.0.1:x@example.invalid/releases",
        "http://localhost:80@example.invalid/releases",
        "http://127.0.0.1@example.invalid/releases",
        "https://user@example.invalid/releases",
        // ports must be digits; hosts must be exactly 127.0.0.1/localhost for http
        "http://127.0.0.1:80x/releases",
        "http://127.0.0.1:/releases",
        "http://127.0.0.1.example.invalid/releases",
        "http://localhost.example.invalid:80/releases",
        "http://127.0.0.1:1:2/releases",
        // query, fragment, spaces, backslashes
        "https://example.invalid/releases?x",
        "https://example.invalid/releases#x",
        "https://example.invalid/a b",
        "http://127.0.0.1\\@example.invalid/releases",
        "https://",
        "https://.example/x",
      ]) {
        const r = await install({ env: { SECRETS_DOWNLOAD_BASE: url } })
        expect(r.code, url).toBe(1)
        expect(r.stderr).toContain("must be an https URL")
      }
      expectNothingInstalled()
    })

    it("Ctrl-C during the download: exits, removes its temporary files", async () => {
      publish("latest", "0.1.0", { [HOST_ASSET]: { kind: "hang" } })
      const r = await install({
        onRequest: { suffix: `/${HOST_ASSET}`, act: (pid) => process.kill(-pid, "SIGINT") },
      })
      expect(r.code === 130 || r.signal === "SIGINT").toBe(true)
      expectNothingInstalled()
    })
  })

  describe("platform detection", () => {
    it.each([
      [["Linux", "x86_64"], "secrets-linux-x64"],
      [["Linux", "aarch64"], "secrets-linux-arm64"],
      [["Darwin", "arm64"], "secrets-darwin-arm64"],
      [["Darwin", "x86_64"], "secrets-darwin-x64"],
    ] as const)("uname %j selects %s", async (uname, asset) => {
      publish("latest", "0.1.0")
      const r = await install({ uname })
      expect(r.code).toBe(0)
      expect(requests).toContain(`/releases/latest/download/${asset}`)
    })

    it.each([
      ["FreeBSD", "amd64", "unsupported operating system: FreeBSD"],
      ["MINGW64_NT-10.0", "x86_64", "unsupported operating system"],
      ["Linux", "riscv64", "unsupported CPU architecture: riscv64"],
      ["Linux", "armv7l", "unsupported CPU architecture: armv7l"],
      ["Darwin", "i386", "unsupported CPU architecture: i386"],
    ])("refuses %s/%s before any download", async (os, arch, message) => {
      publish("latest", "0.1.0")
      const r = await install({ uname: [os, arch] })
      expect(r.code).toBe(1)
      expect(r.stderr).toContain(message)
      expect(requests).toEqual([])
      expectNothingInstalled()
    })

    it("refuses a binary that does not run here", async () => {
      const broken = Buffer.from("#!/nonexistent/interpreter\n")
      const sums = `${sha256(broken)}  ${HOST_ASSET}\n`
      publish("latest", "0.1.0", { SHA256SUMS: Buffer.from(sums), [HOST_ASSET]: broken })
      const r = await install()
      expect(r.code).toBe(1)
      expect(r.stderr).toContain("does not run")
      expectNothingInstalled()
    })
  })

  describe("tools", () => {
    const without = (...names: Array<string>) =>
      [...HOST_TOOLS.keys()].filter((t) => !names.includes(t))

    it.each([
      ["curl only", ["wget"], "curl"],
      ["wget only", ["curl"], "wget"],
      ["sha256sum only", ["shasum"], "sha256sum"],
      ["shasum only", ["sha256sum"], "shasum"],
    ])("works with %s", async (_label, removed, needed) => {
      if (!has(needed)) return
      publish("latest", "0.1.0")
      const r = await install({ tools: without(...removed) })
      expect(r.stderr).toBe("")
      expect(r.code).toBe(0)
      expect(installedVersion()).toBe("secrets v0.1.0")
    })

    it("refuses without a checksum tool, before downloading anything", async () => {
      publish("latest", "0.1.0")
      const r = await install({ tools: without("sha256sum", "shasum") })
      expect(r.code).toBe(1)
      expect(r.stderr).toContain("cannot verify the download, refusing to install")
      expect(requests).toEqual([])
      expectNothingInstalled()
    })

    it("refuses without curl and wget", async () => {
      const r = await install({ tools: without("curl", "wget") })
      expect(r.code).toBe(1)
      expect(r.stderr).toContain("neither curl nor wget")
      expectNothingInstalled()
    })

    it("says op is installed when it is on PATH", async () => {
      publish("latest", "0.1.0")
      const extra = join(work, "op-bin")
      mkdirSync(extra)
      writeFileSync(join(extra, "op"), "#!/bin/sh\nexit 0\n", { mode: 0o755 })
      const r = await install({ extraPath: [extra] })
      expect(r.code).toBe(0)
      expect(r.stdout).toContain("The 1Password CLI (op) is installed")
    })
  })

  describe("destination", () => {
    it("defaults to ~/.local/bin, creating it, and prints a PATH hint when it is not on PATH", async () => {
      publish("latest", "0.1.0")
      const r = await install()
      expect(r.code).toBe(0)
      expect(existsSync(dest())).toBe(true)
      expect(r.stdout).toContain(`export PATH="${installDir}:$PATH"`)
      expect(r.stdout).toContain(`claude mcp add secrets -- ${dest()} mcp`)
    })

    it("no PATH hint, and the short command, when the directory is on PATH", async () => {
      publish("latest", "0.1.0")
      mkdirSync(installDir, { recursive: true })
      const r = await install({ extraPath: [installDir] })
      expect(r.code).toBe(0)
      expect(r.stdout).not.toContain("not on your PATH")
      expect(r.stdout).toContain("claude mcp add secrets -- secrets mcp")
    })

    it("SECRETS_INSTALL_DIR overrides it", async () => {
      publish("latest", "0.1.0")
      const other = join(work, "opt", "bin")
      const r = await install({ env: { SECRETS_INSTALL_DIR: other } })
      expect(r.code).toBe(0)
      expect(existsSync(join(other, "secrets"))).toBe(true)
      expect(existsSync(dest())).toBe(false)
    })

    it("refuses a relative SECRETS_INSTALL_DIR", async () => {
      const r = await install({ env: { SECRETS_INSTALL_DIR: "bin" } })
      expect(r.code).toBe(1)
      expect(r.stderr).toContain("not an absolute path")
    })

    it("replaces a previous secrets binary and says so", async () => {
      publish("latest", "0.2.0")
      mkdirSync(installDir, { recursive: true })
      writeFileSync(dest(), fakeBinary("0.1.0"), { mode: 0o755 })
      const r = await install()
      expect(r.code).toBe(0)
      expect(r.stdout).toContain(`Replaced secrets v0.1.0 with secrets v0.2.0 at ${dest()}`)
      expect(installedVersion()).toBe("secrets v0.2.0")
      expectClean()
    })

    it.each([
      ["a different program", "#!/bin/sh\necho 'other tool 1.0'\n", 0o755],
      ["a non-executable file", "my notes\n", 0o644],
    ])("refuses to overwrite %s, and leaves it untouched", async (_label, content, mode) => {
      publish("latest", "0.1.0")
      mkdirSync(installDir, { recursive: true })
      writeFileSync(dest(), content, { mode })
      const r = await install()
      expect(r.code).toBe(1)
      expect(r.stderr).toContain("is not a secrets binary")
      expect(readFileSync(dest(), "utf8")).toBe(content)
      expectClean()
    })

    it("refuses to replace a symlink, even one to a secrets binary", async () => {
      publish("latest", "0.1.0")
      mkdirSync(installDir, { recursive: true })
      const real = join(work, "real-secrets")
      writeFileSync(real, fakeBinary("0.0.1"), { mode: 0o755 })
      symlinkSync(real, dest())
      const r = await install()
      expect(r.code).toBe(1)
      expect(lstatSync(dest()).isSymbolicLink()).toBe(true)
      expect(readFileSync(real, "utf8")).toBe(fakeBinary("0.0.1").toString())
    })

    it.each([
      ["a directory", (target: string) => mkdirSync(target)],
      [
        "a secrets binary",
        (target: string) => writeFileSync(target, fakeBinary("0.0.1"), { mode: 0o755 }),
      ],
      ["nothing (dangling)", () => {}],
    ])(
      "refuses a symlink to %s at the destination even with SECRETS_OVERWRITE=1, and leaves nothing behind",
      async (_label, make) => {
        publish("latest", "0.1.0")
        mkdirSync(installDir, { recursive: true })
        const target = join(work, "elsewhere")
        make(target)
        symlinkSync(target, dest())
        const r = await install({ env: { SECRETS_OVERWRITE: "1" } })
        expect(r.code).toBe(1)
        expect(r.stderr).toContain("symbolic link")
        expect(lstatSync(dest()).isSymbolicLink()).toBe(true)
        if (existsSync(target) && lstatSync(target).isDirectory()) {
          expect(readdirSync(target)).toEqual([])
        }
        expectClean()
      },
    )

    it("refuses a directory in the way, even with SECRETS_OVERWRITE=1", async () => {
      publish("latest", "0.1.0")
      mkdirSync(dest(), { recursive: true })
      const r = await install({ env: { SECRETS_OVERWRITE: "1" } })
      expect(r.code).toBe(1)
      expect(lstatSync(dest()).isDirectory()).toBe(true)
      expectClean()
    })

    it("SECRETS_OVERWRITE=1 replaces another file, with a warning", async () => {
      publish("latest", "0.1.0")
      mkdirSync(installDir, { recursive: true })
      writeFileSync(dest(), "my notes\n")
      const r = await install({ env: { SECRETS_OVERWRITE: "1" } })
      expect(r.code).toBe(0)
      expect(r.stderr).toContain("warning: replacing")
      expect(installedVersion()).toBe("secrets v0.1.0")
    })
  })
})
