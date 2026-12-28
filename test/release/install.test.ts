/**
 * scripts/install.sh, run for real against a local HTTP server that serves
 * fake release assets (shell scripts that print a version, with real
 * SHA256SUMS). SECRETS_DOWNLOAD_BASE replaces the URL base and nothing else:
 * verification runs exactly as for GitHub. SECRETS_DOWNLOAD_URL (one folder,
 * local or not) is tested on its own, with the folder `bun run install:local`
 * makes (scripts/install-local.ts).
 *
 * Each run gets a sandbox PATH holding only the tools the script may use
 * (symlinks to the host's), so a dependency on anything else fails here.
 * Shells: dash and `bash --posix` when installed, else /bin/sh.
 */
import { execFileSync, spawnSync } from "node:child_process"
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
import { tmpdir } from "node:os"
import { join } from "node:path"
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest"
import { stage } from "../../scripts/install-local.ts"
import {
  type Exited,
  type FakeRelease,
  fakeBinary,
  type Route,
  runProcess,
  sha256,
  startFakeRelease,
  which,
} from "../support/release/fake-release.ts"

const ROOT = join(import.meta.dirname, "..", "..")
const SCRIPT = join(ROOT, "scripts", "install.sh")
const SCRIPT_TEXT = readFileSync(SCRIPT, "utf8")

/** Every external command install.sh is allowed to use. */
const ALLOWED = [
  "curl",
  "wget",
  "uname",
  "sha256sum",
  "shasum",
  "mktemp",
  "mkdir",
  "cp",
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

// ---------------------------------------------------------------------------
// The release server
// ---------------------------------------------------------------------------

let release: FakeRelease
beforeAll(async () => {
  release = await startFakeRelease()
})
afterAll(() => release.close())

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
  for (const [name, body] of files) release.serve(`${dirFor(tag)}/${name}`, body)
  for (const [name, route] of Object.entries(override)) {
    release.routes.set(
      `${dirFor(tag)}/${name}`,
      Buffer.isBuffer(route) ? { kind: "body", body: route } : route,
    )
  }
}
const unpublish = (tag: string | "latest", name: string) =>
  release.routes.delete(`${dirFor(tag)}/${name}`)

// ---------------------------------------------------------------------------
// Running the installer
// ---------------------------------------------------------------------------

let work = ""
let home = ""
let tmp = ""
let installDir = ""

beforeEach(() => {
  release.reset()
  work = mkdtempSync(join(tmpdir(), "secrets-install-test-"))
  home = join(work, "home")
  tmp = join(work, "tmp")
  installDir = join(home, ".local", "bin")
  mkdirSync(home)
  mkdirSync(tmp)
})
afterEach(() => {
  release.reset()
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

const install = (options: RunOptions = {}): Promise<Exited> => {
  const tools = options.tools ?? [...HOST_TOOLS.keys()]
  const bin = sandboxBin(tools, options.uname)
  const shell = options.shell ?? SHELL
  const argv =
    options.stdin === undefined
      ? [...shell, SCRIPT, ...(options.args ?? [])]
      : [...shell, "-s", "--", ...(options.args ?? [])]
  const hook = options.onRequest
  return runProcess(argv, {
    cwd: work,
    env: {
      HOME: home,
      PATH: [bin, ...(options.extraPath ?? [])].join(":"),
      TMPDIR: tmp,
      SECRETS_DOWNLOAD_BASE: release.base,
      ...options.env,
    },
    stdin: options.stdin,
    detached: true,
    onSpawn: (pid) => {
      if (hook !== undefined) {
        release.onRequest = (path) => {
          if (path.endsWith(hook.suffix)) hook.act(pid)
        }
      }
    },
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
  it("install: is POSIX sh: parses under every available shell with -n", () => {
    for (const [name, shell] of SHELLS) {
      expect(() => execFileSync(shell[0]!, [...shell.slice(1), "-n", SCRIPT]), name).not.toThrow()
    }
  })

  it("install: calls main only on its last line, inside braces, and nothing runs before it", () => {
    const lines = SCRIPT_TEXT.trimEnd().split("\n")
    expect(lines.at(-1)).toBe('{ main "$@"; }')
    expect(lines.filter((l) => /^\{? ?main\b(?!\(\))/.test(l))).toEqual(['{ main "$@"; }'])
  })

  it("install: a script cut right after `main` (or anywhere in the last line) runs nothing, so a pinned install never becomes a latest one", async () => {
    publish("latest", "0.2.0")
    publish("v0.1.0", "0.1.0")
    const lastLine = SCRIPT_TEXT.trimEnd().lastIndexOf("\n") + 1
    const end = SCRIPT_TEXT.trimEnd().length
    for (let at = lastLine; at < end; at++) {
      const r = await install({ stdin: SCRIPT_TEXT.slice(0, at), args: ["v0.1.0"] })
      expect(
        release.requests,
        `cut at ${at}: ${JSON.stringify(SCRIPT_TEXT.slice(lastLine, at))}`,
      ).toEqual([])
      expect(r.code === 0 && existsSync(dest())).toBe(false)
      expectNothingInstalled()
    }
  })

  it("install: defines the repository exactly once, and a copy still holding the OWNER/ placeholder refuses to run", async () => {
    expect(SCRIPT_TEXT.match(/^SECRETS_REPO=/gm)).toHaveLength(1)
    // The shipped script names the real repository; a copy with the
    // placeholder (a fork before its owner edits it) must refuse to download.
    const placeholder = SCRIPT_TEXT.replace(/^SECRETS_REPO=.*$/m, 'SECRETS_REPO="OWNER/secrets"')
    expect(placeholder).not.toBe(SCRIPT_TEXT)
    publish("latest", "0.1.0")
    const r = await install({ stdin: placeholder, env: { SECRETS_DOWNLOAD_BASE: "" } })
    expect(r.code).toBe(1)
    expect(r.stderr).toContain("placeholder")
    expect(release.requests).toEqual([])
    expectNothingInstalled()
  })

  describe.each(SHELLS)("under %s", (_label, shell) => {
    it("install: happy path: installs the latest release for this platform", async () => {
      publish("latest", "0.1.0")
      const r = await install({ shell })
      expect(r.stderr).toBe("")
      expect(r.code).toBe(0)
      expect(installedVersion()).toBe("secrets v0.1.0")
      expect(lstatSync(dest()).mode & 0o777).toBe(0o755)
      expect(release.requests).toEqual([
        "/releases/latest/download/SHA256SUMS",
        `/releases/latest/download/${HOST_ASSET}`,
      ])
      expect(r.stdout).toContain(`Installed secrets v0.1.0 to ${dest()}`)
      // One next step, and what to read before relying on it.
      expect(r.stdout.slice(r.stdout.lastIndexOf("\nNext, "))).toMatch(
        /^\nNext, add the server to Claude Code \(--scope user: in all your projects\):\n {2}claude mcp add --scope user secrets -- \S+ mcp\n\nRead what .*:\n {2}https:\/\/\S+\/what-it-protects\.md\n$/,
      )
      expectClean()
    })

    it("install: checksum mismatch: refuses and installs nothing", async () => {
      publish("latest", "0.1.0", { [HOST_ASSET]: fakeBinary("0.1.0", "# tampered\n") })
      const r = await install({ shell })
      expect(r.code).toBe(1)
      expect(r.stderr).toContain("checksum mismatch")
      expectNothingInstalled()
    })
  })

  it("install: runs when piped to `sh -s` (curl | sh), with a pinned version as argument", async () => {
    publish("v0.2.0", "0.2.0")
    const r = await install({ stdin: SCRIPT_TEXT, args: ["v0.2.0"] })
    expect(r.code).toBe(0)
    expect(installedVersion()).toBe("secrets v0.2.0")
  })

  it("install: a truncated script runs nothing: no request, nothing installed", async () => {
    publish("latest", "0.1.0")
    const lastLine = SCRIPT_TEXT.trimEnd().lastIndexOf("\n")
    for (const at of [200, 1500, SCRIPT_TEXT.length >> 1, lastLine - 10, lastLine]) {
      await install({ stdin: SCRIPT_TEXT.slice(0, at) })
      expect(release.requests, `cut at ${at}`).toEqual([])
      expectNothingInstalled()
    }
  })

  describe("pinned version", () => {
    it.each([
      ["SECRETS_VERSION=v0.2.0", { env: { SECRETS_VERSION: "v0.2.0" } }],
      ["SECRETS_VERSION=0.2.0 (v added)", { env: { SECRETS_VERSION: "0.2.0" } }],
      ["argument 0.2.0", { args: ["0.2.0"] }],
    ])("install: %s downloads from that release", async (_label, options: RunOptions) => {
      publish("latest", "0.3.0")
      publish("v0.2.0", "0.2.0")
      const r = await install(options)
      expect(r.code).toBe(0)
      expect(installedVersion()).toBe("secrets v0.2.0")
      expect(release.requests.every((p) => p.startsWith("/releases/download/v0.2.0/"))).toBe(true)
    })

    it("install: refuses a binary that reports a different version than requested", async () => {
      publish("v0.2.0", "0.1.0")
      const r = await install({ args: ["v0.2.0"] })
      expect(r.code).toBe(1)
      expect(r.stderr).toContain("asked for v0.2.0")
      expectNothingInstalled()
    })

    it.each(["latest", "v1.2", "v1.2.3/../../x", "v1.2.3?x", "v1.2.3 x"])(
      "install: refuses the malformed version %j without any request",
      async (version) => {
        const r = await install({ args: [version] })
        expect(r.code).toBe(1)
        expect(release.requests).toEqual([])
        expectNothingInstalled()
      },
    )

    it("install: refuses an unpublished version", async () => {
      publish("latest", "0.1.0")
      const r = await install({ args: ["v9.9.9"] })
      expect(r.code).toBe(1)
      expect(r.stderr).toContain("could not download SHA256SUMS")
      expectNothingInstalled()
    })
  })

  describe("download failures (fail closed)", () => {
    it("install: missing asset for this platform (404)", async () => {
      publish("latest", "0.1.0")
      unpublish("latest", HOST_ASSET)
      const r = await install()
      expect(r.code).toBe(1)
      expect(r.stderr).toContain(`could not download ${HOST_ASSET}`)
      expectNothingInstalled()
    })

    it("install: missing SHA256SUMS (404): does not even fetch the binary", async () => {
      publish("latest", "0.1.0")
      unpublish("latest", "SHA256SUMS")
      const r = await install()
      expect(r.code).toBe(1)
      expect(release.requests).toEqual(["/releases/latest/download/SHA256SUMS"])
      expectNothingInstalled()
    })

    it("install: SHA256SUMS without an entry for this platform", async () => {
      publish("latest", "0.1.0", { SHA256SUMS: Buffer.from(`${"a".repeat(64)}  secrets-other\n`) })
      const r = await install()
      expect(r.code).toBe(1)
      expect(r.stderr).toContain(`0 entries for ${HOST_ASSET}`)
      expectNothingInstalled()
    })

    it("install: SHA256SUMS with two entries for this platform", async () => {
      const body = fakeBinary("0.1.0")
      const line = `${sha256(body)}  ${HOST_ASSET}\n`
      publish("latest", "0.1.0", { SHA256SUMS: Buffer.from(line + line) })
      const r = await install()
      expect(r.code).toBe(1)
      expect(r.stderr).toContain(`2 entries for ${HOST_ASSET}`)
      expectNothingInstalled()
    })

    it("install: SHA256SUMS entry that is not a digest", async () => {
      publish("latest", "0.1.0", { SHA256SUMS: Buffer.from(`${"A".repeat(64)}  ${HOST_ASSET}\n`) })
      const r = await install()
      expect(r.code).toBe(1)
      expect(r.stderr).toContain("not a SHA-256 digest")
      expectNothingInstalled()
    })

    it("install: an HTML error page (status 200) instead of the files", async () => {
      const html = Buffer.from("<!doctype html><html><body>Rate limited</body></html>\n")
      publish("latest", "0.1.0", { SHA256SUMS: html, [HOST_ASSET]: html })
      const r = await install()
      expect(r.code).toBe(1)
      expect(r.stderr).toContain("may not be a checksum file")
      expectNothingInstalled()
    })

    it("install: an HTML page instead of the binary only", async () => {
      publish("latest", "0.1.0", { [HOST_ASSET]: Buffer.from("<html>error</html>\n") })
      const r = await install()
      expect(r.code).toBe(1)
      expect(r.stderr).toContain("checksum mismatch")
      expectNothingInstalled()
    })

    it("install: an empty file", async () => {
      publish("latest", "0.1.0", { [HOST_ASSET]: Buffer.alloc(0) })
      const r = await install()
      expect(r.code).toBe(1)
      expect(r.stderr).toContain(`could not download ${HOST_ASSET}`)
      expectNothingInstalled()
    })

    it("install: a server error (500)", async () => {
      publish("latest", "0.1.0", { [HOST_ASSET]: { kind: "status", status: 500 } })
      const r = await install()
      expect(r.code).toBe(1)
      expectNothingInstalled()
    })

    it("install: a truncated file served whole (checksum mismatch)", async () => {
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

    it.for([
      ["curl", ["curl"]],
      ["wget", ["wget"]],
    ] as const)(
      "install: a connection dropped mid-download (%s)",
      async ([_label, fetcher], { skip }) => {
        if (!has(fetcher[0])) skip(`the host has no ${fetcher[0]}`)
        const body = fakeBinary("0.1.0", `# ${"x".repeat(4000)}\n`)
        const tools = [...HOST_TOOLS.keys()].filter((t) => t !== "curl" && t !== "wget")
        publish("latest", "0.1.0", {
          SHA256SUMS: Buffer.from(`${sha256(body)}  ${HOST_ASSET}\n`),
          [HOST_ASSET]: { kind: "cut", body },
        })
        const r = await install({ tools: [...tools, ...fetcher] })
        expect(r.code).toBe(1)
        expectNothingInstalled()
      },
    )

    it("install: refuses a non-https download base", async () => {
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

    it("install: Ctrl-C during the download: exits, removes its temporary files", async () => {
      publish("latest", "0.1.0", { [HOST_ASSET]: { kind: "hang" } })
      const r = await install({
        onRequest: { suffix: `/${HOST_ASSET}`, act: (pid) => process.kill(-pid, "SIGINT") },
      })
      expect(r.code === 130 || r.signal === "SIGINT").toBe(true)
      expectNothingInstalled()
    })
  })

  describe("SECRETS_DOWNLOAD_URL (one folder, used as it is)", () => {
    const HOST = `${process.platform}-${process.arch}`
    const from = (url: string) => ({ SECRETS_DOWNLOAD_BASE: "", SECRETS_DOWNLOAD_URL: url })
    const without = (...names: Array<string>) =>
      [...HOST_TOOLS.keys()].filter((t) => !names.includes(t))

    /** `dist/local/` as `bun run install:local` makes it, holding a fake binary. */
    const localBuild = (version: string, name = "local", sign?: (path: string) => void) => {
      const built = join(work, "built")
      writeFileSync(built, fakeBinary(version))
      const folder = join(work, name)
      stage(built, folder, HOST, sign)
      return folder
    }

    it.each(SHELLS)(
      "install: under %s, a local folder with an odd name installs without any network tool",
      async (_label, shell) => {
        const folder = localBuild(
          "0.1.0",
          "my builds; $(touch pwned) `x` 'q' \"q\" %20 * caf\u00E9",
        )
        const r = await install({
          shell,
          env: from(`file://${folder}/`),
          tools: without("curl", "wget"),
        })
        expect(r.stderr).toBe("")
        expect(r.code).toBe(0)
        expect(r.stdout).toContain(`from file://${folder}/`)
        expect(installedVersion()).toBe("secrets v0.1.0")
        expect(lstatSync(dest()).mode & 0o777).toBe(0o755)
        expect(release.requests).toEqual([])
        expect(existsSync(join(work, "pwned"))).toBe(false)
        expect(readdirSync(folder).sort()).toEqual(["SHA256SUMS", HOST_ASSET])
        expectClean()
      },
    )

    it("install: a URL is used as it is: no release path is added, with or without a version", async () => {
      const body = fakeBinary("0.2.0")
      release.serve(`/mirror/${HOST_ASSET}`, body)
      release.serve("/mirror/SHA256SUMS", Buffer.from(`${sha256(body)}  ${HOST_ASSET}\n`))
      const env = from(release.base.replace(/releases$/, "mirror"))
      const paths = ["/mirror/SHA256SUMS", `/mirror/${HOST_ASSET}`]
      expect((await install({ env })).code).toBe(0)
      expect((await install({ env, args: ["v0.2.0"] })).code).toBe(0)
      expect(release.requests).toEqual([...paths, ...paths])
      expect(installedVersion()).toBe("secrets v0.2.0")
    })

    it("install: a version given with a folder is the one the binary must report", async () => {
      const env = from(`file://${localBuild("0.1.0")}`)
      const other = await install({ env: { ...env, SECRETS_VERSION: "v0.2.0" } })
      expect(other.code).toBe(1)
      expect(other.stderr).toContain("asked for v0.2.0 but the binary reports 'secrets v0.1.0'")
      expectNothingInstalled()
      expect((await install({ env, args: ["0.1.0"] })).code).toBe(0)
    })

    it("install: refuses SECRETS_DOWNLOAD_URL together with SECRETS_DOWNLOAD_BASE, before any download", async () => {
      publish("latest", "0.1.0")
      const url = `file://${localBuild("0.1.0")}`
      const r = await install({
        env: { SECRETS_DOWNLOAD_BASE: release.base, SECRETS_DOWNLOAD_URL: url },
      })
      expect(r.code).toBe(1)
      expect(r.stderr).toContain("set SECRETS_DOWNLOAD_URL or SECRETS_DOWNLOAD_BASE, not both")
      expect(release.requests).toEqual([])
      expectNothingInstalled()
    })

    it("install: an empty SECRETS_DOWNLOAD_URL is unset, and a release install never needs cp", async () => {
      publish("latest", "0.1.0")
      const r = await install({ env: { SECRETS_DOWNLOAD_URL: "" }, tools: without("cp") })
      expect(r.stderr).toBe("")
      expect(r.code).toBe(0)
      expect(release.requests[0]).toBe("/releases/latest/download/SHA256SUMS")
    })

    it("install: a local folder still needs a checksum tool, SHA256SUMS and a build for this platform", async () => {
      const folder = localBuild("0.1.0")
      const env = from(`file://${folder}`)
      const noTool = await install({ env, tools: without("sha256sum", "shasum") })
      expect(noTool.stderr).toContain("cannot verify the download, refusing to install")
      const noBuild = await install({ env, uname: ["Linux", "riscv64"] })
      expect(noBuild.stderr).toContain("unsupported CPU architecture")
      rmSync(join(folder, HOST_ASSET))
      const noAsset = await install({ env })
      expect(noAsset.stderr).toContain("no build for this platform in that folder?")
      rmSync(join(folder, "SHA256SUMS"))
      const noSums = await install({ env })
      expect(noSums.stderr).toContain("could not download SHA256SUMS")
      expect([noTool, noBuild, noAsset, noSums].map((r) => r.code)).toEqual([1, 1, 1, 1])
      expectNothingInstalled()
    })

    it("install: a local build replaces a previous secrets, never another program", async () => {
      mkdirSync(installDir, { recursive: true })
      writeFileSync(dest(), "#!/bin/sh\necho 'other tool 1.0'\n", { mode: 0o755 })
      const env = from(`file://${localBuild("0.2.0")}`)
      const refused = await install({ env })
      expect(refused.code).toBe(1)
      expect(refused.stderr).toContain("is not a secrets binary")
      expect(readFileSync(dest(), "utf8")).toContain("other tool")
      writeFileSync(dest(), fakeBinary("0.1.0"))
      const replaced = await install({ env })
      expect(replaced.code).toBe(0)
      expect(replaced.stdout).toContain("Replaced secrets v0.1.0 with secrets v0.2.0")
      expectClean()
    })

    it("install: the folder install:local makes holds only this build, summed after signing", async () => {
      const folder = join(work, "local")
      mkdirSync(folder)
      writeFileSync(join(folder, "secrets-stale-asset"), "old")
      localBuild("0.1.0", "local", (path) => writeFileSync(path, fakeBinary("0.1.0", "# signed\n")))
      expect(readdirSync(folder).sort()).toEqual(["SHA256SUMS", HOST_ASSET])
      expect(readFileSync(join(folder, "SHA256SUMS"), "utf8")).toBe(
        `${sha256(fakeBinary("0.1.0", "# signed\n"))}  ${HOST_ASSET}\n`,
      )
      expect((await install({ env: from(`file://${folder}`) })).code).toBe(0)
      expect(readFileSync(dest(), "utf8")).toContain("# signed")
    })
  })

  describe("platform detection", () => {
    it.each([
      [["Linux", "x86_64"], "secrets-linux-x64"],
      [["Linux", "aarch64"], "secrets-linux-arm64"],
      [["Darwin", "arm64"], "secrets-darwin-arm64"],
      [["Darwin", "x86_64"], "secrets-darwin-x64"],
    ] as const)("install: uname %j selects %s", async (uname, asset) => {
      publish("latest", "0.1.0")
      const r = await install({ uname })
      expect(r.code).toBe(0)
      expect(release.requests).toContain(`/releases/latest/download/${asset}`)
    })

    it.each([
      ["FreeBSD", "amd64", "unsupported operating system: FreeBSD"],
      ["MINGW64_NT-10.0", "x86_64", "unsupported operating system"],
      ["Linux", "riscv64", "unsupported CPU architecture: riscv64"],
      ["Linux", "armv7l", "unsupported CPU architecture: armv7l"],
      ["Darwin", "i386", "unsupported CPU architecture: i386"],
    ])("install: refuses %s/%s before any download", async (os, arch, message) => {
      publish("latest", "0.1.0")
      const r = await install({ uname: [os, arch] })
      expect(r.code).toBe(1)
      expect(r.stderr).toContain(message)
      expect(release.requests).toEqual([])
      expectNothingInstalled()
    })

    it("install: refuses a binary that does not run here", async () => {
      const broken = Buffer.from("#!/nonexistent/interpreter\n")
      const sums = `${sha256(broken)}  ${HOST_ASSET}\n`
      publish("latest", "0.1.0", { SHA256SUMS: Buffer.from(sums), [HOST_ASSET]: broken })
      const r = await install()
      expect(r.code).toBe(1)
      expect(r.stderr).toContain("does not run on this machine")
      expect(r.stderr).not.toContain("TMPDIR")
      expectNothingInstalled()
    })

    /** What the installer says when nothing can run in its temporary folder. */
    const expectNoexec = (r: Exited, folder: string) => {
      expect(r.stderr).toBe(
        `secrets install: error: programs cannot run in the temporary folder ${folder} ` +
          "(mounted noexec?), so the binary could not be checked.\n" +
          "secrets install: error: set TMPDIR to a folder where they can, for example: " +
          'curl ... | TMPDIR="$HOME" sh\n' +
          "secrets install: error: nothing was installed.\n",
      )
      expect(r.code).toBe(1)
      expectNothingInstalled()
    }

    it("install: a temporary folder where nothing can run is named as the reason, not the binary, and TMPDIR helps", async () => {
      publish("latest", "0.1.0")
      // A `chmod` that sets nothing: running a file then fails as on a noexec mount (EACCES).
      const tools = [...HOST_TOOLS.keys()].filter((name) => name !== "chmod")
      const bin = join(work, "no-chmod")
      mkdirSync(bin)
      writeFileSync(join(bin, "chmod"), "#!/bin/sh\n", { mode: 0o755 })
      expectNoexec(await install({ tools, extraPath: [bin] }), tmp)

      const r = await install({ env: { TMPDIR: home } })
      expect(r.code).toBe(0)
      expect(installedVersion()).toBe("secrets v0.1.0")
    })

    it("install: TMPDIR is the temporary folder also where mktemp by itself ignores it, as on macOS", async () => {
      publish("latest", "0.1.0")
      const bin = join(work, "macos-mktemp")
      mkdirSync(bin)
      const mktemp = `#!/bin/sh\nunset TMPDIR\nexec ${HOST_TOOLS.get("mktemp")} "$@"\n`
      writeFileSync(join(bin, "mktemp"), mktemp, { mode: 0o755 })
      writeFileSync(join(bin, "chmod"), "#!/bin/sh\n", { mode: 0o755 })
      const tools = [...HOST_TOOLS.keys()].filter((name) => name !== "chmod" && name !== "mktemp")
      expectNoexec(await install({ tools, extraPath: [bin] }), tmp)
    })

    it("install: what it deletes at the end is only ever a folder that mktemp made for it, never TMPDIR itself", async () => {
      expect(SCRIPT_TEXT.match(/^ *(?:[^#\n]*[ ;])?tmp=.*$/gm)?.map((line) => line.trim())).toEqual(
        [
          'tmp=""',
          `tmp=$(mktemp -d "\${tmp_parent%/}/secrets-install.XXXXXX") || die "mktemp failed"`,
        ],
      )
      publish("latest", "0.1.0")
      const bin = join(work, "failing-mktemp")
      mkdirSync(bin)
      // Fails, and the whole group is told to end meanwhile.
      const mktemp = "#!/bin/sh\ntrap '' TERM\nkill -TERM 0\nexit 1\n"
      writeFileSync(join(bin, "mktemp"), mktemp, { mode: 0o755 })
      const tools = [...HOST_TOOLS.keys()].filter((name) => name !== "mktemp")
      const kept = join(tmp, "of-the-user")
      writeFileSync(kept, "")
      expect((await install({ tools, extraPath: [bin] })).code).not.toBe(0)
      expect(existsSync(kept)).toBe(true)
      rmSync(kept)
      expectNothingInstalled()
    })

    // Needs a user namespace, which some systems do not allow.
    const inNamespace = ["unshare", "--user", "--map-root-user", "--mount", "sh", "-c"]
    const mount = 'mount -t tmpfs -o noexec none "$TMPDIR" && exec "$@"'
    const canMount =
      process.platform === "linux" &&
      spawnSync(inNamespace[0]!, [...inNamespace.slice(1), mount, "sh", "true"], {
        env: { PATH: process.env.PATH, TMPDIR: "/mnt" },
      }).status === 0
    it.runIf(canMount)("install: the same on a folder that is mounted noexec", async () => {
      publish("latest", "0.1.0")
      const shell = [which("unshare")!, ...inNamespace.slice(1, 4)]
      const run = `PATH=${process.env.PATH} mount -t tmpfs -o noexec none "$TMPDIR" && exec "$@"`
      expectNoexec(
        await install({ shell: [...shell, which("sh")!, "-c", run, "sh", ...SHELL] }),
        tmp,
      )
    })
  })

  describe("tools", () => {
    const without = (...names: Array<string>) =>
      [...HOST_TOOLS.keys()].filter((t) => !names.includes(t))

    it.for([
      ["curl only", ["wget"], "curl"],
      ["wget only", ["curl"], "wget"],
      ["sha256sum only", ["shasum"], "sha256sum"],
      ["shasum only", ["sha256sum"], "shasum"],
    ] as const)("install: works with %s", async ([_label, removed, needed], { skip }) => {
      if (!has(needed)) skip(`the host has no ${needed}`)
      publish("latest", "0.1.0")
      const r = await install({ tools: without(...removed) })
      expect(r.stderr).toBe("")
      expect(r.code).toBe(0)
      expect(installedVersion()).toBe("secrets v0.1.0")
    })

    it("install: refuses without a checksum tool, before downloading anything", async () => {
      publish("latest", "0.1.0")
      const r = await install({ tools: without("sha256sum", "shasum") })
      expect(r.code).toBe(1)
      expect(r.stderr).toContain("cannot verify the download, refusing to install")
      expect(release.requests).toEqual([])
      expectNothingInstalled()
    })

    it("install: refuses without curl and wget", async () => {
      const r = await install({ tools: without("curl", "wget") })
      expect(r.code).toBe(1)
      expect(r.stderr).toContain("neither curl nor wget")
      expectNothingInstalled()
    })
  })

  describe("destination", () => {
    it("install: defaults to ~/.local/bin, creating it, and prints a PATH hint when it is not on PATH", async () => {
      publish("latest", "0.1.0")
      const r = await install()
      expect(r.code).toBe(0)
      expect(existsSync(dest())).toBe(true)
      expect(r.stdout).toContain(`export PATH="${installDir}:$PATH"`)
      expect(r.stdout).toContain(`claude mcp add --scope user secrets -- ${dest()} mcp`)
    })

    it("install: no PATH hint, and the short command, when the directory is on PATH", async () => {
      publish("latest", "0.1.0")
      mkdirSync(installDir, { recursive: true })
      const r = await install({ extraPath: [installDir] })
      expect(r.code).toBe(0)
      expect(r.stdout).not.toContain("not on your PATH")
      expect(r.stdout).toContain("claude mcp add --scope user secrets -- secrets mcp")
    })

    it("install: SECRETS_INSTALL_DIR overrides it", async () => {
      publish("latest", "0.1.0")
      const other = join(work, "opt", "bin")
      const r = await install({ env: { SECRETS_INSTALL_DIR: other } })
      expect(r.code).toBe(0)
      expect(existsSync(join(other, "secrets"))).toBe(true)
      expect(existsSync(dest())).toBe(false)
    })

    it("install: refuses a relative SECRETS_INSTALL_DIR", async () => {
      const r = await install({ env: { SECRETS_INSTALL_DIR: "bin" } })
      expect(r.code).toBe(1)
      expect(r.stderr).toContain("not an absolute path")
    })

    it("install: replaces a previous secrets binary and says so", async () => {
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
    ])(
      "install: refuses to overwrite %s, and leaves it untouched",
      async (_label, content, mode) => {
        publish("latest", "0.1.0")
        mkdirSync(installDir, { recursive: true })
        writeFileSync(dest(), content, { mode })
        const r = await install()
        expect(r.code).toBe(1)
        expect(r.stderr).toContain("is not a secrets binary")
        expect(readFileSync(dest(), "utf8")).toBe(content)
        expectClean()
      },
    )

    it("install: refuses to replace a symlink, even one to a secrets binary", async () => {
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
      "install: refuses a symlink to %s at the destination even with SECRETS_OVERWRITE=1, and leaves nothing behind",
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

    it("install: refuses a directory in the way, even with SECRETS_OVERWRITE=1", async () => {
      publish("latest", "0.1.0")
      mkdirSync(dest(), { recursive: true })
      const r = await install({ env: { SECRETS_OVERWRITE: "1" } })
      expect(r.code).toBe(1)
      expect(lstatSync(dest()).isDirectory()).toBe(true)
      expectClean()
    })

    it("install: SECRETS_OVERWRITE=1 replaces another file, with a warning", async () => {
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
