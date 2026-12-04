/**
 * Red team: scripts/install.sh, written by an independent reviewer attacking
 * the installer. It runs for real against a local release server
 * (SECRETS_DOWNLOAD_BASE, the script's only test hook) with fake release
 * assets: shell scripts that print a version, with real SHA256SUMS.
 */
import { execFileSync } from "node:child_process"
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
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest"
import { REPO_ROOT } from "../../support/e2e/harness.ts"
import {
  type FakeRelease,
  fakeBinary,
  runProcess,
  sha256,
  startFakeRelease,
  which,
} from "../../support/release/fake-release.ts"

const SCRIPT = join(REPO_ROOT, "scripts", "install.sh")
const SCRIPT_TEXT = readFileSync(SCRIPT)
const ASSET = `secrets-${process.platform}-${process.arch}`
const SHELL = which("dash") ?? "/bin/sh"

let release: FakeRelease
beforeAll(async () => {
  release = await startFakeRelease()
})
afterAll(() => release.close())

const publish = (dir: string, version: string) => {
  const body = fakeBinary(version)
  release.serve(`/releases/${dir}/${ASSET}`, body)
  release.serve(`/releases/${dir}/SHA256SUMS`, Buffer.from(`${sha256(body)}  ${ASSET}\n`))
}

let work = ""
beforeEach(() => {
  release.reset()
  work = mkdtempSync(join(tmpdir(), "secrets-rt-install-"))
  mkdirSync(join(work, "home"))
  mkdirSync(join(work, "tmp"))
  return () => rmSync(work, { recursive: true, force: true })
})

const run = (cmd: string, args: ReadonlyArray<string>, env: Record<string, string>) =>
  runProcess([cmd, ...args], {
    cwd: work,
    env: {
      PATH: process.env.PATH ?? "/usr/bin:/bin",
      HOME: join(work, "home"),
      TMPDIR: join(work, "tmp"),
      SECRETS_DOWNLOAD_BASE: release.base,
      ...env,
    },
  })

describe("install.sh", () => {
  it.runIf(ASSET === "secrets-linux-x64" || ASSET === "secrets-linux-arm64")(
    "install: `curl | sh -s -- v0.1.0` cut short at any byte never installs a version other than the pinned one (not even when cut right after `main`)",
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
    "install: with SECRETS_OVERWRITE=1 and a symlink to a directory at the destination, it refuses and leaves nothing (no hidden temp file) inside the link's target",
    async () => {
      publish("download/v0.1.0", "0.1.0")
      const bin = join(work, "home", ".local", "bin")
      const other = join(work, "elsewhere")
      mkdirSync(bin, { recursive: true })
      mkdirSync(other)
      symlinkSync(other, join(bin, "secrets"))
      const r = await run(SHELL, [SCRIPT, "v0.1.0"], { SECRETS_OVERWRITE: "1" })
      expect(r.code, r.stdout).toBe(1)
      expect(r.stderr).toMatch(/symbolic link/)
      expect(lstatSync(join(bin, "secrets")).isSymbolicLink()).toBe(true)
      expect(readdirSync(other)).toEqual([])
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
      const h = sha256(release.body(`/releases/download/v0.1.0/${ASSET}`))
      release.serve(`/releases/download/v0.1.0/SHA256SUMS`, Buffer.from(line(h)))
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
    release.serve(
      `/releases/download/v0.1.0/${ASSET}`,
      Buffer.from(`#!/bin/sh\ntouch ${JSON.stringify(ran)}\necho "secrets v0.1.0"\n`),
    )
    const r = await run(SHELL, [SCRIPT, "v0.1.0"], {})
    expect(r.code).not.toBe(0)
    expect(r.stderr).toMatch(/checksum mismatch/)
    expect(existsSync(ran)).toBe(false)
  })

  // Shell-level variables the script must neutralise still install the
  // published release; hostile versions and bases are refused before any download.
  it.each([
    ["IFS", { IFS: "s/" }, "installs"],
    ["CDPATH", { CDPATH: "/" }, "installs"],
    ["ENV (sh startup file)", { ENV: "/nonexistent/evil.sh" }, "installs"],
    ["a version with shell syntax", { SECRETS_VERSION: "v1.2.3$(touch pwned)" }, "refuses"],
    ["a version with a newline", { SECRETS_VERSION: "v1.2.3\nv0.2.0" }, "refuses"],
    [
      "a base with a fragment that hides the path",
      { SECRETS_DOWNLOAD_BASE: "https://example.invalid#" },
      "refuses",
    ],
    [
      "a base with userinfo and no port",
      { SECRETS_DOWNLOAD_BASE: "http://127.0.0.1@example.invalid/" },
      "refuses",
    ],
  ] as const)(
    "install: hostile %s does not run code or fetch from elsewhere (it %s)",
    async (_label, env, outcome) => {
      publish("download/v0.1.0", "0.1.0")
      publish("latest/download", "0.1.0")
      const r = await run(SHELL, [SCRIPT], env)
      expect(existsSync(join(work, "pwned"))).toBe(false)
      if (outcome === "installs") {
        expect(r.code, r.stderr).toBe(0)
        expect(
          execFileSync(join(work, "home", ".local", "bin", "secrets"), ["--version"], {
            encoding: "utf8",
          }),
        ).toMatch(/^secrets v0\.1\.0/)
      } else {
        expect(r.code, r.stdout).toBe(1)
        expect(release.requests).toEqual([])
        expect(existsSync(join(work, "home", ".local", "bin", "secrets"))).toBe(false)
      }
    },
  )

  it.each([
    "http://127.0.0.1:x@example.invalid/releases",
    "http://localhost:80@example.invalid/releases",
  ])(
    "install: SECRETS_DOWNLOAD_BASE=%s (userinfo hiding another host) is refused as not https before any download",
    async (hostileBase) => {
      const r = await run(SHELL, [SCRIPT, "v0.1.0"], { SECRETS_DOWNLOAD_BASE: hostileBase })
      expect(r.code).not.toBe(0)
      // Refused up front, not after trying example.invalid over plain http.
      expect(r.stderr).toMatch(/must be an https URL/)
    },
  )
})
