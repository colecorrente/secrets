/**
 * Red team: scripts/install.sh, written by an independent reviewer attacking
 * the installer. It runs for real against a local release server
 * (SECRETS_DOWNLOAD_BASE) with fake release assets: shell scripts that print a
 * version, with real SHA256SUMS. The section on SECRETS_DOWNLOAD_URL was
 * written by the author of that setting.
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
    ["a directory", "mkdir"],
    ["a link to a directory", "ln -s ../../../elsewhere"],
  ])(
    "install: %s put at the destination just before the last move is noticed: it fails, and the binary is left nowhere",
    async (_, plant) => {
      publish("download/v0.1.0", "0.1.0")
      const bin = join(work, "home", ".local", "bin")
      const elsewhere = join(work, "elsewhere")
      const shims = join(work, "shims")
      for (const d of [elsewhere, shims]) mkdirSync(d)
      // The first `mv` whose target is the destination finds it taken.
      writeFileSync(
        join(shims, "mv"),
        `#!/bin/sh
for to; do :; done
if [ "$to" = "${bin}/secrets" ]; then ${plant} "$to"; fi
exec ${which("mv")} "$@"
`,
        { mode: 0o755 },
      )
      const r = await run(SHELL, [SCRIPT, "v0.1.0"], { PATH: `${shims}:${process.env.PATH}` })
      expect(r.code, r.stdout).toBe(1)
      expect(r.stderr).toMatch(/changed while installing; the binary was not installed/)
      expect(r.stdout).not.toMatch(/Installed/)
      const left = (d: string): Array<string> => (existsSync(d) ? readdirSync(d) : [])
      expect(left(bin).filter((f) => f !== "secrets")).toEqual([])
      expect([left(join(bin, "secrets")), left(elsewhere)]).toEqual([[], []])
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

describe("install.sh: SECRETS_DOWNLOAD_URL (one folder)", () => {
  const dest = () => join(work, "home", ".local", "bin", "secrets")
  const from = (url: string) => ({ SECRETS_DOWNLOAD_BASE: "", SECRETS_DOWNLOAD_URL: url })

  /** A folder with `body` as this platform's binary and a matching SHA256SUMS. */
  const folderWith = (body: Buffer, name = "build") => {
    const folder = join(work, name)
    mkdirSync(folder)
    writeFileSync(join(folder, ASSET), body, { mode: 0o755 })
    writeFileSync(join(folder, "SHA256SUMS"), `${sha256(body)}  ${ASSET}\n`)
    return folder
  }
  const expectNothingInstalled = () => {
    expect(existsSync(dest())).toBe(false)
    expect(readdirSync(join(work, "tmp"))).toEqual([])
  }

  it("install: a local binary changed after SHA256SUMS was written is never run, and an installed secrets stays as it was", async () => {
    const folder = folderWith(fakeBinary("0.2.0"))
    const ran = join(work, "ran")
    writeFileSync(join(folder, ASSET), fakeBinary("0.2.0", `touch ${JSON.stringify(ran)}\n`))
    const r = await run(SHELL, [SCRIPT], from(`file://${folder}`))
    expect(r.code).toBe(1)
    expect(r.stderr).toMatch(/checksum mismatch/)
    expectNothingInstalled()

    mkdirSync(join(work, "home", ".local", "bin"), { recursive: true })
    writeFileSync(dest(), fakeBinary("0.1.0"), { mode: 0o755 })
    const upgrade = await run(SHELL, [SCRIPT], {
      ...from(`file://${folder}`),
      SECRETS_OVERWRITE: "1",
    })
    expect(upgrade.code).toBe(1)
    expect(readFileSync(dest())).toEqual(fakeBinary("0.1.0"))
    expect(readdirSync(join(work, "home", ".local", "bin"))).toEqual(["secrets"])
    expect(existsSync(ran)).toBe(false)
  })

  // Each names, or could be read as naming, the good build in `work/build`
  // or a server: only the exact forms the header documents are taken.
  it.each([
    ["a host", (dir: string) => `file://evil.example${dir}`],
    ["localhost as the host", (dir: string) => `file://localhost${dir}`],
    ["no path", () => "file://"],
    ["the root folder", () => "file:///"],
    ["a relative path", () => "file://build"],
    ["one slash after the scheme", (dir: string) => `file:${dir}`],
    ["an upper-case scheme", (dir: string) => `FILE://${dir}`],
    ["a path without a scheme", (dir: string) => dir],
    ["a `..` part", (dir: string) => `file://${dir}/../build`],
    ["a `..` part at the end", (dir: string) => `file://${dir}/x/..`],
    ["a `.` part", (dir: string) => `file://${dir}/.`],
    ["an empty part", (dir: string) => `file:///${dir}`],
    ["a newline", (dir: string) => `file://${dir}\n`],
    ["a newline before another URL", (dir: string) => `file://${dir}\nhttps://evil.example`],
    ["an escape sequence", (dir: string) => `file://${dir}\u001B[2K`],
    ["leading whitespace", (dir: string) => ` file://${dir}`],
    ["plain http to another host", () => "http://example.invalid/build"],
    ["userinfo hiding another host", () => "http://127.0.0.1:80@example.invalid/build"],
    ["a query", () => "https://example.invalid/build?x"],
    ["another scheme", () => "ftp://127.0.0.1/build"],
  ])(
    "install: a SECRETS_DOWNLOAD_URL with %s is refused before anything is fetched",
    async (_label, hostile) => {
      const folder = folderWith(fakeBinary("0.1.0"))
      const r = await run(SHELL, [SCRIPT], from(hostile(folder)))
      expect(r.code, r.stdout).toBe(1)
      expect(r.stderr).toMatch(/SECRETS_DOWNLOAD_URL (must be|with file:\/\/ must be)/)
      expect(r.stderr).not.toContain("\u001B")
      expect(r.stdout).toBe("")
      expect(release.requests).toEqual([])
      expectNothingInstalled()
    },
  )

  it("install: through links to the folder and the binary, a regular file with the checked bytes is installed", async () => {
    const body = fakeBinary("0.1.0")
    const real = folderWith(body, "real")
    const linked = join(work, "linked")
    mkdirSync(linked)
    symlinkSync(join(real, ASSET), join(linked, ASSET))
    symlinkSync(join(real, "SHA256SUMS"), join(linked, "SHA256SUMS"))
    symlinkSync(linked, join(work, "link"))
    const r = await run(SHELL, [SCRIPT], from(`file://${join(work, "link")}`))
    expect(r.code, r.stderr).toBe(0)
    expect(lstatSync(dest()).isFile()).toBe(true)
    expect(readFileSync(dest())).toEqual(body)
    expect(readFileSync(join(real, ASSET))).toEqual(body)
  })

  it("install: a local binary swapped after its check does not reach the destination: the checked copy is installed", async () => {
    const source = join(work, "build", ASSET)
    // Runs during the --version check, after the checksum: swaps the source.
    const body = fakeBinary("0.1.0", `echo swapped >${JSON.stringify(source)}\n`)
    const r = await run(SHELL, [SCRIPT], from(`file://${folderWith(body)}`))
    expect(r.code, r.stderr).toBe(0)
    expect(readFileSync(source, "utf8")).toBe("swapped\n")
    expect(readFileSync(dest())).toEqual(body)
  })

  it.each([
    ["a named pipe (it would hang)", (path: string) => execFileSync("mkfifo", [path])],
    ["a directory", (path: string) => mkdirSync(path)],
    ["a dangling link", (path: string) => symlinkSync("/nonexistent", path)],
    ["an empty file", (path: string) => writeFileSync(path, "")],
  ])("install: %s in place of the local binary is refused", async (_label, make) => {
    const folder = folderWith(fakeBinary("0.1.0"))
    rmSync(join(folder, ASSET))
    make(join(folder, ASSET))
    const r = await run(SHELL, [SCRIPT], from(`file://${folder}`))
    expect(r.code).toBe(1)
    expect(r.stderr).toContain(`could not download ${ASSET}`)
    expectNothingInstalled()
  })

  it("install: a release server that redirects to a local file is not followed", async () => {
    const folder = folderWith(fakeBinary("0.1.0"))
    for (const file of ["SHA256SUMS", ASSET]) {
      release.routes.set(`/releases/latest/download/${file}`, {
        kind: "redirect",
        location: `file://${join(folder, file)}`,
      })
    }
    const r = await run(SHELL, [SCRIPT], {})
    expect(r.code).toBe(1)
    expect(release.requests).toEqual(["/releases/latest/download/SHA256SUMS"])
    expectNothingInstalled()
  })
})
