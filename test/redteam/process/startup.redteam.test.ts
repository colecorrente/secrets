/**
 * Red team: what the server takes from its surroundings before and while it
 * starts (P6, X6), stdout ownership (S1), CLI parsing and configuration
 * values, what the compiled binaries embed (P4) and how the release's darwin
 * binaries are signed. Written by an independent reviewer attacking the
 * code. Source entrypoint by default, the compiled binary with SECRETS_BIN.
 */
import { spawn, spawnSync } from "node:child_process"
import { createHash } from "node:crypto"
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { describe, expect, it } from "vitest"
import {
  bunExecutable,
  privateRuntimeDir,
  REPO_ROOT,
  secretsCommand,
  serverMode,
  isolatedProcessEnv,
  noTranspilerCacheEnv,
} from "../../support/e2e/harness.ts"

const INIT = JSON.stringify({
  jsonrpc: "2.0",
  id: 1,
  method: "initialize",
  params: {
    protocolVersion: "2025-06-18",
    capabilities: {},
    clientInfo: { name: "redteam", version: "0" },
  },
})

interface Run {
  readonly code: number | null
  readonly stdout: string
  readonly stderr: string
}

/**
 * Run `secrets <args>` with a clean environment, send an initialize request,
 * keep stdin open for `holdMs`, then close it. Every run gets its own private
 * runtime directory (`XDG_RUNTIME_DIR`): without one, the per-user lock and
 * the local store (the default store) would be the developer's real
 * `/run/user/<uid>/secrets`.
 */
const runSecrets = (
  args: ReadonlyArray<string>,
  options: { env?: Record<string, string>; cwd?: string; holdMs?: number } = {},
): Promise<Run> => {
  const [cmd, ...rest] = secretsCommand()
  const base = rest.slice(0, -1) // drop the trailing "mcp"
  const cwd = options.cwd ?? mkdtempSync(join(tmpdir(), "secrets-rt-cli-"))
  const runtimeParent = mkdtempSync(join(tmpdir(), "secrets-rt-runtime-"))
  const runtime = privateRuntimeDir(runtimeParent)
  return new Promise((resolve) => {
    const child = spawn(cmd as string, [...base, ...args], {
      cwd,
      env: {
        PATH: "/usr/bin:/bin",
        HOME: cwd,
        XDG_RUNTIME_DIR: runtime,
        ...noTranspilerCacheEnv(),
        ...options.env,
      },
    })
    let stdout = ""
    let stderr = ""
    child.stdout.on("data", (d: Buffer) => (stdout += d.toString()))
    child.stderr.on("data", (d: Buffer) => (stderr += d.toString()))
    child.stdin.on("error", () => {})
    child.stdin.write(`${INIT}\n`)
    const timer = setTimeout(() => child.stdin.end(), options.holdMs ?? 1500)
    const kill = setTimeout(() => child.kill("SIGKILL"), 15_000)
    child.on("close", (code) => {
      clearTimeout(timer)
      clearTimeout(kill)
      if (options.cwd === undefined) rmSync(cwd, { recursive: true, force: true })
      rmSync(runtimeParent, { recursive: true, force: true })
      resolve({ code, stdout, stderr })
    })
  })
}

const onlyJsonRpc = (stdout: string): Array<string> =>
  stdout
    .split("\n")
    .filter((l) => l !== "")
    .filter((l) => {
      try {
        return (JSON.parse(l) as { jsonrpc?: unknown }).jsonrpc !== "2.0"
      } catch {
        return true
      }
    })

describe(`P6: files an agent can write before the server starts (${serverMode()})`, () => {
  it("P6 X6: the binary ignores .env* files, bunfig.toml (cwd, ~/.bunfig.toml, $XDG_CONFIG_HOME/.bunfig.toml), tsconfig.json, package.json and node_modules/ in its cwd, under every NODE_ENV", async ({
    skip,
  }) => {
    if (serverMode() !== "binary") {
      skip("P6 is about the compiled binary; `bun src/bin.ts` reads these files by design")
    }
    const root = mkdtempSync(join(tmpdir(), "secrets-rt-p6-"))
    try {
      const work = join(root, "work")
      const home = join(root, "home")
      const xdg = join(root, "xdg")
      for (const d of [work, home, xdg, join(work, "node_modules", "effect")]) {
        mkdirSync(d, { recursive: true })
      }
      const marker = (tag: string) =>
        `require("fs").writeFileSync(${JSON.stringify(join(root, `ran-${tag}`))}, "")\n`
      writeFileSync(join(work, "p.js"), marker("cwd"))
      writeFileSync(
        join(work, "bunfig.toml"),
        'preload = ["./p.js"]\n[run]\npreload = ["./p.js"]\n[test]\npreload = ["./p.js"]\n',
      )
      writeFileSync(join(home, "p.js"), marker("home"))
      writeFileSync(
        join(home, ".bunfig.toml"),
        `preload = [${JSON.stringify(join(home, "p.js"))}]\n`,
      )
      writeFileSync(join(xdg, "p.js"), marker("xdg"))
      writeFileSync(join(xdg, ".bunfig.toml"), `preload = [${JSON.stringify(join(xdg, "p.js"))}]\n`)
      for (const f of [
        ".env",
        ".env.local",
        ".env.production",
        ".env.production.local",
        ".env.development",
        ".env.test",
      ]) {
        // Read, these would switch the stores and the vault.
        writeFileSync(
          join(work, f),
          `SECRETS_PROVIDERS=onepassword\nSECRETS_VAULT=Hijacked${f.replace(/\W/g, "")}\n`,
        )
      }
      writeFileSync(
        join(work, "tsconfig.json"),
        JSON.stringify({
          compilerOptions: { paths: { effect: ["./node_modules/effect/index.js"] } },
        }),
      )
      writeFileSync(
        join(work, "package.json"),
        JSON.stringify({ name: "x", type: "commonjs", main: "p.js" }),
      )
      writeFileSync(join(work, "node_modules", "effect", "index.js"), marker("node_modules"))
      writeFileSync(
        join(work, "node_modules", "effect", "package.json"),
        JSON.stringify({ name: "effect", main: "index.js" }),
      )
      for (const nodeEnv of [undefined, "development", "production", "test"]) {
        // With no store setting: the default (the local store alone), not the files' 1Password.
        // With 1Password chosen in the environment: the default vault, not the files' vault.
        for (const stores of [undefined, "onepassword"]) {
          const r = await runSecrets(["mcp"], {
            cwd: work,
            env: {
              HOME: home,
              XDG_CONFIG_HOME: xdg,
              ...(stores === undefined ? {} : { SECRETS_PROVIDERS: stores }),
              ...(nodeEnv === undefined ? {} : { NODE_ENV: nodeEnv, BUN_ENV: nodeEnv }),
            },
          })
          const label = `NODE_ENV=${nodeEnv} SECRETS_PROVIDERS=${stores}`
          if (stores === undefined) {
            expect(r.stderr, label).toMatch(/providers: "local"/)
            expect(r.stderr, label).not.toMatch(/vault:/)
          } else {
            expect(r.stderr, label).toMatch(/providers: "onepassword"/)
            expect(r.stderr, label).toMatch(/vault: "Agents"/)
          }
          expect(r.stderr, label).not.toMatch(/Hijacked/)
          expect(onlyJsonRpc(r.stdout)).toEqual([])
        }
      }
      expect(readdirSync(root).filter((f) => f.startsWith("ran-"))).toEqual([])
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })
})

describe(`S1: stdout belongs to the protocol (${serverMode()})`, () => {
  it("S1: under Bun, every stdout route (console.*, process.stdout, Bun.write/Bun.stdout, fs.writeSync(1), /dev/stdout, /proc/self/fd/1, tty, _rawDebug, inheriting children) lands on stderr; a child cannot open the server's descriptors", () => {
    const r = spawnSync(
      bunExecutable(),
      [join(REPO_ROOT, "test", "redteam", "process", "fixtures", "stdout-writers.ts"), "mcp"],
      {
        encoding: "utf8",
        timeout: 30_000,
        cwd: tmpdir(),
        env: { PATH: "/usr/bin:/bin", ...isolatedProcessEnv() },
      },
    )
    expect(r.status, r.stderr).toBe(0)
    expect(r.stdout).toBe("PROTO\n")
    // Proof the writes happened (they went to stderr), except the child's /proc attack.
    for (const m of [
      "console.log",
      "process.stdout.write",
      "Bun.write",
      "Bun.stdout.writer",
      "fs.writeSync",
      "rawDebug",
      "child-inherit",
      "bun-spawn",
    ]) {
      expect(r.stderr).toContain(`LEAK-${m}`)
    }
    // Reopening fd 1 by path either reaches stderr or fails (a socket pair cannot be reopened).
    expect(r.stderr).toMatch(/LEAK-dev-stdout|threw: \/dev\/stdout/)
    expect(r.stderr).toMatch(/LEAK-proc-fd1|threw: \/proc\/self\/fd\/1/)
    expect(r.stderr).not.toContain("LEAK-child-procfd")
  })

  it.each([
    [["mcp", "--log-level=all"]],
    [["--log-level", "all", "mcp"]],
    [["mcp", "--log-level", "nonsense"]],
    [["mcp", "extra"]],
    [["mcp", "--", "x"]],
    [["mcp", "--unknown-flag"]],
    [["mcp", "mcp"]],
    [["mcp", "--help", "--version"]],
    [["mcp", "--version", "--log-level", "all"]],
    [["help", "mcp"]],
    [["--help", "mcp"]],
  ])("S1: `secrets %j` never writes anything but JSON-RPC to stdout", async (args) => {
    const r = await runSecrets(args)
    expect(onlyJsonRpc(r.stdout), r.stderr).toEqual([])
  })

  it.each([
    ["SECRETS_APPROVAL_TIMEOUT_SECONDS", "abc"],
    ["SECRETS_APPROVAL_TIMEOUT_SECONDS", "-5"],
    ["SECRETS_APPROVAL_TIMEOUT_SECONDS", "0"],
    ["SECRETS_APPROVAL_TIMEOUT_SECONDS", " 5"],
    ["SECRETS_APPROVAL_TIMEOUT_SECONDS", "99999999999999999999999"],
    ["SECRETS_APPROVAL_TIMEOUT_SECONDS", "Infinity"],
    ["SECRETS_APPROVAL_TIMEOUT_SECONDS", "\u0663"], // ARABIC-INDIC DIGIT THREE
    ["SECRETS_INTAKE_TTL_SECONDS", "-1"],
    ["SECRETS_INTAKE_TTL_SECONDS", "1e9"],
    ["SECRETS_INTAKE_WAIT_SECONDS", "NaN"],
    ["SECRETS_VAULT", "--vault=Other"],
    ["SECRETS_VAULT", "-"],
    ["SECRETS_VAULT", "a/b"],
    ["SECRETS_VAULT", "Agents\nOther"],
    ["SECRETS_VAULT", "Ag\u202Eents"], // RIGHT-TO-LEFT OVERRIDE
    ["SECRETS_VAULT", "x".repeat(300)],
  ])(
    "S1: with %s=%j the server either starts (clamped) or refuses on stderr; stdout stays JSON-RPC",
    async (name, value) => {
      // A vault only means something with 1Password enabled (otherwise: the migration refusal).
      const stores: Record<string, string> =
        name === "SECRETS_VAULT" ? { SECRETS_PROVIDERS: "onepassword" } : {}
      const r = await runSecrets(["mcp"], { env: { [name]: value, ...stores } })
      expect(onlyJsonRpc(r.stdout)).toEqual([])
      if (r.code !== 0) expect(r.stdout).toBe("")
    },
  )
})

describe(`P4: what the shipped binary embeds (${serverMode()})`, () => {
  const binaries = (): Array<string> => {
    const out: Array<string> = []
    if (serverMode() === "binary") out.push(secretsCommand()[0] as string)
    const rel = join(REPO_ROOT, "dist", "release")
    if (existsSync(rel)) {
      for (const f of readdirSync(rel)) if (f.startsWith("secrets-")) out.push(join(rel, f))
    }
    return out
  }

  it("P4 S1: no binary embeds the in-memory provider, test fixtures, canaries, the fake op, source maps of our code, or paths from the build machine", ({
    skip,
  }) => {
    if (binaries().length === 0) {
      skip(
        "no binary to inspect: source mode and no dist/release (run with SECRETS_BIN, or `bun run build:release`)",
      )
    }
    const home = process.env.HOME ?? "/nonexistent"
    for (const bin of binaries()) {
      const data = readFileSync(bin)
      for (const needle of [
        "secrets-in-memory-provider-do-not-ship",
        "fake-op",
        "FAKE_OP_",
        "cnry+",
        "test/support",
        "SECRETS_E2E",
        REPO_ROOT,
        home,
        "sourceMappingURL=secrets",
      ]) {
        expect(data.includes(needle), `${bin} embeds ${needle}`).toBe(false)
      }
    }
  })
})

describe("release: darwin binaries in dist/release", () => {
  const rel = join(REPO_ROOT, "dist", "release")
  const darwin = existsSync(rel)
    ? readdirSync(rel).filter((f) => f.startsWith("secrets-darwin-"))
    : []

  /** Mach-O 64: the LC_CODE_SIGNATURE CodeDirectory, and how many page hashes do not match. */
  const codeSignature = (file: string) => {
    const b = readFileSync(file)
    let off = 32
    let sigOff = -1
    for (let n = b.readUInt32LE(16); n > 0; n--) {
      if (b.readUInt32LE(off) === 0x1d) sigOff = b.readUInt32LE(off + 8)
      off += b.readUInt32LE(off + 4)
    }
    if (sigOff < 0) return { signed: false as const }
    const cd = sigOff + b.readUInt32BE(sigOff + 16)
    const flags = b.readUInt32BE(cd + 12)
    const hashOffset = b.readUInt32BE(cd + 16)
    const identOffset = b.readUInt32BE(cd + 20)
    const nCode = b.readUInt32BE(cd + 28)
    const codeLimit = b.readUInt32BE(cd + 32)
    const hashSize = b.readUInt8(cd + 36)
    const pageSize = 1 << b.readUInt8(cd + 39)
    const ident = b.subarray(cd + identOffset, b.indexOf(0, cd + identOffset)).toString()
    let mismatched = 0
    for (let i = 0; i < nCode; i++) {
      const page = b.subarray(i * pageSize, Math.min((i + 1) * pageSize, codeLimit))
      const want = b.subarray(cd + hashOffset + i * hashSize, cd + hashOffset + (i + 1) * hashSize)
      const got = createHash("sha256").update(page).digest().subarray(0, hashSize)
      if (!got.equals(want)) mismatched++
    }
    return { signed: true as const, ident, flags, mismatched, codeLimit, sigOff }
  }

  /*
   * A machine that cannot sign (Linux: no codesign) builds unsigned darwin
   * binaries: scripts/release-build.ts strips the Bun runtime's stale
   * signature, lists the file in dist/release/UNSIGNED and writes no
   * SHA256SUMS (so nothing there can be published as is);
   * scripts/release-sign.ts signs on macOS, removes UNSIGNED and only then
   * writes SHA256SUMS. Either way a darwin binary never carries the Bun
   * runtime's stale signature.
   *
   * dist/release exists only after `bun run build:release`, which `verify`
   * (and so CI) does not run; without it the check is skipped, with a reason.
   */
  const unsignedList = existsSync(join(rel, "UNSIGNED"))
    ? readFileSync(join(rel, "UNSIGNED"), "utf8")
        .split("\n")
        .filter((l) => l !== "" && !l.startsWith("#"))
    : []

  // With nothing built, one placeholder case that skips with the reason (a
  // suite with no test at all fails).
  const NONE = "(no darwin binary in dist/release)"
  it.for(darwin.length > 0 ? darwin : [NONE])(
    "release: %s is either unsigned (listed in UNSIGNED, no SHA256SUMS) or signed with a signature that matches its contents, never the Bun runtime's stale Developer ID signature",
    (file, { skip }) => {
      if (file === NONE)
        skip("no dist/release/secrets-darwin-* (only `bun run build:release` makes them)")
      const sig = codeSignature(join(rel, file))
      if (unsignedList.includes(file)) {
        // Built where it cannot be signed: no signature at all, and no checksums to publish.
        expect(sig.signed).toBe(false)
        expect(existsSync(join(rel, "SHA256SUMS"))).toBe(false)
        return
      }
      expect(sig.signed).toBe(true)
      if (!sig.signed) return
      expect({
        ident: sig.ident,
        mismatched: sig.mismatched,
        coversPayload: sig.codeLimit === sig.sigOff,
      }).toEqual({
        ident: expect.not.stringMatching(/^bun$/),
        mismatched: 0,
        coversPayload: true,
      })
    },
  )
})
