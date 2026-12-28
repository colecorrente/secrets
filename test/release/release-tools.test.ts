/**
 * The release build's supply-chain and signing helpers: pinned Bun runtimes
 * (scripts/bun-runtimes.ts, scripts/bun-runtimes.sha256,
 * scripts/ci-install-bun.sh), Mach-O signature handling (scripts/macho.ts),
 * the pinned gitleaks (scripts/ci-install-gitleaks.sh), the workflows that use
 * them, and the third-party notices against what the binaries contain.
 */
import { spawnSync } from "node:child_process"
import { createHash } from "node:crypto"
import {
  cpSync,
  existsSync,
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
import { deflateRawSync, gzipSync } from "node:zlib"
import { describe, expect, it } from "vitest"
import {
  assetFor,
  bunVersionProblem,
  installCommand,
  readPins,
  unzipEntry,
} from "../../scripts/bun-runtimes.ts"
import { codeSignature, stripCodeSignature } from "../../scripts/macho.ts"
import { COMPILE_FLAGS, NOTICES_FILES } from "../../scripts/release-targets.ts"
import {
  cratesOf,
  licenseOf,
  licenseTexts,
  needsSource,
  npmPackage,
  npmPackagesOf,
  packagesSection,
  unpack,
} from "../../scripts/runtime-packages.ts"
import { BUNDLED_FILES } from "../../src/ui/generated/assets.ts"
import { bunExecutable } from "../support/bun.ts"

const ROOT = join(import.meta.dirname, "..", "..")
const read = (p: string) => readFileSync(join(ROOT, p), "utf8")

const WORKFLOWS = readdirSync(join(ROOT, ".github", "workflows")).map(
  (file) => [file, read(`.github/workflows/${file}`)] as const,
)

/** A zip with one entry, stored or deflated (what the extractor must read). */
const makeZip = (name: string, data: Buffer, deflate: boolean): Buffer => {
  const body = deflate ? deflateRawSync(data) : data
  const n = Buffer.from(name)
  const local = Buffer.alloc(30)
  local.writeUInt32LE(0x04034b50, 0)
  local.writeUInt16LE(deflate ? 8 : 0, 8)
  local.writeUInt32LE(body.length, 18)
  local.writeUInt32LE(data.length, 22)
  local.writeUInt16LE(n.length, 26)
  const central = Buffer.alloc(46)
  central.writeUInt32LE(0x02014b50, 0)
  central.writeUInt16LE(deflate ? 8 : 0, 10)
  central.writeUInt32LE(body.length, 20)
  central.writeUInt32LE(data.length, 24)
  central.writeUInt16LE(n.length, 28)
  central.writeUInt32LE(0, 42)
  const cdOffset = local.length + n.length + body.length
  const eocd = Buffer.alloc(22)
  eocd.writeUInt32LE(0x06054b50, 0)
  eocd.writeUInt16LE(1, 8)
  eocd.writeUInt16LE(1, 10)
  eocd.writeUInt32LE(central.length + n.length, 12)
  eocd.writeUInt32LE(cdOffset, 16)
  return Buffer.concat([local, n, body, central, n, eocd])
}

/** A minimal 64-bit Mach-O: __LINKEDIT + LC_CODE_SIGNATURE at the end of the file. */
const makeMachO = (sig: Buffer): Buffer => {
  const seg = Buffer.alloc(72)
  seg.writeUInt32LE(0x19, 0)
  seg.writeUInt32LE(72, 4)
  seg.write("__LINKEDIT", 8)
  const cs = Buffer.alloc(16)
  cs.writeUInt32LE(0x1d, 0)
  cs.writeUInt32LE(16, 4)
  const other = Buffer.alloc(16)
  other.writeUInt32LE(0x2, 0) // LC_SYMTAB-ish, after the signature command
  other.writeUInt32LE(16, 4)
  const header = Buffer.alloc(32)
  header.writeUInt32LE(0xfeedfacf, 0)
  header.writeUInt32LE(3, 16)
  header.writeUInt32LE(72 + 16 + 16, 20)
  const linkeditStart = 4096
  const pre = Buffer.alloc(linkeditStart + 100)
  Buffer.concat([header, seg, cs, other]).copy(pre)
  const dataoff = pre.length
  pre.writeBigUInt64LE(BigInt(linkeditStart), 32 + 40)
  pre.writeBigUInt64LE(BigInt(100 + sig.length), 32 + 48)
  pre.writeUInt32LE(dataoff, 32 + 72 + 8)
  pre.writeUInt32LE(sig.length, 32 + 72 + 12)
  return Buffer.concat([pre, sig])
}

describe("pinned Bun runtimes (supply chain)", () => {
  it("release: pins a zip and a binary SHA-256 for every release target, for the Bun version CI and package.json use", () => {
    const pins = readPins()
    for (const t of ["bun-linux-x64", "bun-linux-arm64", "bun-darwin-arm64", "bun-darwin-x64"]) {
      const asset = assetFor(t)
      expect(pins.sums.get(`${asset}.zip`), t).toMatch(/^[0-9a-f]{64}$/)
      expect(pins.sums.get(`${asset}/bun`), t).toMatch(/^[0-9a-f]{64}$/)
    }
    const types = read("package.json").match(/"@types\/bun": "([0-9.]+)"/)?.[1]
    expect(types).toBe(pins.version)
  })

  it("release: the user documentation gives the command that installs the pinned Bun", () => {
    const { version } = readPins()
    for (const page of ["README.md", "docs/src/content/docs/start/getting-started.md"]) {
      const text = read(page)
      expect(text, page).toContain(`\n${installCommand(version)}\n`)
      expect(text.match(/\[Bun\]\([^)]*\) ([0-9.]+[0-9])/)?.[1], page).toBe(version)
    }
  })

  it("release: another Bun than the pinned one is named, with the command that installs the pinned one, in one line", () => {
    const pins = { version: "1.4.4", sums: new Map<string, string>() }
    expect(bunVersionProblem("1.4.4", pins)).toBeUndefined()
    for (const running of ["1.5.0", "1.4.3", "1.4.40"]) {
      expect(bunVersionProblem(running, pins)).toBe(
        `this needs Bun 1.4.4, not ${running}. To install it: curl -fsSL https://bun.com/install | bash -s "bun-v1.4.4"`,
      )
    }
  })

  it.each(["build-ui", "build", "install-local", "release-build"])(
    "release: %s stops at once with another Bun than the pinned one, says only that, and writes nothing",
    (script) => {
      // The scripts alone, asking for a Bun that does not exist: only the check can end them this way.
      const dir = mkdtempSync(join(tmpdir(), "secrets-bun-version-"))
      try {
        cpSync(join(ROOT, "scripts"), join(dir, "scripts"), { recursive: true })
        mkdirSync(join(dir, "src", "ui"), { recursive: true })
        cpSync(join(ROOT, "src", "ui", "ids.ts"), join(dir, "src", "ui", "ids.ts"))
        symlinkSync(join(ROOT, "node_modules"), join(dir, "node_modules"))
        const pins = read("scripts/bun-runtimes.sha256")
        writeFileSync(
          join(dir, "scripts", "bun-runtimes.sha256"),
          pins.replace(/^# version: .*$/m, "# version: 0.0.0"),
        )
        const written = () => [readdirSync(dir), readdirSync(join(dir, "src", "ui"))]
        const before = written()
        const r = spawnSync(bunExecutable(), [join(dir, "scripts", `${script}.ts`)], {
          cwd: dir,
          encoding: "utf8",
          env: {
            ...process.env,
            HOME: dir,
            SECRETS_INSTALL_DIR: join(dir, "installed"),
            BUN_RUNTIME_TRANSPILER_CACHE_PATH: "0",
          },
        })
        expect(r.stderr).toMatch(
          new RegExp(
            `^${script}: this needs Bun 0\\.0\\.0, not [0-9.]+\\. To install it: curl [^\\n]*"bun-v0\\.0\\.0"\\n$`,
          ),
        )
        expect(r.stdout).toBe("")
        expect(r.status).toBe(1)
        expect(written()).toEqual(before)
      } finally {
        rmSync(dir, { recursive: true, force: true })
      }
    },
  )

  it("release: rejects malformed or duplicate pin lines", () => {
    const h = "a".repeat(64)
    expect(() =>
      readPins(`# version: 1.0.0\n${h}  bun-linux-x64.zip\n${h}  bun-linux-x64.zip\n`),
    ).toThrow(/duplicate/)
    expect(() => readPins(`# version: 1.0.0\n${h} bun-linux-x64.zip\n`)).toThrow(/bad pin/)
    expect(() => readPins(`${h}  bun-linux-x64.zip\n`)).toThrow(/version/)
  })

  it.each([false, true])("release: extracts the runtime from a zip (deflated: %s)", (deflate) => {
    const data = Buffer.from("#!/bin/sh\necho runtime\n".repeat(50))
    const zip = makeZip("bun-linux-x64/bun", data, deflate)
    expect(Buffer.from(unzipEntry(zip, "bun-linux-x64/bun")).equals(data)).toBe(true)
    expect(() => unzipEntry(zip, "bun-linux-x64/other")).toThrow(/not in the zip/)
  })

  it("release: no workflow downloads Bun unverified (no setup-bun; ci-install-bun.sh everywhere)", () => {
    for (const [wf, text] of WORKFLOWS) {
      expect(text, wf).not.toMatch(/uses:\s*oven-sh\/setup-bun/)
      expect(text, wf).toMatch(/sh scripts\/ci-install-bun\.sh/)
    }
    const installer = read("scripts/ci-install-bun.sh")
    expect(installer).toMatch(/--proto '=https'/)
    expect(installer).toContain("does not match the pinned")
  })

  it("release: the release build compiles against verified runtimes and signs/sums in the right order", () => {
    const build = read("scripts/release-build.ts")
    expect(build).toContain("--compile-executable-path=")
    expect(build).toContain("hostBunIsPinned")
    const release = read(".github/workflows/release.yml")
    // SHA256SUMS is written by the macOS sign job, after codesign.
    const sign = release.slice(release.indexOf("  sign:"), release.indexOf("  smoke:"))
    expect(sign).toMatch(/runs-on: macos-/)
    expect(sign.indexOf("release-sign.ts")).toBeGreaterThan(
      sign.indexOf("test ! -e dist/release/SHA256SUMS"),
    )
    expect(sign).toContain("codesign --verify --strict")
    expect(release).toMatch(/smoke:\n\s+needs: sign/)
  })
})

describe("workflows and the secret scan", () => {
  it("release: every action is pinned by commit SHA with its tag, and no checkout keeps its credentials", () => {
    expect(WORKFLOWS.length).toBeGreaterThan(0)
    for (const [wf, text] of WORKFLOWS) {
      const uses = text.split("\n").filter((line) => /^\s*(- )?uses:/.test(line))
      expect(uses, wf).not.toEqual([])
      for (const line of uses) {
        expect(line, wf).toMatch(
          /uses: (\.\/\.github\/workflows\/[a-z-]+\.yml|[\w-]+\/[\w-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+)$/,
        )
      }
      expect(text.match(/persist-credentials: false/g)?.length ?? 0, wf).toBe(
        text.match(/uses: actions\/checkout@/g)?.length ?? 0,
      )
    }
  })

  it("release: a pull request from a branch of this repository runs nothing its push did not, and one from a fork runs", () => {
    const ci = read(".github/workflows/ci.yml")
    expect(ci).toMatch(/push:\n\s+branches: \["\*\*"\]\n\s+pull_request:/)
    const jobs = ci.match(
      /^ {4}if: github\.event_name != 'pull_request' \|\| github\.event\.pull_request\.head\.repo\.full_name != github\.repository$/gm,
    )
    expect(jobs).toHaveLength(2)
  })

  it("release: CI, and through it every release, scans the full history with the pinned gitleaks, without a third-party action", () => {
    const ci = read(".github/workflows/ci.yml")
    const job = ci.slice(ci.indexOf("\n  gitleaks:\n"))
    expect(job).toMatch(/permissions:\n\s+contents: read\n\s+steps:/)
    expect(job).toContain("fetch-depth: 0\n")
    expect(job).toContain('run: sh scripts/ci-install-gitleaks.sh "$RUNNER_TEMP/gitleaks"\n')
    // -m: a merge commit's own changes too.
    expect(job).toContain(
      "run: gitleaks git --no-banner --redact --log-opts='--full-history -m HEAD'\n",
    )
    expect(job).not.toContain("continue-on-error")
    for (const [wf, text] of WORKFLOWS) expect(text, wf).not.toMatch(/uses:\s*gitleaks\//)

    expect(ci).toMatch(/^ {2}workflow_call:$/m)
    const release = read(".github/workflows/release.yml")
    expect(release).toMatch(/ {2}verify:\n(.*\n){1,3} {4}uses: \.\/\.github\/workflows\/ci\.yml\n/)
    expect(release).toMatch(/ {2}build:\n {4}needs: verify\n/)
  })

  it.runIf(process.platform === "linux" && process.arch === "x64")(
    "release: ci-install-gitleaks.sh installs and runs nothing when the download does not match the pinned hash",
    () => {
      const work = mkdtempSync(join(tmpdir(), "secrets-gitleaks-test-"))
      try {
        // A `curl` that "downloads" something else and records its arguments.
        const bin = join(work, "bin")
        mkdirSync(bin)
        writeFileSync(
          join(bin, "curl"),
          `#!/bin/sh\nprintf '%s\\n' "$@" >"${work}/args"\nwhile [ "$1" != --output ]; do shift; done\necho not-gitleaks >"$2"\n`,
          { mode: 0o755 },
        )
        const dest = join(work, "dest")
        const r = spawnSync("sh", [join(ROOT, "scripts/ci-install-gitleaks.sh"), dest], {
          encoding: "utf8",
          env: { PATH: `${bin}:${process.env.PATH}`, TMPDIR: work },
        })
        expect(r.status).toBe(1)
        expect(r.stderr).toMatch(/archive's SHA-256 [0-9a-f]{64} does not match the pinned/)
        expect(existsSync(dest)).toBe(false)
        const args = readFileSync(join(work, "args"), "utf8")
        const version = /^# version: ([0-9.]+)$/m.exec(read("scripts/gitleaks.sha256"))?.[1]
        expect(args).toContain("--proto\n=https\n--proto-redir\n=https\n")
        expect(args).toContain(
          `https://github.com/gitleaks/gitleaks/releases/download/v${version}/gitleaks_${version}_linux_x64.tar.gz`,
        )
        expect(readdirSync(work).sort()).toEqual(["args", "bin"])
      } finally {
        rmSync(work, { recursive: true, force: true })
      }
    },
  )
})

describe("third-party notices (what the binaries contain)", () => {
  const FONT_PACKAGES = ["@fontsource-variable/public-sans", "@fontsource-variable/roboto-mono"]

  /** One `## ` section of THIRD_PARTY_NOTICES.md. */
  const section = (title: string): string => {
    const found = read("THIRD_PARTY_NOTICES.md")
      .split(/^(?=## )/m)
      .find((s) => s.startsWith(`## ${title}\n`))
    if (found === undefined) throw new Error(`no section "${title}"`)
    return found
  }

  /** The innermost package directory of each file a bundler read. */
  const packageDirs = (files: ReadonlyArray<string>): ReadonlySet<string> =>
    new Set(files.flatMap((file) => /^.*node_modules\/(?:@[^/]+\/)?[^/]+/.exec(file) ?? []))

  const packageNames = (dirs: ReadonlySet<string>) =>
    [...dirs].map((dir) => dir.replace(/^.*node_modules\//, "")).sort()

  /** The packages a section says are in the binary. */
  const listedIn = (text: string) =>
    [...text.matchAll(/^Packages? (`[\s\S]*?)(?:, under|\n?\()/gm)]
      .flatMap((m) => [...m[1]!.matchAll(/`([^`]+)`/g)].map((n) => n[1]!))
      .sort()

  /** Every package in `dirs` is named in `text` at its installed version, with its license. */
  const expectNamed = (text: string, dirs: ReadonlySet<string>) => {
    const notices = read("THIRD_PARTY_NOTICES.md")
    for (const dir of dirs) {
      const { name, version } = JSON.parse(read(`${dir}/package.json`)) as Record<string, string>
      expect(text, name).toContain(`\`${name}\` ${version}`)
      const files = readdirSync(join(ROOT, dir)).filter((f) => /^licen[cs]e(\.\w+)?$/i.test(f))
      expect(files, name).toHaveLength(1)
      // A font package's first line is its copyright; the license text is shared (the test below).
      const license = read(`${dir}/${files[0]}`).trim()
      if (!FONT_PACKAGES.includes(name!)) expect(notices, name).toContain(license)
      // A NOTICE file (Apache License 2.0, section 4) would have to be passed on too.
      expect(readdirSync(join(ROOT, dir)).filter((f) => /^notice/i.test(f))).toEqual([])
    }
  }

  it("release: THIRD_PARTY_NOTICES.md carries each embedded font's copyright line, pinned version and license text", () => {
    const form = section("The intake form")
    const pkg = JSON.parse(read("package.json")) as { devDependencies: Record<string, string> }
    for (const name of FONT_PACKAGES) {
      const license = read(`node_modules/${name}/LICENSE`)
      const [copyright, ...body] = license.split("\n")
      expect(form, name).toContain(`\`${name}\` ${pkg.devDependencies[name]}`)
      expect(form, name).toContain(copyright)
      // The OFL text itself, as the package ships it (from its first line of text).
      expect(form, name).toContain(body.join("\n").trim())
    }
  })

  it("release: THIRD_PARTY_NOTICES.md names every npm package the UI build bundled, at its installed version, with its license text", () => {
    const form = section("The intake form")
    const bundled = packageDirs(BUNDLED_FILES)
    expect(packageNames(bundled)).toEqual(
      expect.arrayContaining(["effect", "react", "react-dom", "tailwindcss"]),
    )
    expectNamed(form, bundled)
    // Nothing is listed that the build does not embed (shadcn's components are copied sources).
    expect(listedIn(form)).toEqual(packageNames(bundled))
    expect(form).toContain("shadcn/ui registry")
  })

  it("release: THIRD_PARTY_NOTICES.md names every npm package the server bundles, and every project their bundled files say they adapt code from", () => {
    const out = mkdtempSync(join(tmpdir(), "secrets-server-bundle-"))
    let modules: ReadonlyArray<string>
    try {
      const metafile = join(out, "meta.json")
      const args = ["--target=bun", "--production", `--metafile=${metafile}`, "--outdir", out]
      const r = spawnSync(bunExecutable(), ["build", ...args, "src/bin.ts"], {
        cwd: ROOT,
        encoding: "utf8",
      })
      expect(r.status, r.stderr).toBe(0)
      const { outputs } = JSON.parse(readFileSync(metafile, "utf8")) as {
        outputs: Record<string, { inputs?: Record<string, { bytesInOutput: number }> }>
      }
      modules = Object.values(outputs)
        .flatMap((o) => Object.entries(o.inputs ?? {}))
        .filter(([, input]) => input.bytesInOutput > 0)
        .map(([file]) => file)
    } finally {
      rmSync(out, { recursive: true, force: true })
    }
    const server = section("The server")
    const bundled = packageDirs(modules)
    expect(packageNames(bundled)).toContain("effect")
    expectNamed(server, bundled)
    expect(listedIn(server)).toEqual(packageNames(bundled))

    const adapted = new Set<string>()
    const copyrights = new Set<string>()
    for (const file of modules.filter((f) => f.includes("node_modules/"))) {
      const text = read(file)
      const from =
        /(?:(?:adapted|taken|ported|copied|forked|derived) from|can be found from)[^\n]*(?:\n[ */]*)?https:\/\/github\.com\/([\w.-]+\/[\w.-]+)/gi
      for (const m of text.matchAll(from)) adapted.add(m[1]!)
      for (const m of text.matchAll(/Copyright \(c\) [^\n]+/gi)) copyrights.add(m[0].trim())
    }
    // Control: the patterns find what is known to be there.
    expect([...adapted]).toEqual(
      expect.arrayContaining(["nodejs/node", "fastify/secure-json-parse"]),
    )
    expect(copyrights.size).toBeGreaterThan(2)
    const words = server.replace(/\s+/g, " ")
    for (const repo of adapted) expect(words, repo).toContain(`https://github.com/${repo})`)
    for (const line of copyrights) expect(words, line).toContain(line)
  })

  it("release: the runtime's notices are for the pinned Bun, and say where the LGPL sources are and how to use a changed one", () => {
    const { version } = readPins()
    const runtime = read("THIRD_PARTY_NOTICES_RUNTIME.md")
    const redo = `Bun is ${version}: run \`bun scripts/runtime-notices.ts\``
    expect(section("The runtime"), redo).toContain(`[Bun](https://bun.sh) ${version},`)
    expect(runtime, redo).toContain(`[Bun](https://bun.sh) ${version},`)
    expect(runtime, redo).toContain(`\`LICENSE.md\` of Bun ${version}\n`)
    expect(runtime).toContain("GNU LIBRARY GENERAL PUBLIC LICENSE")
    expect(runtime).toContain("GNU LESSER GENERAL PUBLIC LICENSE")
    expect(runtime).toMatch(
      /^- WebKit: <https:\/\/github\.com\/oven-sh\/WebKit\/tree\/[0-9a-f]{40}>$/m,
    )
    expect(runtime).toMatch(
      /^- TinyCC: <https:\/\/github\.com\/oven-sh\/tinycc\/tree\/[0-9a-f]{40}>,$/m,
    )
    for (const flag of COMPILE_FLAGS) expect(runtime).toContain(` ${flag} \\\n`)
    expect(runtime).toContain("--compile-executable-path=")
  })

  it("release: the runtime's notices name every library at the commit the pinned Bun says it is built from", ({
    skip,
  }) => {
    const script =
      "console.log(JSON.stringify({ versions: process.versions, revision: Bun.revision }))"
    const r = spawnSync(bunExecutable(), ["-e", script], { encoding: "utf8" })
    const { versions, revision } = JSON.parse(r.stdout) as {
      versions: Record<string, string>
      revision: string
    }
    if (versions.bun !== readPins().version) skip("this Bun is not the pinned version")
    const runtime = read("THIRD_PARTY_NOTICES_RUNTIME.md")
    expect(runtime).toContain(`<https://github.com/oven-sh/bun/tree/${revision}>`)
    expect(runtime).toContain(`(https://github.com/oven-sh/bun/blob/${revision}/Cargo.lock)`)
    // On macOS Bun uses the system's ICU (libicucore), so this is macOS's version there.
    if (process.platform !== "darwin") expect(runtime).toContain(`### ICU ${versions.icu}\n`)
    // `zig` is a compiler, not a library in the binary.
    const commits = Object.entries(versions).filter(
      ([name, v]) => name !== "zig" && /^[0-9a-f]{40}$/.test(v),
    )
    expect(commits.map(([name]) => name)).toEqual(expect.arrayContaining(["webkit", "tinycc"]))
    for (const [name, commit] of commits) expect(runtime, name).toContain(`/tree/${commit}>`)
  })

  /** The packages in a `## ` section of the runtime's notices: in its table, and above a text. */
  const runtimePackages = (title: "Rust crates" | "npm packages") => {
    const all = read("THIRD_PARTY_NOTICES_RUNTIME.md")
    const start = all.indexOf(`\n## ${title}\n`)
    const end = title === "Rust crates" ? all.indexOf("\n## npm packages\n") : all.length
    expect(start, title).toBeGreaterThan(0)
    const text = all.slice(start, end)
    const table = [...text.matchAll(/^\| \[`([^`]+)` ([^\]]+)\]\([^)]+\) \| (.+) \|$/gm)]
    const withText = [...text.matchAll(/^License of (.+):\n\n`{3,}\n\s*\S/gm)].flatMap((m) =>
      [...m[1]!.matchAll(/`([^`]+)` ([^\s,]+)/g)].map((n) => `${n[1]} ${n[2]}`),
    )
    return {
      total: Number(/^The (\d+) /m.exec(text)?.[1]),
      listed: table.map((m) => `${m[1]} ${m[2]}`),
      names: new Set(table.map((m) => m[1]!)),
      mpl: table.filter((m) => m[3] === "MPL-2.0").map((m) => `\`${m[1]}\` ${m[2]}`),
      withText: [...new Set(withText)].sort(),
    }
  }

  it.each(["Rust crates", "npm packages"] as const)(
    "release: the runtime's notices have a license text for each of the %s they list",
    (title) => {
      const { total, listed, withText } = runtimePackages(title)
      expect(listed).toHaveLength(total)
      expect(new Set(listed).size).toBe(total)
      expect(withText).toEqual(listed.toSorted())
    },
  )

  it("release: the runtime's notices say where the source of each package under the MPL is", () => {
    const runtime = read("THIRD_PARTY_NOTICES_RUNTIME.md")
    const { mpl } = runtimePackages("Rust crates")
    expect(mpl.join()).toMatch(/`cssparser`.*`dtoa-short`.*`selectors`/)
    for (const crate of mpl) {
      const at = runtime.indexOf(`\n- ${crate}: <https://static.crates.io/crates/`)
      expect(at, crate).toBeGreaterThan(0)
      expect(runtime.slice(at, at + 300), crate).toMatch(/\.crate>,\n {2}SHA-256 [0-9a-f]{64}\n/)
    }
  })

  it("release: the runtime's notices name every npm package whose files the pinned Bun has inlined", ({
    skip,
  }) => {
    const bun = bunExecutable()
    const version = spawnSync(bun, ["--version"], { encoding: "utf8" }).stdout.trim()
    if (version !== readPins().version) skip("this Bun is not the pinned version")
    // What esbuild leaves of a module: `"node_modules/<package>/<file>.js"(exports) {`.
    const inlined = /"node_modules\/((?:@[\w.-]+\/)?[\w.-]+)\/[^"\n]*\.[cm]?js"\s*\(/g
    const found = new Set(
      [...readFileSync(bun).toString("latin1").matchAll(inlined)].map((m) => m[1]!),
    )
    // Control: the pattern finds what is known to be there.
    expect([...found]).toEqual(expect.arrayContaining(["balanced-match", "brace-expansion"]))
    const { names } = runtimePackages("npm packages")
    for (const name of [...found, "minimatch"]) expect([...names], name).toContain(name)
  })

  it("release: the notices ship beside the binaries, in SHA256SUMS, the attestation and the draft release", () => {
    expect(NOTICES_FILES).toEqual(["THIRD_PARTY_NOTICES.md", "THIRD_PARTY_NOTICES_RUNTIME.md"])
    expect(read("scripts/release-build.ts")).toContain(
      "for (const file of NOTICES_FILES) copyFileSync(join(repoRoot, file), join(outDir, file))",
    )
    expect(read("scripts/release-targets.ts")).toMatch(
      /const lines = \[\.\.\.TARGETS\.map\([^\n]*\), \.\.\.NOTICES_FILES\]/,
    )
    const release = read(".github/workflows/release.yml")
    const attest = release.slice(release.indexOf("  attest:"), release.indexOf("  release:"))
    const publish = release.slice(release.indexOf("  release:"))
    for (const file of NOTICES_FILES) {
      expect(attest).toContain(`            release/${file}\n`)
      expect(publish).toContain(`            release/${file} \\\n`)
      expect(read("docs/src/content/docs/start/getting-started.md")).toContain(`\`${file}\``)
    }
    expect(read("README.md")).toContain("[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)")
  })
})

describe("the release notes and the form for reports", () => {
  it("release: the draft says alpha and takes its notes from a file that names only what the release has", () => {
    const workflow = read(".github/workflows/release.yml")
    const publish = workflow.slice(workflow.indexOf("\n  release:\n"))
    expect(publish).toContain('--title "$TAG (alpha)" \\\n')
    expect(publish).toContain("--notes-file .github/release-notes.md \\\n")
    // The checkout empties the folder, so it comes before the files.
    expect(publish.indexOf("actions/checkout@")).toBeGreaterThan(0)
    expect(publish.indexOf("actions/checkout@")).toBeLessThan(
      publish.indexOf("actions/download-artifact@"),
    )

    const notes = read(".github/release-notes.md")
    expect(notes.split("\n")[0]).toContain("`secrets` is alpha software")
    for (const heading of ["What it does not protect", "What was not tried"]) {
      expect(notes).toContain(`\n## ${heading}\n`)
    }
    // GitHub shows a line break inside a paragraph of release notes as a break.
    const text = notes.replaceAll(/^```[^]*?^```$/gm, "")
    expect(text).not.toMatch(/^[^\n#][^\n]*\n(?!- )[^\n]/m)
    // Relative links would lead nowhere there; ours name a file that exists.
    for (const [, url = ""] of text.matchAll(/\]\(([^)]*)\)/g)) {
      const path = url.match(
        /^https:\/\/github\.com\/colecorrente\/secrets\/blob\/main\/([^#]+)/,
      )?.[1]
      if (path === undefined) expect(url).toContain("/issues/new?template=bug_report.yml")
      else expect(existsSync(join(ROOT, path)), url).toBe(true)
    }
    const check =
      "\ngh attestation verify secrets-linux-x64 --repo colecorrente/secrets \\\n" +
      "  --signer-workflow colecorrente/secrets/.github/workflows/release.yml\n"
    expect(notes).toContain(check)
    expect(read("docs/src/content/docs/start/getting-started.md")).toContain(check)
  })

  it("release: the documentation links to a form for reports that exists and asks for made-up values only", () => {
    const form = read(".github/ISSUE_TEMPLATE/bug_report.yml")
    expect(form).toContain("Use made-up values only, never a real secret or a real item name.")
    const config = read(".github/ISSUE_TEMPLATE/config.yml")
    expect(config).toMatch(/^blank_issues_enabled: false$/m)
    const PRIVATE = "https://github.com/colecorrente/secrets/security/advisories/new"
    for (const [name, text] of Object.entries({
      form,
      config,
      policy: read(".github/SECURITY.md"),
    })) {
      expect(text, name).toContain(PRIVATE)
    }

    const pages = readdirSync(join(ROOT, "docs/src/content/docs"), { recursive: true })
      .map((file) => join("docs/src/content/docs", String(file)))
      .filter((file) => file.endsWith(".md"))
    const links = pages.flatMap((file) => read(file).match(/\/issues\/new[^)\s]*/g) ?? [])
    expect(links.length).toBeGreaterThan(0)
    for (const link of links) expect(link).toBe("/issues/new?template=bug_report.yml")
    // A plea to report something says where.
    for (const file of pages) {
      expect(read(file).replaceAll(/\s+/g, " "), file).not.toMatch(/please report/i)
    }
  })
})

describe("the packages in the runtime (scripts/runtime-packages.ts)", () => {
  const CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
  const lock = (...packages: ReadonlyArray<Record<string, string>>) =>
    ["version = 4", ...packages.map((p) => `[[package]]\n${toml(p)}`)].join("\n\n")
  const toml = (fields: Record<string, string>) =>
    Object.entries(fields)
      .map(([key, value]) => `${key} = "${value}"`)
      .join("\n")

  /** An archive as crates.io and npm serve it: a gzipped tar with one top folder. */
  const archive = (files: Record<string, string>): Buffer => {
    const blocks = Object.entries(files).flatMap(([path, text]) => {
      const header = Buffer.alloc(512)
      header.write(`package/${path}`, 0)
      header.write(Buffer.byteLength(text).toString(8).padStart(11, "0"), 124)
      header.write("0", 156)
      const body = Buffer.alloc(Math.ceil(Buffer.byteLength(text) / 512) * 512)
      body.write(text)
      return [header, body]
    })
    return gzipSync(Buffer.concat([...blocks, Buffer.alloc(1024)]))
  }

  it("release: every crate a Cargo.lock takes from crates.io is listed, and one from anywhere else is refused", () => {
    const own = { name: "own", version: "0.0.0" }
    const one = { name: "one", version: "1.2.3", source: CRATES_IO, checksum: "ab" }
    const two = { ...one, name: "two" }
    expect(cratesOf(lock(own, one, two)).map((p) => `${p.name} ${p.version}`)).toEqual([
      "one 1.2.3",
      "two 1.2.3",
    ])
    const git = { ...one, name: "forked", source: "git+https://github.com/x/forked#abc" }
    expect(() => cratesOf(lock(one, git))).toThrow("forked 1.2.3 is not from crates.io")
  })

  it("release: every package of a bun.lock is listed, and one that is not from npm is refused", () => {
    const packages = (entries: string) => `{ "packages": { ${entries} }, }`
    const scoped = `"@a/b": ["@a/b@1.0.0", "", { "dependencies": { "c": "^1", } }, "sha512-x"],`
    expect(npmPackagesOf(packages(scoped))).toEqual([npmPackage("@a/b", "1.0.0", "sha512-x")])
    expect(npmPackage("@a/b", "1.0.0", "").url).toBe(
      "https://registry.npmjs.org/@a/b/-/b-1.0.0.tgz",
    )
    expect(() => npmPackagesOf(packages(`"d": ["d@workspace:d"],`))).toThrow("d is not from npm")
  })

  it("release: a package's license comes from the archive its lock file pins, and from no other", () => {
    const files = { "Cargo.toml": '[package]\nlicense = "MIT/Apache-2.0"\n', "LICENSE-MIT": "text" }
    const data = archive(files)
    const digest = `sha256-${createHash("sha256").update(data).digest("hex")}`
    const pkg = { ...npmPackage("one", "1.2.3", digest) }
    const unpacked = unpack(pkg, data)
    expect(Object.fromEntries(unpacked)).toEqual(files)
    expect(licenseOf(pkg, unpacked)).toBe("MIT OR Apache-2.0")
    expect(() => unpack(pkg, archive({ ...files, "LICENSE-MIT": "other" }))).toThrow(
      "pinned digest",
    )
    expect(() => licenseOf(pkg, new Map([["Cargo.toml", "[package]\n"]]))).toThrow("no license")
  })

  it("release: the MIT text is taken only where it is enough; otherwise every license file is", () => {
    const files = new Map([
      ["LICENSE-APACHE", "apache"],
      ["LICENSE-MIT", "mit"],
      ["NOTICE", "notice"],
      ["src/license.rs", "code"],
    ])
    expect(licenseTexts("MIT OR Apache-2.0", files)).toEqual(["mit"])
    expect(licenseTexts("(MIT OR Apache-2.0) AND Unicode-3.0", files)).toHaveLength(3)
    expect(licenseTexts("Apache-2.0", files)).toHaveLength(3)
    const readme = (text: string) => new Map([["README.md", `# x\n\n## License\n\n${text}\n`]])
    const whole = "Permission is hereby granted, free of charge"
    expect(licenseTexts("MIT", readme(whole))).toEqual([expect.stringContaining(whole)])
    expect(licenseTexts("MIT", readme("MIT"))).toEqual([])
  })

  it("release: a package without a license text, or under a copyleft license nobody has looked at, stops the notices", () => {
    const pkg = { ...npmPackage("one", "1.2.3", ""), license: "MIT", texts: ["text"] }
    expect(packagesSection([pkg, { ...pkg, name: "two" }], (t) => t)).toContain(
      "License of `one` 1.2.3, `two` 1.2.3:\n\ntext",
    )
    expect(() => packagesSection([pkg, { ...pkg, texts: [] }], (t) => t)).toThrow("no license text")
    expect(needsSource(pkg)).toBe(false)
    expect(needsSource({ ...pkg, license: "MPL-2.0" })).toBe(true)
    expect(needsSource({ ...pkg, license: "MIT OR LGPL-2.1-or-later" })).toBe(false)
    expect(() => needsSource({ ...pkg, license: "GPL-3.0" })).toThrow("one 1.2.3 is under GPL-3.0")
  })
})

describe("Mach-O signatures (release signing)", () => {
  it("release: strips a code signature at the end of the file and fixes the headers", () => {
    // An empty SuperBlob (magic, length, zero blobs), padded.
    const blob = Buffer.alloc(300)
    blob.writeUInt32BE(0xfade0cc0, 0)
    blob.writeUInt32BE(300, 4)
    const signed = makeMachO(blob)
    const before = codeSignature(signed)
    expect(before.signed).toBe(true)
    const out = stripCodeSignature(signed)
    expect(codeSignature(out)).toEqual({ signed: false })
    expect(out.length).toBe(signed.length - 300)
    expect(out.readUInt32LE(16)).toBe(2) // ncmds
    expect(out.readUInt32LE(20)).toBe(72 + 16) // sizeofcmds
    // The command after the signature moved up; __LINKEDIT shrank to its end.
    expect(out.readUInt32LE(32 + 72)).toBe(0x2)
    expect(Number(out.readBigUInt64LE(32 + 48))).toBe(100)
  })

  const rel = join(ROOT, "dist", "release")
  const darwin = existsSync(rel)
    ? readdirSync(rel).filter((f) => f.startsWith("secrets-darwin-"))
    : []
  it("release: built darwin binaries are either validly signed or (built off macOS) unsigned and listed in UNSIGNED, never with Bun's stale signature", ({
    skip,
  }) => {
    if (darwin.length === 0) {
      skip("no dist/release/secrets-darwin-* (only `bun run build:release` makes them)")
    }
    const unsigned = existsSync(join(rel, "UNSIGNED")) ? read("dist/release/UNSIGNED") : ""
    for (const f of darwin) {
      const sig = codeSignature(readFileSync(join(rel, f)))
      if (sig.signed) {
        expect(sig.valid, f).toBe(true)
        expect(sig.ident, f).not.toBe("bun")
      } else {
        expect(unsigned.split("\n"), f).toContain(f)
        expect(existsSync(join(rel, "SHA256SUMS"))).toBe(false)
      }
    }
    if (existsSync(join(rel, "SHA256SUMS"))) {
      for (const line of read("dist/release/SHA256SUMS").trim().split("\n")) {
        const [hash, file] = line.split("  ")
        expect(
          createHash("sha256")
            .update(readFileSync(join(rel, file as string)))
            .digest("hex"),
        ).toBe(hash)
      }
    }
  })
})
