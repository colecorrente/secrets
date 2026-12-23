/**
 * Builds the release binaries and their checksums. Run with Bun:
 *
 *   bun scripts/release-build.ts            # all targets into dist/release/
 *   bun scripts/release-build.ts --tag v1.2.3   # also require the tag to match
 *
 * Output (dist/release/, emptied first so nothing stale is shipped):
 *   secrets-linux-x64  secrets-linux-arm64  secrets-darwin-arm64  secrets-darwin-x64
 *   THIRD_PARTY_NOTICES.md  THIRD_PARTY_NOTICES_RUNTIME.md
 *                      the copyright notices and licenses of what the binaries
 *                      contain, copied from the repository root
 *   SHA256SUMS         (`sha256sum` format: "<hex>  <file>", sorted by file name;
 *                      the binaries and the notices),
 *                      written only once every darwin binary is validly signed
 *   UNSIGNED           instead of SHA256SUMS when built where `codesign` is
 *                      not available (Linux): lists the darwin binaries to sign
 *                      with `bun scripts/release-sign.ts` on macOS
 *
 * Steps, each fatal on failure:
 * 1. The version comes from `src/version.ts` (what `secrets --version`
 *    prints). `package.json` must agree, and so must `--tag` when given.
 * 2. The intake UI is rebuilt (`scripts/build-ui.ts`), and the generated
 *    module's source hash is checked against the sources right before and
 *    right after compiling, so a binary can never embed stale UI documents.
 * 3. The Bun running this script (it bundles our code) must have the pinned
 *    version, which is checked before anything else, and be the pinned
 *    build for this machine (`scripts/bun-runtimes.sha256`): fatal with
 *    `--tag`, a warning otherwise. Every target is compiled against the
 *    pinned, verified runtime for that platform (`--compile-executable-path`,
 *    scripts/bun-runtimes.ts), never one the compiler downloads itself.
 * 4. Every target is compiled with the same flags as `bun run build`
 *    (COMPILE_FLAGS in scripts/release-targets.ts, which both use). Standalone
 *    Bun executables otherwise load `.env` and `bunfig.toml` from the
 *    working directory at startup: a `.env` could change SECRETS_VAULT and
 *    a `bunfig.toml` `preload` runs code inside the server before hardening.
 * 5. darwin binaries: Bun leaves darwin-x64 with the runtime's own Developer
 *    ID signature, which does not cover our code. On macOS they are re-signed
 *    ad hoc (scripts/release-sign.ts). Elsewhere a stale signature is
 *    stripped (scripts/macho.ts), the binary stays unsigned, and SHA256SUMS
 *    is not written: this machine cannot sign.
 * 6. The binary for the build machine's own platform, if it is one of the
 *    targets, must report the version.
 */
import { spawnSync } from "node:child_process"
import { copyFileSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { hostBunIsPinned, requirePinnedBun, verifiedRuntime } from "./bun-runtimes.ts"
import { codeSignature, stripCodeSignature } from "./macho.ts"
import { signDarwin } from "./release-sign.ts"
import {
  COMPILE_FLAGS,
  DARWIN_FILES,
  hostTarget,
  NOTICES_FILES,
  outDir,
  TARGETS,
  writeSums,
} from "./release-targets.ts"
import { repoRoot } from "./repo-root.ts"
import { uiSourceHash } from "./ui-source-hash.ts"

const fail = (message: string): never => {
  console.error(`release-build: ${message}`)
  process.exit(1)
}

const run = (cmd: string, args: ReadonlyArray<string>): string => {
  const r = spawnSync(cmd, args, {
    cwd: repoRoot,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "inherit"],
  })
  if (r.status !== 0) fail(`${cmd} ${args.join(" ")} exited with ${r.status ?? r.signal}`)
  return r.stdout
}

const readVersion = (): string => {
  const source = readFileSync(join(repoRoot, "src/version.ts"), "utf8")
  const m = /^export const VERSION = "(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)"$/m.exec(source)
  if (m?.[1] === undefined) return fail('src/version.ts has no VERSION = "x.y.z"')
  const pkg = JSON.parse(readFileSync(join(repoRoot, "package.json"), "utf8")) as {
    version?: string
  }
  if (pkg.version !== m[1]) fail(`package.json version ${pkg.version} != src/version.ts ${m[1]}`)
  return m[1]
}

/** The same freshness check as src/ui/assets.bun.test.ts, without Vitest. */
const checkUiFresh = async (when: string): Promise<void> => {
  const path = join(repoRoot, "src/ui/generated/assets.ts")
  const mod = (await import(`${path}?t=${Date.now()}`)) as {
    SOURCE_HASH: string
    BUN_VERSION: string
    BUNDLED_FILES: ReadonlyArray<string>
  }
  if (mod.BUN_VERSION !== Bun.version)
    fail(`UI built by Bun ${mod.BUN_VERSION}, this is ${Bun.version}`)
  if (mod.SOURCE_HASH !== uiSourceHash(mod.BUNDLED_FILES, Bun.version)) {
    fail(`UI assets are stale ${when}: the sources changed since build-ui ran`)
  }
}

const main = async () => {
  requirePinnedBun("release-build")
  const args = process.argv.slice(2)
  if (!(args.length === 0 || (args.length === 2 && args[0] === "--tag"))) {
    fail("usage: bun scripts/release-build.ts [--tag vX.Y.Z]")
  }
  const tag = args[1]

  const version = readVersion()
  if (tag !== undefined && tag !== `v${version}`) fail(`tag ${tag} != v${version} (src/version.ts)`)

  rmSync(outDir, { recursive: true, force: true })
  mkdirSync(outDir, { recursive: true })
  // The licenses of what the binaries contain must accompany every copy of them.
  for (const file of NOTICES_FILES) copyFileSync(join(repoRoot, file), join(outDir, file))

  run(process.execPath, ["scripts/build-ui.ts"])
  await checkUiFresh("before compiling")

  if (!hostBunIsPinned()) {
    const text = `this Bun (${Bun.version}, ${process.execPath}) is not the pinned build in scripts/bun-runtimes.sha256`
    if (tag !== undefined) fail(text)
    console.error(`release-build: warning: ${text}`)
  }

  for (const target of TARGETS) {
    const outfile = join(outDir, `secrets-${target.name}`)
    let runtime: string
    try {
      runtime = await verifiedRuntime(target.bun)
    } catch (error) {
      return fail(`Bun runtime for ${target.bun}: ${(error as Error).message}`)
    }
    run(process.execPath, [
      "build",
      ...COMPILE_FLAGS,
      `--target=${target.bun}`,
      `--compile-executable-path=${runtime}`,
      "src/bin.ts",
      "--outfile",
      outfile,
    ])
    if (statSync(outfile).size === 0) fail(`${outfile} is empty`)
  }

  await checkUiFresh("after compiling")

  // darwin signatures (step 5).
  let unsigned: Array<string> = []
  if (process.platform === "darwin") {
    signDarwin(outDir)
  } else {
    for (const file of DARWIN_FILES) {
      const path = join(outDir, file)
      const data = readFileSync(path)
      const sig = codeSignature(data)
      if (sig.signed && sig.valid && sig.ident !== "bun") continue
      if (sig.signed) writeFileSync(path, stripCodeSignature(data), { mode: 0o755 })
      unsigned.push(file)
    }
    unsigned = unsigned.sort()
  }

  const host = hostTarget()
  if (host !== undefined && TARGETS.some((t) => t.name === host)) {
    const out = run(join(outDir, `secrets-${host}`), ["--version"]).trim()
    if (out !== `secrets v${version}`)
      fail(`secrets-${host} --version printed ${JSON.stringify(out)}`)
  }

  let lines = ""
  if (unsigned.length > 0) {
    writeFileSync(
      join(outDir, "UNSIGNED"),
      `${unsigned.join("\n")}\n# Not signed: codesign exists only on macOS. Sign with\n# \`bun scripts/release-sign.ts\` on macOS (the release workflow does),\n# which also writes SHA256SUMS. Do not publish these files as they are.\n`,
    )
  } else {
    try {
      lines = writeSums(outDir)
    } catch (error) {
      fail((error as Error).message)
    }
  }

  console.error(`release-build: v${version}, Bun ${Bun.version}, in dist/release/`)
  for (const t of TARGETS) {
    const size = statSync(join(outDir, `secrets-${t.name}`)).size
    console.error(`  secrets-${t.name}  ${(size / 1024 / 1024).toFixed(1)} MiB`)
  }
  if (unsigned.length > 0) {
    console.error(
      `release-build: NOT SIGNED: ${unsigned.join(", ")} (this machine cannot sign macOS binaries; ` +
        "a stale signature was stripped). No SHA256SUMS written; run `bun scripts/release-sign.ts` " +
        "on macOS to sign them and write it.",
    )
  } else {
    process.stderr.write(lines)
  }
}

if (import.meta.main) await main()
