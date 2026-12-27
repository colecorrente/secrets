/**
 * Writes THIRD_PARTY_NOTICES_RUNTIME.md: the licenses of the Bun runtime that
 * every `secrets` binary contains. Run with the pinned Bun, and with network
 * access, after changing the version in `scripts/bun-runtimes.sha256`:
 *
 *   bun scripts/runtime-notices.ts
 *
 * Every text is downloaded from the project it belongs to, at the commit this
 * version of Bun is built from, and written unchanged (CRLF becomes LF):
 * Bun's own license file, the license of each native library its build fetches
 * (`scripts/build/deps/` in Bun's repository names the commits), of WebKit and
 * of the ICU built with it; and, from their published archives, checked
 * against the lock files, the licenses of the Rust crates and npm packages
 * (`scripts/runtime-packages.ts`). Nothing is written if a download fails, if
 * Bun's build has a library `LICENSE_FILES` does not know, if a package has no
 * license text, or if the running Bun is not the pinned version built from the
 * commit its tag names.
 */
import { writeFileSync } from "node:fs"
import { join } from "node:path"
import { readPins } from "./bun-runtimes.ts"
import { COMPILE_FLAGS, RUNTIME_NOTICES_FILE } from "./release-targets.ts"
import { repoRoot } from "./repo-root.ts"
import {
  cratesOf,
  distinct,
  licenseOf,
  type LicensedPackage,
  licenseTexts,
  needsSource,
  npmPackage,
  npmPackagesOf,
  type Package,
  packagesSection,
  unpack,
  withMplText,
} from "./runtime-packages.ts"

interface Library {
  readonly title: string
  /** License files in the library's repository. */
  readonly files: ReadonlyArray<string>
  /** The license is the first comment of a source file. */
  readonly inComment?: boolean
}

/** Bun's `scripts/build/deps/<key>.ts`; a string says why there is no text here. */
const LICENSE_FILES: Readonly<Record<string, Library | string>> = {
  webkit: {
    title: "WebKit (JavaScriptCore, WTF, bmalloc and parts of WebCore)",
    files: [
      "Source/JavaScriptCore/COPYING.LIB",
      "Source/WebCore/LICENSE-APPLE",
      "Source/WTF/LICENSE-LLVM.txt",
      "Source/WTF/LICENSE-dragonbox.txt",
      "Source/WTF/LICENSE-libc++.txt",
      "Source/WTF/LICENSE-simde.txt",
      "Source/WTF/wtf/simdutf/LICENSE-simdutf.txt",
      "Source/WTF/wtf/fast_float/LICENSE",
    ],
  },
  tinycc: { title: "TinyCC", files: ["COPYING"] },
  boringssl: { title: "BoringSSL", files: ["LICENSE"] },
  brotli: { title: "Brotli", files: ["LICENSE"] },
  cares: { title: "c-ares", files: ["LICENSE.md"] },
  hdrhistogram: { title: "HdrHistogram_c", files: ["LICENSE.txt"] },
  highway: { title: "Highway", files: ["LICENSE"] },
  libarchive: { title: "libarchive", files: ["COPYING"] },
  libdeflate: { title: "libdeflate", files: ["COPYING"] },
  "libjpeg-turbo": { title: "libjpeg-turbo", files: ["LICENSE.md", "README.ijg"] },
  libspng: { title: "libspng", files: ["LICENSE"] },
  libwebp: { title: "libwebp", files: ["COPYING", "PATENTS"] },
  lolhtml: { title: "lol-html", files: ["LICENSE"] },
  lshpack: { title: "ls-hpack", files: ["LICENSE"] },
  lsqpack: { title: "ls-qpack", files: ["LICENSE"] },
  lsquic: { title: "lsquic", files: ["LICENSE", "LICENSE.chrome"] },
  mimalloc: { title: "mimalloc", files: ["LICENSE"] },
  picohttpparser: { title: "picohttpparser", files: ["picohttpparser.c"], inComment: true },
  "rust-argon2": { title: "rust-argon2", files: ["LICENSE-MIT"] },
  zlib: { title: "zlib-ng", files: ["LICENSE.md"] },
  zstd: { title: "Zstandard", files: ["LICENSE"] },
  libuv: "built for Windows only",
  "nodejs-headers": "header files",
  sqlite: "in the public domain",
}

/** The LGPL libraries, first in the file: their sources are named separately. */
const LGPL = ["webkit", "tinycc"]

/** Libraries whose sources are in Bun's own repository. */
const IN_BUN: ReadonlyArray<Library> = [
  { title: "uSockets", files: ["packages/bun-usockets/LICENSE"] },
  { title: "uWebSockets", files: ["packages/bun-uws/LICENSE"] },
  { title: "clap", files: ["src/clap/LICENSE"] },
]

const fail = (message: string): never => {
  console.error(`runtime-notices: ${message}`)
  process.exit(1)
}

const get = async (url: string, accept = "*/*"): Promise<Response> =>
  fetch(url, { headers: { accept, "user-agent": "runtime-notices" } })

/** One file of a GitHub repository at a commit, or undefined if it has none by that name. */
const fileIfAny = async (
  repo: string,
  commit: string,
  path: string,
): Promise<string | undefined> => {
  const raw = path.split("/").map(encodeURIComponent).join("/")
  let response = await get(`https://raw.githubusercontent.com/${repo}/${commit}/${raw}`)
  if (response.status === 404) {
    // The pin may be an annotated tag's own hash, which only the API resolves.
    response = await get(
      `https://api.github.com/repos/${repo}/contents/${raw}?ref=${commit}`,
      "application/vnd.github.raw+json",
    )
  }
  if (response.status === 404) return undefined
  if (!response.ok) return fail(`${repo}@${commit} ${path}: HTTP ${response.status}`)
  return (await response.text()).replaceAll("\r\n", "\n")
}

const file = async (repo: string, commit: string, path: string): Promise<string> =>
  (await fileIfAny(repo, commit, path)) ?? fail(`${repo}@${commit} has no ${path}`)

/** Verbatim, in a fence longer than any run of backticks in the text. */
const fenced = (text: string): string => {
  const longest = Math.max(2, ...[...text.matchAll(/`+/g)].map((m) => m[0].length))
  const fence = "`".repeat(longest + 1)
  return `${fence}\n${text.replace(/^\n+|\s+$/g, "")}\n${fence}\n`
}

const tree = (repo: string, commit: string) => `https://github.com/${repo}/tree/${commit}`

const section = async (library: Library, repo: string, commit: string): Promise<string> => {
  let out = `### ${library.title}\n\nSource: <${tree(repo, commit)}>\n`
  for (const path of library.files) {
    let text = await file(repo, commit, path)
    if (library.inComment === true) {
      const comment = /^\/\*([\s\S]*?)\*\//.exec(text)?.[1]
      if (comment === undefined) return fail(`${repo} ${path} does not start with a comment`)
      text = comment.replace(/^ \* ?/gm, "")
    }
    out += `\n\`${path}\`:\n\n${fenced(text)}`
  }
  return out
}

/** The license in a crate's repository, at the commit the crate was published from. */
const textFromRepository = async (files: ReadonlyMap<string, string>): Promise<string[]> => {
  const url = /^repository = "https:\/\/github\.com\/([\w.-]+\/[\w.-]+?)(?:\.git)?[/"]/m
  const repo = url.exec(files.get("Cargo.toml") ?? "")?.[1]
  const vcs = JSON.parse(files.get(".cargo_vcs_info.json") ?? "{}") as { git?: { sha1: string } }
  if (repo === undefined || vcs.git === undefined) return []
  for (const path of ["LICENSE-MIT", "LICENSE", "LICENSE.md"]) {
    const text = await fileIfAny(repo, vcs.git.sha1, path)
    if (text !== undefined) return [text]
  }
  return []
}

const licensed = async (pkg: Package): Promise<LicensedPackage> => {
  const response = await get(pkg.url)
  if (!response.ok) return fail(`${pkg.url}: HTTP ${response.status}`)
  const files = unpack(pkg, await response.bytes())
  const license = licenseOf(pkg, files)
  const inArchive = licenseTexts(license, files)
  const texts = inArchive.length > 0 ? inArchive : await textFromRepository(files)
  return { ...pkg, license, texts: texts.map((text) => text.replaceAll("\r\n", "\n")) }
}

/** The packages with their licenses, a few downloads at a time. */
const allLicensed = async (packages: ReadonlyArray<Package>): Promise<LicensedPackage[]> => {
  const wanted = distinct(packages)
  const done: Array<LicensedPackage> = []
  while (done.length < wanted.length) {
    const next = wanted.slice(done.length, done.length + 8)
    done.push(...(await Promise.all(next.map(licensed))))
  }
  return done
}

/** The Rust release Bun is built with: the commit of its sources. */
const rustCommit = async (toolchain: string): Promise<string> => {
  const date = /^channel = "nightly-(\d{4}-\d\d-\d\d)"$/m.exec(toolchain)?.[1]
  const response = await get(
    `https://static.rust-lang.org/dist/${date}/channel-rust-nightly-git-commit-hash.txt`,
  )
  const commit = response.ok ? (await response.text()).trim() : ""
  return /^[0-9a-f]{40}$/.test(commit) ? commit : fail("no commit for Bun's Rust toolchain")
}

/**
 * The npm packages in Node's build of minimatch, which Bun's `node:fs` has a
 * copy of, and minimatch itself: the copy names them, Node's lock file at the
 * commit the copy is from has their versions.
 */
const minimatchPackages = async (glob: string): Promise<ReadonlyArray<Package>> => {
  const commit = /nodejs\/node\/blob\/([0-9a-f]{40})\/deps\/minimatch\/index\.js/.exec(glob)?.[1]
  if (commit === undefined) return fail("no commit for the minimatch in Bun's node:fs")
  const lock = JSON.parse(
    await file("nodejs/node", commit, "deps/minimatch/package-lock.json"),
  ) as {
    version: string
    packages: Record<string, { version: string; integrity: string } | undefined>
  }
  const inlined = [...glob.matchAll(/^ *"node_modules\/((?:@[\w.-]+\/)?[\w.-]+)\//gm)].map((m) => {
    const found = lock.packages[`node_modules/${m[1]}`]
    if (found === undefined) return fail(`Node's minimatch does not pin ${m[1]}`)
    return npmPackage(m[1] as string, found.version, found.integrity)
  })
  if (inlined.length === 0) return fail("no packages in the minimatch in Bun's node:fs")
  const published = await get(`https://registry.npmjs.org/minimatch/${lock.version}`)
  if (!published.ok) return fail(`minimatch ${lock.version}: HTTP ${published.status}`)
  const { dist } = (await published.json()) as { dist: { integrity: string } }
  return [npmPackage("minimatch", lock.version, dist.integrity), ...inlined]
}

const main = async (): Promise<void> => {
  const { version } = readPins()
  if (Bun.version !== version) fail(`run this with Bun ${version}, not ${Bun.version}`)
  const tag = (await (
    await get(`https://api.github.com/repos/oven-sh/bun/git/ref/tags/bun-v${version}`)
  ).json()) as { object?: { type?: string; sha?: string } }
  const bun = tag.object?.type === "commit" ? tag.object.sha : undefined
  if (bun === undefined) return fail(`no commit for the tag bun-v${version}`)
  if (Bun.revision !== bun) fail(`this Bun was built from ${Bun.revision}, its tag names ${bun}`)

  const inBun = (path: string) => file("oven-sh/bun", bun, path)
  const index = await inBun("scripts/build/deps/index.ts")
  const names = [...index.matchAll(/^import \{ \w+ \} from "\.\/([\w-]+)\.ts";$/gm)].map(
    (m) => m[1] as string,
  )
  const known = Object.keys(LICENSE_FILES).sort()
  if (names.toSorted().join() !== known.join()) {
    fail(`Bun's build has the libraries ${names.join(", ")}; update LICENSE_FILES`)
  }

  /** Where Bun's build fetches a library from. */
  const pin = async (name: string): Promise<{ repo: string; commit: string }> => {
    const source = await inBun(`scripts/build/deps/${name}.ts`)
    if (name === "webkit") {
      const commit = /WEBKIT_VERSION = "([0-9a-f]{40})"/.exec(source)?.[1]
      return { repo: "oven-sh/WebKit", commit: commit ?? fail("no commit for webkit") }
    }
    const repo = /repo: "([\w.-]+\/[\w.-]+)"/.exec(source)?.[1]
    const commit = /_COMMIT = "([0-9a-f]{40})"/.exec(source)?.[1]
    if (repo === undefined || commit === undefined) return fail(`no commit for ${name}`)
    return { repo, commit }
  }

  const fetched = names.filter((name) => typeof LICENSE_FILES[name] !== "string")
  const ordered = [...LGPL, ...fetched.filter((name) => !LGPL.includes(name)).sort()]
  const sections: Array<string> = []
  const pins = new Map<string, string>()
  for (const name of ordered) {
    const { repo, commit } = await pin(name)
    pins.set(name, tree(repo, commit))
    sections.push(await section(LICENSE_FILES[name] as Library, repo, commit))
    if (name === "webkit") {
      const icu = JSON.parse(await file(repo, commit, "icu/source.json")) as { version: string }
      const title = `ICU ${icu.version}`
      const files = ["LICENSE"]
      sections.push(await section({ title, files }, "unicode-org/icu", `release-${icu.version}`))
    }
  }
  for (const library of IN_BUN) sections.push(await section(library, "oven-sh/bun", bun))
  const rust = await rustCommit(await inBun("rust-toolchain.toml"))
  const std = { title: "The Rust standard library", files: ["LICENSE-MIT"] }
  sections.push(await section(std, "rust-lang/rust", rust))

  const crates = withMplText(
    await allLicensed([
      ...cratesOf(await inBun("Cargo.lock")),
      ...cratesOf(await file("rust-lang/rust", rust, "library/Cargo.lock")),
    ]),
  )
  const npm = await allLicensed([
    ...npmPackagesOf(await inBun("src/node-fallbacks/bun.lock")),
    ...npmPackagesOf(await inBun("packages/bun-error/bun.lock")),
    ...(await minimatchPackages(await inBun("src/js/internal/fs/glob.ts"))),
  ])
  const mpl = [...crates, ...npm].filter(needsSource)
  // The LGPL texts first, then the others.
  const lgpl = sections.filter((s) => /^### (WebKit|TinyCC)/.test(s))
  const others = sections.filter((s) => !lgpl.includes(s))

  writeFileSync(
    join(repoRoot, RUNTIME_NOTICES_FILE),
    `# Third-party notices: the Bun runtime

Every \`secrets\` binary contains the runtime of [Bun](https://bun.sh) ${version},
as its project publishes it. This file has Bun's own license file
and the licenses of the native libraries, Rust crates and npm packages Bun is
built with. What the intake form and the server contain is in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Written by \`scripts/runtime-notices.ts\` from the sources of Bun ${version}; do
not edit it by hand.

- [Sources, and using a changed library](#sources-and-using-a-changed-library)
- [Bun's license file](#buns-license-file)
- [License texts: WebKit and TinyCC](#license-texts-webkit-and-tinycc)
- [License texts: the other native libraries](#license-texts-the-other-native-libraries)
- [Rust crates](#rust-crates)
- [npm packages](#npm-packages)

## Sources, and using a changed library

JavaScriptCore and other parts of WebKit (LGPL 2) and TinyCC (LGPL 2.1) are
linked statically into Bun. The sources this version of Bun is built from:

- Bun: <${tree("oven-sh/bun", bun)}>
- WebKit: <${pins.get("webkit")}>
- TinyCC: <${pins.get("tinycc")}>,
  with the patches in \`patches/tinycc/\` of Bun's sources

To run \`secrets\` with a changed version of one of these libraries:

1. Build Bun from the sources above with your change. Bun's license file,
   below, gives the steps for WebKit.
2. Get the sources of the \`secrets\` version you have
   (<https://github.com/colecorrente/secrets>, MIT license), and in them, with
   Bun ${version}, build the binary around your Bun:

   \`\`\`sh
   bun install --frozen-lockfile
   bun run build:ui
   bun build ${COMPILE_FLAGS.join(" \\\n     ")} \\
     --compile-executable-path=/path/to/your/bun \\
     src/bin.ts --outfile dist/secrets
   \`\`\`

These packages are under the Mozilla Public License 2.0. Bun uses them as they
were published, and this is their source code:

${mpl.map((p) => `- \`${p.name}\` ${p.version}: <${p.url}>,\n  ${p.digest.replace("sha256-", "SHA-256 ")}`).join("\n")}

## Bun's license file

\`LICENSE.md\` of Bun ${version}
([formatted](https://github.com/oven-sh/bun/blob/${bun}/LICENSE.md)).
It also names projects that parts of Bun's own source code were ported from.

${fenced(await inBun("LICENSE.md"))}
## License texts: WebKit and TinyCC

${lgpl.join("\n")}
## License texts: the other native libraries

${others.join("\n")}
## Rust crates

The ${crates.length} crates that the lock files of Bun
([\`Cargo.lock\`](https://github.com/oven-sh/bun/blob/${bun}/Cargo.lock)) and of the Rust
standard library
([\`library/Cargo.lock\`](https://github.com/rust-lang/rust/blob/${rust}/library/Cargo.lock))
name. Those files do not say what a crate is for: some of these are used only
to build or test Bun, or only on other systems, and are not in the binary.
Where a crate offers a choice of licenses that includes the MIT license, the
text here is that one.

${packagesSection(crates, fenced)}
## npm packages

The ${npm.length} packages in the browser versions of Node's modules, in the error page
and in \`node:fs\` of Bun. The first two are in the binary, but \`secrets\` does
not use them.

${packagesSection(npm, fenced)}`,
  )
  console.error(
    `runtime-notices: Bun ${version}, ${sections.length} libraries, ${crates.length} crates, ` +
      `${npm.length} npm packages`,
  )
}

if (import.meta.main) await main()
