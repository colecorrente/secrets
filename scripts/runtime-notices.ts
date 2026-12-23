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
 * of the ICU built with it. Nothing is written if a download fails, if Bun's
 * build has a library `LICENSE_FILES` does not know, or if the running Bun is
 * not the pinned version built from the commit its tag names.
 */
import { writeFileSync } from "node:fs"
import { join } from "node:path"
import { readPins } from "./bun-runtimes.ts"
import { COMPILE_FLAGS, RUNTIME_NOTICES_FILE } from "./release-targets.ts"
import { repoRoot } from "./repo-root.ts"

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

/** One file of a GitHub repository at a commit. */
const file = async (repo: string, commit: string, path: string): Promise<string> => {
  const raw = path.split("/").map(encodeURIComponent).join("/")
  let response = await get(`https://raw.githubusercontent.com/${repo}/${commit}/${raw}`)
  if (response.status === 404) {
    // The pin may be an annotated tag's own hash, which only the API resolves.
    response = await get(
      `https://api.github.com/repos/${repo}/contents/${raw}?ref=${commit}`,
      "application/vnd.github.raw+json",
    )
  }
  if (!response.ok) return fail(`${repo}@${commit} ${path}: HTTP ${response.status}`)
  return (await response.text()).replaceAll("\r\n", "\n")
}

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
  // The LGPL texts first, then the others.
  const lgpl = sections.filter((s) => /^### (WebKit|TinyCC)/.test(s))
  const others = sections.filter((s) => !lgpl.includes(s))

  writeFileSync(
    join(repoRoot, RUNTIME_NOTICES_FILE),
    `# Third-party notices: the Bun runtime

Every \`secrets\` binary contains the runtime of [Bun](https://bun.sh) ${version},
as its project publishes it. This file has Bun's own license file
and the licenses of the native libraries Bun is built with. What the intake
form and the server contain is in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Written by \`scripts/runtime-notices.ts\` from the sources of Bun ${version}; do
not edit it by hand.

- [Sources, and using a changed library](#sources-and-using-a-changed-library)
- [Bun's license file](#buns-license-file)
- [License texts: WebKit and TinyCC](#license-texts-webkit-and-tinycc)
- [License texts: the other native libraries](#license-texts-the-other-native-libraries)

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

## Bun's license file

\`LICENSE.md\` of Bun ${version}
([formatted](https://github.com/oven-sh/bun/blob/${bun}/LICENSE.md)).
It does not name the Rust crates Bun uses; those are listed in
[Bun's \`Cargo.lock\`](https://github.com/oven-sh/bun/blob/${bun}/Cargo.lock).

${fenced(await inBun("LICENSE.md"))}
## License texts: WebKit and TinyCC

${lgpl.join("\n")}
## License texts: the other native libraries

${others.join("\n")}`,
  )
  console.error(`runtime-notices: Bun ${version}, ${sections.length} libraries`)
}

if (import.meta.main) await main()
