/**
 * The Rust crates and npm packages in the Bun runtime, for
 * `scripts/runtime-notices.ts`: which ones a lock file names, and what the
 * published archive of each says about its license. Nothing here downloads.
 */
import { createHash } from "node:crypto"
import { gunzipSync } from "node:zlib"

/** A published package, as a lock file pins it. */
export interface Package {
  readonly name: string
  readonly version: string
  /** Its archive (tar, gzip). */
  readonly url: string
  /** Its page for people. */
  readonly page: string
  /** Of the archive: `sha256-<hex>` (crates.io) or `sha512-<base64>` (npm). */
  readonly digest: string
}

export interface LicensedPackage extends Package {
  /** What the package says about itself, an SPDX expression. */
  readonly license: string
  readonly texts: ReadonlyArray<string>
}

const CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"

/**
 * Every crate of a `Cargo.lock` that is not in the repository itself, whatever
 * it is used for: the file does not say which ones are only for the build, the
 * tests or another system. Throws for one that is not from crates.io.
 */
export const cratesOf = (lock: string): ReadonlyArray<Package> =>
  lock
    .split(/^\[\[package\]\]$/m)
    .slice(1)
    .flatMap((block) => {
      const field = (key: string) => new RegExp(`^${key} = "([^"]+)"$`, "m").exec(block)?.[1]
      const [name, version, source, checksum] = ["name", "version", "source", "checksum"].map(field)
      if (name === undefined || version === undefined) throw new Error("Cargo.lock: no name")
      if (source === undefined) return []
      if (source !== CRATES_IO || checksum === undefined) {
        throw new Error(`Cargo.lock: ${name} ${version} is not from crates.io`)
      }
      return {
        name,
        version,
        url: `https://static.crates.io/crates/${name}/${name}-${version}.crate`,
        page: `https://crates.io/crates/${name}/${version}`,
        digest: `sha256-${checksum}`,
      }
    })

export const npmPackage = (name: string, version: string, digest: string): Package => ({
  name,
  version,
  url: `https://registry.npmjs.org/${name}/-/${name.replace(/^.*\//, "")}-${version}.tgz`,
  page: `https://www.npmjs.com/package/${name}/v/${version}`,
  digest,
})

/** Every package of a `bun.lock`. Throws for one that is not from npm. */
export const npmPackagesOf = (lock: string): ReadonlyArray<Package> => {
  const { packages } = JSON.parse(lock.replace(/,(\s*[}\]])/g, "$1")) as {
    packages: Record<string, ReadonlyArray<unknown>>
  }
  return Object.entries(packages).map(([key, entry]) => {
    const [, name, version] = /^(.+)@([^@]+)$/.exec(String(entry[0])) ?? []
    const digest = entry[3]
    if (name === undefined || version === undefined || typeof digest !== "string") {
      throw new Error(`bun.lock: ${key} is not from npm`)
    }
    return npmPackage(name, version, digest)
  })
}

/** Sorted by name, each version once. */
export const distinct = (packages: ReadonlyArray<Package>): ReadonlyArray<Package> =>
  [...new Map(packages.map((p) => [`${p.name} ${p.version}`, p])).entries()]
    .toSorted(([a], [b]) => (a < b ? -1 : 1))
    .map(([, p]) => p)

/** The files of a package's archive, by their path in the package. Throws unless it is the pinned one. */
export const unpack = (pkg: Package, archive: Uint8Array): ReadonlyMap<string, string> => {
  const [algorithm, expected] = pkg.digest.split(/-(.*)/s) as [string, string]
  const actual = createHash(algorithm)
    .update(archive)
    .digest(algorithm === "sha256" ? "hex" : "base64")
  if (actual !== expected) throw new Error(`${pkg.url} does not have the pinned digest`)
  const tar = gunzipSync(archive)
  const files = new Map<string, string>()
  let longName: string | undefined
  for (let at = 0; at + 512 <= tar.length && tar[at] !== 0;) {
    const text = (from: number, length: number) =>
      tar
        .subarray(at + from, at + from + length)
        .toString("utf8")
        .replace(/\0.*$/s, "")
    const size = Number.parseInt(text(124, 12).trim() || "0", 8)
    const type = text(156, 1)
    const body = tar.subarray(at + 512, at + 512 + size).toString("utf8")
    if (type === "L") longName = body.replace(/\0.*$/s, "")
    else {
      const prefix = text(257, 5) === "ustar" ? text(345, 155) : ""
      const path = longName ?? (prefix === "" ? text(0, 100) : `${prefix}/${text(0, 100)}`)
      longName = undefined
      // The first folder is the package's own (`package/`, `<name>-<version>/`).
      if (type === "" || type === "0") files.set(path.replace(/^[^/]+\//, ""), body)
    }
    at += 512 + Math.ceil(size / 512) * 512
  }
  return files
}

/** What a package's manifest says about its license; `/` is an old way to write OR. */
export const licenseOf = (pkg: Package, files: ReadonlyMap<string, string>): string => {
  const cargo = files.get("Cargo.toml")
  const manifest = files.get("package.json")
  const license =
    cargo !== undefined
      ? /^license = "([^"]+)"$/m.exec(cargo)?.[1]
      : manifest !== undefined
        ? (JSON.parse(manifest) as { license?: unknown }).license
        : undefined
  if (typeof license !== "string") throw new Error(`${pkg.name} ${pkg.version} names no license`)
  return license.replace(/\s*\/\s*/g, " OR ")
}

/** Whether the MIT license alone is enough to pass the package on. */
const offersMit = (license: string): boolean =>
  !/\bAND\b/.test(license) && license.split(" OR ").some((id) => /^MIT(?:-0)?$/.test(id))

/**
 * Whether passing on a binary needs a word on where the source is (MPL 2.0,
 * section 3.2). Throws for another license of this kind, which needs a look.
 */
export const needsSource = ({ name, version, license }: LicensedPackage): boolean => {
  if (offersMit(license) || !/MPL|GPL|EPL|CDDL|EUPL|OSL/.test(license)) return false
  if (license === "MPL-2.0") return true
  throw new Error(`${name} ${version} is under ${license}: say here what that asks for`)
}

const LICENSE_FILE = /^(?:licen[cs]e|copying|copyright|notice|patents|unlicense)|^licen[cs]es\//i

/**
 * The license texts in a package's archive: the MIT one when that is offered
 * and has a file of its own, or else every one; or else what the README or the
 * AUTHORS file has. None: the caller looks in the package's repository.
 */
export const licenseTexts = (
  license: string,
  files: ReadonlyMap<string, string>,
): ReadonlyArray<string> => {
  const all = [...files.keys()].filter((path) => LICENSE_FILE.test(path)).sort()
  const mit = offersMit(license) ? all.filter((path) => /mit/i.test(path)) : []
  const texts = (mit.length > 0 ? mit : all).map((path) => files.get(path) as string)
  if (texts.length > 0) return texts
  const readme = [...files.keys()].find((path) => /^readme(?:\.md)?$/i.test(path))
  const section = /^#+ *licen[cs]e *\n(.*?)(?=^#+ |^\[\w+\]: |(?![^]))/ims.exec(
    readme === undefined ? "" : (files.get(readme) as string).replaceAll("\r\n", "\n"),
  )?.[1]
  // Only a whole text: many of these just name the license.
  return [section, files.get("AUTHORS")]
    .filter((text) => text !== undefined && /permission is hereby granted/i.test(text))
    .slice(0, 1) as ReadonlyArray<string>
}

/**
 * The MPL 2.0 names no copyright holder, so its text is the same everywhere:
 * a package under it that has no text gets the one another package has.
 */
export const withMplText = (
  packages: ReadonlyArray<LicensedPackage>,
): ReadonlyArray<LicensedPackage> => {
  const texts = packages.find((p) => p.license === "MPL-2.0" && p.texts.length > 0)?.texts ?? []
  return packages.map((p) =>
    p.license === "MPL-2.0" && p.texts.length === 0 ? { ...p, texts } : p,
  )
}

/** A table of the packages, and each license text once, under the packages it is from. */
export const packagesSection = (
  packages: ReadonlyArray<LicensedPackage>,
  fenced: (text: string) => string,
): string => {
  const without = packages.filter((p) => p.texts.length === 0)
  if (without.length > 0) {
    throw new Error(
      `no license text for ${without.map((p) => `${p.name} ${p.version}`).join(", ")}`,
    )
  }
  const byText = new Map<string, Array<string>>()
  for (const { name, version, texts } of packages) {
    for (const text of new Set(texts.map(fenced))) {
      byText.set(text, [...(byText.get(text) ?? []), `\`${name}\` ${version}`])
    }
  }
  const rows = packages.map((p) => `| [\`${p.name}\` ${p.version}](${p.page}) | ${p.license} |`)
  const texts = [...byText].map(([text, names]) => `License of ${names.join(", ")}:\n\n${text}`)
  return `| Package | License |\n|---|---|\n${rows.join("\n")}\n\n${texts.join("\n")}`
}
