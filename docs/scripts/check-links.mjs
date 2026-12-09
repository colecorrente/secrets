// Checks every internal link of the built site, with no dependency:
//
//   node scripts/check-links.mjs dist
//
// Walks the built HTML, takes every `href`, `src` and `srcset` URL that stays
// on the site (not another scheme or host), and fails unless it names a built
// file under the site's base (/secrets/) and, for a `#fragment`, an element
// with that id or name on the target page. Prints each broken link and exits
// 1; prints a count and exits 0 when there is none.
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs"
import { join, relative, sep } from "node:path"

const BASE = "/secrets/"
const ORIGIN = "https://site.invalid"

const root = process.argv[2]
if (root === undefined || !existsSync(root) || !statSync(root).isDirectory()) {
  process.stderr.write("usage: node scripts/check-links.mjs <built site directory>\n")
  process.exit(2)
}

const walk = (dir) =>
  readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name)
    return entry.isDirectory() ? walk(path) : [path]
  })

const pages = walk(root).filter((path) => path.endsWith(".html"))

const decodeEntities = (value) =>
  value
    .replaceAll("&amp;", "&")
    .replaceAll("&quot;", '"')
    .replaceAll("&#39;", "'")
    .replaceAll("&lt;", "<")
    .replaceAll("&gt;", ">")

/** The URL of a built page, as the site serves it. */
const pageUrl = (file) => {
  const rel = relative(root, file).split(sep).join("/")
  const path = rel === "index.html" ? "" : rel.endsWith("/index.html") ? rel.slice(0, -10) : rel
  return new URL(`${BASE}${path}`, ORIGIN)
}

/** The built file a site path names, or undefined. */
const fileFor = (pathname) => {
  if (!pathname.startsWith(BASE) && `${pathname}/` !== BASE) return undefined
  const rel = decodeURIComponent(pathname.slice(BASE.length))
  const candidates =
    rel === "" || rel.endsWith("/") ? [join(rel, "index.html")] : [rel, join(rel, "index.html")]
  for (const candidate of candidates) {
    const path = join(root, candidate)
    if (existsSync(path) && statSync(path).isFile()) return path
  }
  return undefined
}

const idsCache = new Map()
const idsOf = (file) => {
  let ids = idsCache.get(file)
  if (ids === undefined) {
    const html = readFileSync(file, "utf8")
    ids = new Set(
      [...html.matchAll(/\s(?:id|name)\s*=\s*["']([^"']*)["']/g)].map((m) => decodeEntities(m[1])),
    )
    idsCache.set(file, ids)
  }
  return ids
}

const ATTRIBUTE = /\s(href|src|srcset)\s*=\s*(?:"([^"]*)"|'([^']*)')/g

const broken = []
let checked = 0
for (const page of pages) {
  const html = readFileSync(page, "utf8")
  const from = pageUrl(page)
  for (const match of html.matchAll(ATTRIBUTE)) {
    const raw = decodeEntities(match[2] ?? match[3] ?? "")
    const values =
      match[1] === "srcset"
        ? raw.split(",").map((part) => part.trim().split(/\s+/)[0] ?? "")
        : [raw]
    for (const value of values) {
      if (value === "" || /^[a-z][a-z0-9+.-]*:/i.test(value) || value.startsWith("//")) continue
      const url = new URL(value, from)
      checked += 1
      const target = fileFor(url.pathname)
      const where = `${relative(root, page)}: ${value}`
      if (target === undefined) {
        broken.push(`${where} (no such file)`)
        continue
      }
      const fragment = decodeURIComponent(url.hash.slice(1))
      if (fragment !== "" && target.endsWith(".html") && !idsOf(target).has(fragment)) {
        broken.push(`${where} (no element with id "${fragment}")`)
      }
    }
  }
}

if (broken.length > 0) {
  process.stderr.write(`check-links: ${broken.length} broken internal link(s):\n`)
  for (const line of broken) process.stderr.write(`  ${line}\n`)
  process.exit(1)
}
process.stdout.write(
  `check-links: ${checked} internal links in ${pages.length} pages, all resolve\n`,
)
