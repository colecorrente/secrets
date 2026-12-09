// A Satteri HAST plugin that lets the pages link to each other the way GitHub
// reads them: a relative link to a `.md` file in src/content/docs/ becomes
// that page's route on the site (`./local-store.md#expiry` ->
// `/secrets/local-store/#expiry`), and a relative link that leaves
// src/content/docs/ (`../../../../security.md`) becomes the file's URL on
// GitHub, since the site does not publish the rest of the repository.
// Absolute URLs, root-relative paths and `#anchors` are left alone.
import { dirname, relative, resolve, sep } from "node:path"
import { fileURLToPath } from "node:url"

const CONTENT_ROOT = fileURLToPath(new URL("../src/content/docs/", import.meta.url))
const REPO_ROOT = fileURLToPath(new URL("../../../", import.meta.url))

const isRelative = (href) => href !== "" && !/^([a-z][a-z0-9+.-]*:|\/|#)/i.test(href)

const toPosix = (path) => path.split(sep).join("/")

/**
 * @param {{ base: string, repo: string, branch: string }} options
 *   `base` is Astro's `base` (no trailing slash), `repo` the repository's
 *   GitHub URL, `branch` the branch GitHub links point at.
 */
export const mdLinks = ({ base, repo, branch }) => ({
  name: "md-links",
  element: {
    filter: ["a"],
    visit(node, ctx) {
      const href = node.properties?.href
      if (typeof href !== "string" || !isRelative(href) || ctx.fileURL === undefined) return
      const hashAt = href.indexOf("#")
      const path = hashAt === -1 ? href : href.slice(0, hashAt)
      const hash = hashAt === -1 ? "" : href.slice(hashAt)
      if (path === "") return
      const target = resolve(dirname(fileURLToPath(ctx.fileURL)), decodeURI(path))
      const inContent = relative(CONTENT_ROOT, target)
      if (!inContent.startsWith("..") && inContent.endsWith(".md")) {
        const slug = toPosix(inContent.slice(0, -".md".length)).replace(/(^|\/)index$/, "")
        ctx.setProperty(node, "href", `${base}/${slug === "" ? "" : `${slug}/`}${hash}`)
        return
      }
      const inRepo = relative(REPO_ROOT, target)
      if (inRepo.startsWith("..")) {
        throw new Error(`md-links: ${href} in ${ctx.fileURL.pathname} leaves the repository`)
      }
      ctx.setProperty(node, "href", `${repo}/blob/${branch}/${encodeURI(toPosix(inRepo))}${hash}`)
    },
  },
})
