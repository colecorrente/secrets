/**
 * The pages link to each other the way GitHub reads them: by relative links
 * to the Markdown files (`../guides/local-store.md#expiry`). This Markdown
 * plugin rewrites such a link, when Astro builds the site, to the page's
 * route under the site's base (`/secrets/guides/local-store/#expiry`), and a
 * relative link that leaves the content directory (`../../../security.md`)
 * to the file's URL on GitHub, since the site does not publish the rest of
 * the repository. A relative link that would leave the repository fails the
 * build. Anything else (an absolute URL, `/route/`, `#anchor`) is left alone;
 * images are `<img>`, which the plugin does not visit.
 *
 * It imports nothing from Astro or Satteri, so that the root `unit` project
 * runs its test and the root `tsc` checks it without the site's
 * dependencies installed: the part of Satteri's API it uses is declared
 * below.
 */
import { join, posix, relative, sep } from "node:path"
import { fileURLToPath } from "node:url"

/** The content directory, relative to the repository root, with `/`. */
export const CONTENT_PATH = "docs/src/content/docs"

/** The content directory on disk: page paths are relative to it. */
export const CONTENT_DIR = join(import.meta.dirname, "content", "docs")

/** Where the links point: Astro's `base` (no trailing slash) and the repository on GitHub. */
export interface LinkTargets {
  readonly base: string
  readonly repo: string
  readonly branch: string
}

/**
 * What `href`, written in the page at `page` (a path relative to the content
 * directory, with `/`), becomes on the site: a page's route, a GitHub URL, or
 * `undefined` to leave it as written. Throws for a relative link that leaves
 * the repository.
 */
export const siteLink = (page: string, href: string, to: LinkTargets): string | undefined => {
  if (href === "" || /^([a-z][a-z0-9+.-]*:|\/|#)/i.test(href)) return undefined
  const hashAt = href.indexOf("#")
  const path = hashAt === -1 ? href : href.slice(0, hashAt)
  const hash = hashAt === -1 ? "" : href.slice(hashAt)
  if (path === "") return undefined
  const target = posix.normalize(posix.join(posix.dirname(page), decodeURI(path)))
  if (!target.startsWith("../") && target.endsWith(".md")) {
    const route = target.slice(0, -".md".length).replace(/(^|\/)index$/, "")
    return `${to.base}/${route === "" ? "" : `${route}/`}${hash}`
  }
  const inRepo = posix.normalize(posix.join(CONTENT_PATH, target))
  if (inRepo === ".." || inRepo.startsWith("../")) {
    throw new Error(`md-links: ${href} in ${page} leaves the repository`)
  }
  return `${to.repo}/blob/${to.branch}/${encodeURI(inRepo)}${hash}`
}

/** The part of a HAST element and of Satteri's visitor context the plugin uses. */
interface Element {
  readonly properties?: { readonly href?: unknown }
}
interface Context {
  readonly setProperty: (node: Element, key: string, value: unknown) => void
}

/**
 * The Satteri HAST plugin (Astro's Markdown processor): for a page under the
 * content directory, rewrites each `<a href>` as `siteLink` says.
 */
export const mdLinksPlugin =
  (to: LinkTargets) =>
  ({ fileURL }: { readonly fileURL: URL | undefined }) => {
    if (fileURL === undefined) return undefined
    const page = relative(CONTENT_DIR, fileURLToPath(fileURL)).split(sep).join("/")
    if (page.startsWith("../")) return undefined
    return {
      name: "secrets-md-links",
      element: {
        filter: ["a"],
        visit: (node: Element, ctx: Context) => {
          const href = node.properties?.href
          if (typeof href !== "string") return
          const link = siteLink(page, href, to)
          if (link !== undefined) ctx.setProperty(node, "href", link)
        },
      },
    }
  }

/** The part of Astro's Satteri processor (`config.markdown.processor`) the integration uses. */
interface Processor {
  readonly name?: string
  readonly options?: {
    readonly hastPlugins?: Array<unknown>
    readonly features?: Record<string, unknown>
  }
}

/**
 * An Astro integration that adds `mdLinksPlugin` to Astro's default Markdown
 * processor (Satteri) and turns smart punctuation off: the pages quote the
 * tool's messages byte for byte, straight quotes and `--` included. List it
 * before Starlight so the rewrite runs before Starlight's own plugins.
 */
export const mdLinks = (to: LinkTargets) => ({
  name: "secrets-md-links",
  hooks: {
    "astro:config:setup": ({ config }: { config: { markdown: { processor?: Processor } } }) => {
      const processor = config.markdown.processor
      const options = processor?.options
      if (
        processor?.name !== "satteri" ||
        !Array.isArray(options?.hastPlugins) ||
        typeof options?.features !== "object"
      ) {
        throw new Error("secrets-md-links: expected Astro's Satteri Markdown processor")
      }
      options.features["smartPunctuation"] = false
      options.hastPlugins.push(mdLinksPlugin(to))
    },
  },
})
