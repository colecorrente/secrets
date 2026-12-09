import { join } from "node:path"
import { pathToFileURL } from "node:url"
import { describe, expect, it } from "vitest"
import { CONTENT_DIR, mdLinks, mdLinksPlugin, siteLink } from "./md-links.ts"

const TO = { base: "/secrets", repo: "https://github.com/colecorrente/secrets", branch: "main" }
const BLOB = "https://github.com/colecorrente/secrets/blob/main"

describe("relative links in the pages become site routes or GitHub URLs", () => {
  it("a page next to, above or below the linking page", () => {
    expect(siteLink("guides/1password.md", "./local-store.md", TO)).toBe(
      "/secrets/guides/local-store/",
    )
    expect(siteLink("guides/1password.md", "intake-form.md", TO)).toBe(
      "/secrets/guides/intake-form/",
    )
    expect(siteLink("start/how-it-works.md", "../reference/configuration.md", TO)).toBe(
      "/secrets/reference/configuration/",
    )
    expect(siteLink("guides/local-store.md", "../what-it-protects.md", TO)).toBe(
      "/secrets/what-it-protects/",
    )
    expect(siteLink("index.md", "./start/getting-started.md", TO)).toBe(
      "/secrets/start/getting-started/",
    )
  })

  it("keeps the anchor", () => {
    expect(siteLink("project/status.md", "../start/getting-started.md#build-from-source", TO)).toBe(
      "/secrets/start/getting-started/#build-from-source",
    )
  })

  it("an index page is its directory's route", () => {
    expect(siteLink("guides/1password.md", "../index.md", TO)).toBe("/secrets/")
    expect(siteLink("index.md", "./index.md#learn-more", TO)).toBe("/secrets/#learn-more")
  })

  it("a link out of the content directory is the file on GitHub, anchor kept", () => {
    expect(siteLink("what-it-protects.md", "../../../security.md#links", TO)).toBe(
      `${BLOB}/docs/security.md#links`,
    )
    expect(siteLink("start/getting-started.md", "../../../../design.md", TO)).toBe(
      `${BLOB}/docs/design.md`,
    )
    expect(siteLink("start/getting-started.md", "../../../../../scripts/install.sh", TO)).toBe(
      `${BLOB}/scripts/install.sh`,
    )
    // A file that is not a page, even inside the content directory, is not published.
    expect(siteLink("index.md", "./notes.txt", TO)).toBe(`${BLOB}/docs/src/content/docs/notes.txt`)
  })

  it("a link that leaves the repository fails the build", () => {
    expect(() => siteLink("index.md", "../../../../../outside.md", TO)).toThrow(
      /leaves the repository/,
    )
    expect(() => siteLink("guides/1password.md", "../../../../../../x", TO)).toThrow(
      /leaves the repository/,
    )
  })

  it("leaves everything else alone", () => {
    for (const href of [
      "https://example.com/a.md",
      "mailto:someone@example.com",
      "/secrets/guides/local-store/",
      "#expiry",
      "",
    ]) {
      expect(siteLink("guides/1password.md", href, TO), href).toBeUndefined()
    }
  })

  it("the plugin rewrites the hrefs of links in a page under the content directory, and nothing else", () => {
    const set: Array<[unknown, string, unknown]> = []
    const ctx = {
      setProperty: (node: unknown, key: string, value: unknown) =>
        void set.push([node, key, value]),
    }
    const plugin = mdLinksPlugin(TO)({
      fileURL: pathToFileURL(join(CONTENT_DIR, "guides", "1password.md")),
    })
    if (plugin === undefined) throw new Error("no plugin for a page")
    // Only links: an image is an <img>, never visited.
    expect(plugin.element.filter).toEqual(["a"])
    const page = { properties: { href: "local-store.md#expiry" } }
    const repoFile = { properties: { href: "../../../../security.md" } }
    const route = { properties: { href: "/secrets/" } }
    for (const node of [page, repoFile, route, { properties: {} }, {}]) {
      plugin.element.visit(node, ctx)
    }
    expect(set).toEqual([
      [page, "href", "/secrets/guides/local-store/#expiry"],
      [repoFile, "href", `${BLOB}/docs/security.md`],
    ])
    expect(
      mdLinksPlugin(TO)({ fileURL: pathToFileURL(join(CONTENT_DIR, "..", "..", "design.md")) }),
    ).toBeUndefined()
    expect(mdLinksPlugin(TO)({ fileURL: undefined })).toBeUndefined()
  })

  it("the integration adds the plugin to Astro's Satteri processor with smart punctuation off, and refuses another", () => {
    const hastPlugins: Array<unknown> = []
    const features: Record<string, unknown> = {}
    const setup = mdLinks(TO).hooks["astro:config:setup"]
    setup({
      config: { markdown: { processor: { name: "satteri", options: { hastPlugins, features } } } },
    })
    expect(hastPlugins).toHaveLength(1)
    expect(typeof hastPlugins[0]).toBe("function")
    expect(features).toEqual({ smartPunctuation: false })
    expect(() => setup({ config: { markdown: { processor: { name: "unified" } } } })).toThrow()
    expect(() => setup({ config: { markdown: {} } })).toThrow()
  })
})
