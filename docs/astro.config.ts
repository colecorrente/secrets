// The documentation site for `secrets` (Starlight). See README.md here for
// how to run and build it. The pages in src/content/docs/ are plain Markdown
// that also reads on GitHub; ./src/md-links.ts turns their relative `.md`
// links into site routes at build time, and turns smart punctuation off.
import starlight from "@astrojs/starlight"
import { defineConfig, passthroughImageService } from "astro/config"
import { mdLinks } from "./src/md-links.ts"

const REPO = "https://github.com/colecorrente/secrets"
const BASE = "/secrets"

export default defineConfig({
  // Where a GitHub Pages deployment of this repository would serve it.
  site: "https://colecorrente.github.io",
  base: BASE,
  // Screenshots are committed as small PNGs: no image processing, so sharp is
  // never loaded (Astro still installs it as an optional dependency).
  image: { service: passthroughImageService() },
  integrations: [
    // Before Starlight, so the links are rewritten before its plugins run.
    mdLinks({ base: BASE, repo: REPO, branch: "main" }),
    starlight({
      title: "secrets",
      description:
        "Let AI agents use credentials without ever seeing them: you approve the exact command, and the value goes only into its environment.",
      social: [{ icon: "github", label: "GitHub", href: REPO }],
      customCss: ["./src/styles/custom.css"],
      editLink: { baseUrl: `${REPO}/edit/main/docs/` },
      sidebar: [
        { slug: "index", label: "Overview" },
        { slug: "start/getting-started" },
        { slug: "start/clients" },
        { slug: "start/how-it-works" },
        {
          label: "Guides",
          items: [
            { slug: "guides/local-store" },
            { slug: "guides/intake-form" },
            { slug: "guides/1password" },
          ],
        },
        {
          label: "Reference",
          items: [{ slug: "reference/configuration" }, { slug: "reference/troubleshooting" }],
        },
        { slug: "what-it-protects" },
        { slug: "project/status" },
      ],
    }),
  ],
})
