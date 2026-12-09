// The documentation site for `secrets` (Starlight). See README.md here for
// how to run and build it. The pages in src/content/docs/ are plain Markdown
// that also reads on GitHub; ./plugins/md-links.mjs turns their relative
// `.md` links into site routes at build time.
import { satteri } from "@astrojs/markdown-satteri"
import starlight from "@astrojs/starlight"
import { defineConfig } from "astro/config"
import { mdLinks } from "./plugins/md-links.mjs"

const REPO = "https://github.com/colecorrente/secrets"
const BASE = "/secrets"

export default defineConfig({
  // Where a GitHub Pages deployment of this repository would serve it.
  site: "https://colecorrente.github.io",
  base: BASE,
  markdown: {
    processor: satteri({
      // Keep quotes and dashes as written: the pages quote messages of the
      // tool byte for byte.
      features: { smartPunctuation: false },
      hastPlugins: [mdLinks({ base: BASE, repo: REPO, branch: "main" })],
    }),
  },
  integrations: [
    starlight({
      title: "secrets",
      description:
        "Let AI agents use credentials without ever seeing them: you approve the exact command, and the value goes only into its environment.",
      social: [{ icon: "github", label: "GitHub", href: REPO }],
      customCss: ["./src/styles/custom.css"],
      editLink: { baseUrl: `${REPO}/edit/main/docs/site/` },
      sidebar: [
        { slug: "index", label: "Overview" },
        { slug: "getting-started" },
        { slug: "how-it-works" },
        {
          label: "Guides",
          items: [{ slug: "local-store" }, { slug: "intake-form" }, { slug: "1password" }],
        },
        {
          label: "Reference",
          items: [{ slug: "configuration" }, { slug: "troubleshooting" }],
        },
        { slug: "what-it-protects" },
        { slug: "status" },
      ],
    }),
  ],
})
