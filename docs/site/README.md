# Documentation site

The user documentation of `secrets`, built with
[Starlight](https://starlight.astro.build/) (Astro). The pages are plain
Markdown in [src/content/docs/](src/content/docs/), written to read on GitHub
too: link between them with relative `.md` links (`./local-store.md#expiry`);
[plugins/md-links.mjs](plugins/md-links.mjs) turns those into site routes at
build time, and a relative link out of `src/content/docs/` (to
`docs/security.md`, say) into the file's URL on GitHub. Screenshots are in
`src/assets/screenshots/`, made by `scripts/screenshots.ts` at the
repository root.

This is its own package, separate from the tool: its own `package.json`
(exact versions), `bun.lock` and `bunfig.toml` (no package version younger
than 14 days, no exceptions). Nothing here is part of the `secrets` binary.

From this directory:

```sh
bun install --frozen-lockfile
bun run dev           # http://localhost:4321/secrets/
bun run build         # the static site in dist/
bun run check-links   # every internal link and anchor in dist/ resolves
bun run verify        # build, then check-links (what CI runs)
```

Astro's telemetry is turned off in every script. The site is configured for
GitHub Pages at `https://colecorrente.github.io/secrets/` (`site` and `base`
in `astro.config.mjs`), but nothing deploys it yet.
