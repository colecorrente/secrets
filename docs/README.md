# docs

Two things live here.

**The contributor documents**, read before changing the code:

- [security.md](security.md): what `secrets` promises, the threat model, and
  the test that proves each invariant.
- [design.md](design.md): how it works, and why.
- [testing.md](testing.md): running and writing tests.
- [releasing.md](releasing.md): the steps of a release, and the manual test
  before it.
- [effect-notes.md](effect-notes.md): verified Effect and Bun facts.

**The documentation site** for users, built with
[Starlight](https://starlight.astro.build/) (Astro): everything else in this
folder. The pages are plain Markdown in
[src/content/docs/](src/content/docs/index.md), in folders that match the
sidebar (`start/`, `guides/`, `reference/`, `project/`), written to read on
GitHub too: link between them with relative `.md` links
(`../guides/local-store.md#expiry`). [src/md-links.ts](src/md-links.ts) turns
those into site routes at build time, a relative link out of
`src/content/docs/` (to `docs/security.md`, say) into the file's URL on
GitHub, and keeps quotes and dashes as written (the pages quote the tool's
messages byte for byte); its test, `src/md-links.test.ts`, runs in the root's
`unit` project. The sidebar is in [astro.config.ts](astro.config.ts).
Screenshots are in `src/assets/screenshots/`, made by `bun run
docs:screenshots` at the repository root.

The site is its own package, separate from the tool and not a workspace of
the root: its own `package.json` (exact versions), `bun.lock` and
`bunfig.toml` (no package version younger than 14 days, no exceptions).
Nothing here is part of the `secrets` binary.

From the repository root, after `bun install --frozen-lockfile` in this
folder:

```sh
bun run docs:dev     # http://localhost:4321/secrets/, with hot reload
bun run docs:build   # the static site in docs/dist/, then every internal link and anchor checked
```

Or from this folder:

```sh
bun install --frozen-lockfile
bun run dev           # http://localhost:4321/secrets/
bun run build         # the static site in dist/
bun run check-links   # every internal link and anchor in dist/ resolves
bun run verify        # build, then check-links (what CI runs)
```

Astro's telemetry is turned off in every script. The site is configured for
GitHub Pages at `https://colecorrente.github.io/secrets/` (`site` and `base`
in `astro.config.ts`), but nothing deploys it yet.
