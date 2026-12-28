# secrets

**Let AI agents use your credentials without ever seeing them.**

`secrets` is a CLI and MCP server. The agent names a secret, you approve the
exact command, and the value goes only into that command's environment: never
into the chat, the model, your shell history or a `.env` file.

[Documentation](docs/src/content/docs/index.md) ·
[What it protects](docs/src/content/docs/what-it-protects.md) ·
[Security model](docs/security.md) · [Status](#status)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/src/assets/screenshots/intake-form-dark.png">
  <img alt="The form secrets opens when an agent needs a credential: the agent's reason, a hidden value, and how long to keep it" src="docs/src/assets/screenshots/intake-form.png" width="420">
</picture>

## What it does

- **The agent never sees a value.** It gets three tools: `secrets_list`
  (names and fields, never values), `run` (one command with the secrets you
  approve as environment variables) and `secret_request` (asks you for a new
  secret). Output comes back with each injected value, and its common
  encodings, replaced by `[secret:NAME]`.
- **You approve every command.** Each `run` shows you the exact command,
  working directory and secrets first; nothing is read from a store until you
  accept, and there is no "always allow".
- **You type new secrets into a form, not the chat.** It opens in the chat
  (or as a page on `127.0.0.1`), and the value goes straight to the store.
- **A local store by default, 1Password if you want it.** The local store
  needs no account: owner-only files on this computer, each usable for up to
  1 hour, 24 hours or 7 days; on Linux the system may delete them earlier,
  when you log out or restart. 1Password keeps secrets in one vault you
  choose. You pick the store and the lifetime, never the agent.
- **A minimal environment, no shell.** An approved command runs exactly as
  shown, with the listed secrets and a short list of variables, and is killed
  after its timeout.

## Get started

**There is no release yet**, so install it from source (Linux and macOS).
You need [Bun](https://bun.com) 1.4.5; it does not build with a newer one.
This command installs it in place of a Bun you may already have in `~/.bun`
(`bun upgrade` brings the newest one back):

```sh
curl -fsSL https://bun.com/install | bash -s "bun-v1.4.5"
```

```sh
git clone https://github.com/colecorrente/secrets.git
cd secrets
bun install --frozen-lockfile
bun run install:local    # builds it and installs ~/.local/bin/secrets
```

Add it to your MCP client. With Claude Code:

```sh
claude mcp add --scope user secrets -- secrets mcp
```

`--scope user` makes it available in all your projects, not only in the
current directory. If `~/.local/bin` is not on your `PATH`, use the command the
installer prints instead: it has the full path
([more](docs/src/content/docs/start/getting-started.md#if-the-command-is-not-found)).

Then ask your agent for something that needs a credential: "I need a Stripe
test key for this; ask me for it." Type the key into the form that opens,
choose how long to keep it, and save. When the agent wants to use it, you get
an approval prompt for the exact command; nothing runs until you accept.

You can also manage the local store from a terminal:

```sh
secrets add STRIPE_TEST_KEY      # asks if it is secret, then for the value, hidden
secrets list                     # names, stores, expiry and fields; never values
secrets remove STRIPE_TEST_KEY
```

Once the first release is published, this will install it instead:

```sh
curl -fsSL https://raw.githubusercontent.com/colecorrente/secrets/main/scripts/install.sh | sh
```

Claude Desktop, VS Code, Cursor and Codex CLI are in
[Which clients work](docs/src/content/docs/start/clients.md); upgrading, the
manual download and uninstalling in
[Getting started](docs/src/content/docs/start/getting-started.md).

## What it does not protect

The local store is not a vault. Its files are protected by file permissions
only, so any command you approve, and an agent with its own shell, can read
every secret in the local store, not only the ones it was given. Masking of
output catches accidents, not a command written to leak a value, and an
approved command can send its secrets anywhere. For credentials that would do
real harm if leaked, use 1Password, and read
[what it protects, and what it does not](docs/src/content/docs/what-it-protects.md)
before you rely on it.

## Learn more

- [Getting started](docs/src/content/docs/start/getting-started.md): build,
  install, set up a client, first secret
- [Which clients work](docs/src/content/docs/start/clients.md): the
  configuration for each, and what was tried
- [How it works](docs/src/content/docs/start/how-it-works.md): the tools, the
  stores, and the approval prompt
- [The local store](docs/src/content/docs/guides/local-store.md): where secrets
  are kept, expiry, `secrets add`, `list` and `remove`
- [The intake form](docs/src/content/docs/guides/intake-form.md): typing a new
  secret, values of several lines
- [1Password](docs/src/content/docs/guides/1password.md): enabling it, linking
  to existing items
- [Configuration](docs/src/content/docs/reference/configuration.md) and
  [Troubleshooting](docs/src/content/docs/reference/troubleshooting.md)
- [docs/security.md](docs/security.md): every promise, and the test that
  proves it

## Status

Early, and not released: everything here is on the main branch only, to be
built from source. It is tested by its automated test suite (Linux, and macOS
in CI). It ran in one real MCP client, Claude Code 2.1.357 on Linux, with a
scripted model; the manual test by a person is still to be done, and it has never
been used with a real 1Password account. Do not rely on it for anything
important yet.
[Details](docs/src/content/docs/project/status.md).

## Contributing

Issues and pull requests are welcome. [AGENTS.md](AGENTS.md) gives the rules
every change follows (security first, every invariant has a test);
[docs/design.md](docs/design.md) explains how it works,
[docs/security.md](docs/security.md) what it promises and how each promise is
proven, and [docs/testing.md](docs/testing.md) how to run and write tests.

```sh
bun install --frozen-lockfile
bun run check     # UI build, tsc, oxlint, oxfmt
bun run test      # unit tests
bun run verify    # everything CI runs
```

The documentation site is in [docs/](docs/README.md) (`bun run docs:dev`,
`bun run docs:build`).

Report a security problem privately, never in a public issue: see
[SECURITY.md](.github/SECURITY.md).

## Inspiration

`secrets` was inspired by the secret handling in
[T3 Code](https://github.com/pingdotgg/t3code): when an agent there needs a
credential, you type it into a private card the agent never sees, instead of
pasting it into the chat. `secrets` brings that experience to any agent that
speaks MCP. Its local store is the T3 Code-style default, with the same
convenience: values in files only your account can open. Here every entry
also expires, and a credential that needs more protection can go to
1Password instead.

## License

[MIT](LICENSE). The binary contains the Bun runtime, open source packages
(Effect, React, Base UI, shadcn/ui, Tailwind CSS, Lucide and others) and the
Public Sans and Roboto Mono fonts, each under its own license: see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
