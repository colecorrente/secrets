---
title: Getting started
description: Build or install secrets, add it to your MCP client, and store and use a first secret.
---

No password manager or account is needed: by default `secrets` keeps what
you give it in its [local store](../guides/local-store.md).

## Build from source

**There is no release yet,** so this is the way to try it today. You need
exactly [Bun](https://bun.com) 1.4.4: with any other version, also a newer
one, the build stops and says so. This installs it in `~/.bun`, in place of
the Bun that may be there (`bun upgrade` brings the newest one back):

```sh
curl -fsSL https://bun.com/install | bash -s "bun-v1.4.4"
```

Then build and install `secrets`:

```sh
git clone https://github.com/colecorrente/secrets.git
cd secrets
bun install --frozen-lockfile
bun run install:local
```

This builds the binary for your machine and installs it as
`~/.local/bin/secrets`, without sudo, with the same installer and checks as a
release. If that directory is not on your `PATH`, it prints the line to add.
To install elsewhere, put `SECRETS_INSTALL_DIR=/another/dir` before the last
command. To upgrade, run `git pull` and the last two commands again. How the
code is organised is in [docs/design.md](../../../../design.md).

## Install a release

**There is no release yet,** so the installer below has nothing to download
and stops with an error. Until the first release is published,
[build from source](#build-from-source). The rest of this section describes
installing once there is one.

Linux (x64, arm64; glibc, not musl/Alpine) and macOS (Apple Silicon, Intel).

```sh
curl -fsSL https://raw.githubusercontent.com/colecorrente/secrets/main/scripts/install.sh | sh
```

[Read the script first](../../../../../scripts/install.sh); it is short. It
downloads your platform's binary and `SHA256SUMS` from the latest GitHub
release, refuses to install on a checksum mismatch (or without
`sha256sum`/`shasum`), checks that the binary runs, and puts it in
`~/.local/bin/secrets` without sudo. It will not replace a symbolic link, or
a file that is not an earlier `secrets`. The checksum catches corrupted
downloads; authenticity rests on HTTPS to GitHub and on the provenance check
under [Manual download](#manual-download).

A pinned version (as an argument or a variable), another directory, or
replacing a file that is not `secrets`:

```sh
curl -fsSL https://raw.githubusercontent.com/colecorrente/secrets/main/scripts/install.sh | sh -s -- v0.0.1
curl -fsSL https://raw.githubusercontent.com/colecorrente/secrets/main/scripts/install.sh | SECRETS_VERSION=v0.0.1 sh
curl -fsSL https://raw.githubusercontent.com/colecorrente/secrets/main/scripts/install.sh | SECRETS_INSTALL_DIR="$HOME/bin" sh
curl -fsSL https://raw.githubusercontent.com/colecorrente/secrets/main/scripts/install.sh | SECRETS_OVERWRITE=1 sh
```

The variables for downloading from a mirror or a local folder are described
at the top of the script.

### Manual download

Release assets are `secrets-linux-x64`, `secrets-linux-arm64`,
`secrets-darwin-arm64`, `secrets-darwin-x64`, `THIRD_PARTY_NOTICES.md` and
`THIRD_PARTY_NOTICES_RUNTIME.md` (the licenses of the third-party software in
the binaries) and `SHA256SUMS`. Replace `secrets-linux-x64` below with yours:

```sh
curl -fL -O https://github.com/colecorrente/secrets/releases/download/v0.0.1/secrets-linux-x64 -O https://github.com/colecorrente/secrets/releases/download/v0.0.1/SHA256SUMS
grep '  secrets-linux-x64$' SHA256SUMS | sha256sum -c -     # macOS: | shasum -a 256 -c -
gh attestation verify secrets-linux-x64 --repo colecorrente/secrets   # optional (gh 2.49+): built by this repo's release workflow
chmod +x secrets-linux-x64 && mv secrets-linux-x64 ~/.local/bin/secrets
secrets --version
```

On macOS, a binary downloaded with a browser is quarantined and Gatekeeper
refuses it, because it is not notarized. After checking the checksum:
`xattr -d com.apple.quarantine ~/.local/bin/secrets`. Files downloaded with
`curl` are not quarantined.

### Uninstall

Remove the server from your client (`claude mcp remove secrets --scope user`,
or its configuration file), delete the binary, and delete the local store's
directory ([Where secrets are kept](../guides/local-store.md#where-secrets-are-kept)).

## Add the server to your MCP client

With Claude Code:

```sh
claude mcp add --scope user secrets -- secrets mcp
```

`--scope user` makes it available in all your projects, not only in the
current directory.

Settings go in the server's environment: with `claude mcp add`, put
`-e NAME=value` after the name `secrets`, for example
`-e SECRETS_LOCAL_TTL_SECONDS=3600` to preselect 1 hour in the form (every
setting is in [Configuration](../reference/configuration.md)).

Clients that read a JSON configuration (use the full path if the client does
not see your shell's `PATH`):

```json
{
  "mcpServers": {
    "secrets": {
      "command": "/home/you/.local/bin/secrets",
      "args": ["mcp"]
    }
  }
}
```

What the client must support:

- **MCP over stdio**, in revision 2026-07-28, 2025-11-25, 2025-06-18 or
  2025-03-26. The client picks the revision; every promise is the same in all
  of them.
- `run` needs **form elicitation** (the approval prompt). Without it, `run`
  refuses every command; `secrets_list` still works.
- `secret_request` needs **MCP Apps** (the in-chat form) or **URL-mode
  elicitation** (a link to a page `secrets` serves on `127.0.0.1`). Without
  either, the agent is told to ask you to add the secret yourself, with
  `secrets add` in a terminal (or in 1Password, if it is enabled).

## Store a first secret

Ask your agent for something that needs a credential: "I need a Stripe test
key for this; ask me for it." A form opens in the chat (or a link to a page
on `127.0.0.1`). Type the key there, choose how long to keep it, and save.
On Linux the system may delete it earlier, when you log out or restart
([Where secrets are kept](../guides/local-store.md#where-secrets-are-kept)).
The [intake form](../guides/intake-form.md) page has the details.

Or store it yourself from a terminal (see
[The local store](../guides/local-store.md#managing-the-local-store-from-a-terminal)):

```sh
secrets add STRIPE_TEST_KEY      # asks for the value at a hidden prompt
secrets list                     # names, stores, expiry and fields; never values
secrets remove STRIPE_TEST_KEY
```

## Use it

Ask the agent in plain words: "Which secrets do I have?", "Deploy with the
`FLY_API_TOKEN` secret.", "I need a Stripe test key for this. Ask me for it."

When the agent wants to use a secret, you get an
[approval prompt](./how-it-works.md#approving-a-command) for the exact
command; nothing runs until you accept.

The agent refers to a secret as `NAME` or `NAME.field`. `NAME` means the
field `value`; `NAME.field` means the field with exactly that name, e.g.
`DATABASE.password`. In output, each injected value shows up as
`[secret:NAME]` or `[secret:NAME.field]`. (For items in 1Password there are a
few more rules: see
[Adding a secret to 1Password by hand](../guides/1password.md#adding-a-secret-to-1password-by-hand).)

To keep secrets in 1Password instead of, or as well as, the local store, see
[1Password](../guides/1password.md).
