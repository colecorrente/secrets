**`secrets` is alpha software. Do not rely on it for anything important yet.**

It lets AI agents use your credentials without ever seeing them. The agent names a secret, you approve the exact command, and the value goes only into that command's environment.

## What it does

- A CLI and MCP server for Linux (glibc) and macOS, on x64 and arm64.
- The agent can list the names of your secrets, ask to run one command with some of them, and ask you for a new one. It never gets a value: in a command's output, each one is replaced by `[secret:NAME]`.
- You approve every command. The prompt holds it exactly as it will run.
- You type new secrets into a form, not into the chat.
- Secrets are kept in files on your computer for at most 7 days, or in 1Password if you turn that on.

## What it does not protect

A command you approve can send its secrets anywhere. The local store is not encrypted: every command you approve, and an agent that has its own shell, can read all of it. Before you use it, read [what it protects, and what it does not](https://github.com/colecorrente/secrets/blob/main/docs/src/content/docs/what-it-protects.md).

## What was not tried

- The manual test by a person with a live model. It ran in the real Claude Code 2.1.357 on Linux, with a scripted model.
- Any other MCP client ([which clients work](https://github.com/colecorrente/secrets/blob/main/docs/src/content/docs/start/clients.md)).
- The form inside a chat, in a real client.
- A real 1Password account.
- macOS by hand. The automated tests pass there.

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/colecorrente/secrets/main/scripts/install.sh | sh
```

Then [add it to your client](https://github.com/colecorrente/secrets/blob/main/docs/src/content/docs/start/clients.md). If something does not work, [report it](https://github.com/colecorrente/secrets/issues/new?template=bug_report.yml), with made-up values only.

## Check the files

`SHA256SUMS` holds the checksum of every other file. To check that this repository's release workflow built a file, use `gh` 2.102.0 or later, signed in:

```sh
gh attestation verify secrets-linux-x64 --repo colecorrente/secrets \
  --signer-workflow colecorrente/secrets/.github/workflows/release.yml
```

The macOS binaries are not notarized. If you download one with a browser, macOS refuses it until you follow the [manual download](https://github.com/colecorrente/secrets/blob/main/docs/src/content/docs/start/getting-started.md#manual-download).
