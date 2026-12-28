---
title: secrets
description: Let AI agents use credentials without ever seeing them.
---

`secrets` lets an AI agent use credentials without ever seeing them. It is a
CLI and MCP server: the agent names a secret, you approve the exact command,
and the value goes only into that command's environment.

![The form secrets opens to store a new secret: the agent's reason, a hidden value, and how long to keep it](../../assets/screenshots/intake-form.png)

Secrets you type in are kept in a **local store** by default: files on this
computer that only your user account can open, usable for up to the time you
choose (24 hours unless you pick another, at most 7 days). That keeps them
out of the chat, your shell history and `.env` files, but not away from
programs running as you: any command you approve, and an agent with its own
shell, can read every secret in the local store, not only the ones it was
given. For credentials that would do real harm if leaked, or that you want to
keep longer, use [1Password](./guides/1password.md) instead.

> **Status: early, and not released yet.** There is no release to install:
> [build from source](./start/getting-started.md#build-from-source) to try it.
> It ran in one real MCP client, Claude Code, with a scripted model; the
> manual test by a person is still to be done. It was not yet used with a real
> 1Password account, and is tested mainly on Linux. Read
> [what it does not protect against](./what-it-protects.md) before you rely
> on it. More under [Status](./project/status.md).

## Pages

- [Getting started](./start/getting-started.md): install or build, add the server
  to your MCP client, store and use a first secret.
- [Which clients work](./start/clients.md): the configuration for Claude Code,
  Claude Desktop, VS Code, Cursor and Codex CLI, and what was tried.
- [How it works](./start/how-it-works.md): the agent's tools, the two stores, and
  the approval prompt for every command.
- [The local store](./guides/local-store.md): where secrets are kept, expiry, and
  `secrets add`, `list` and `remove` in a terminal.
- [The intake form](./guides/intake-form.md): typing a new secret into the form the
  agent opens.
- [1Password](./guides/1password.md): enabling it, linking to existing items, and
  adding items by hand.
- [Configuration](./reference/configuration.md): every environment variable.
- [Troubleshooting](./reference/troubleshooting.md): what messages mean, and what
  to do.
- [What it protects, and what it does not](./what-it-protects.md).
- [Status](./project/status.md): what has and has not been tried.

How it works inside is in
[docs/design.md](../../../design.md); what it promises, and the test
behind each promise, in [docs/security.md](../../../security.md).
