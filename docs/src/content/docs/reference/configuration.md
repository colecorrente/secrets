---
title: Configuration
description: Every environment variable secrets reads, its default, and what an invalid value does.
---

Environment variables, set in your MCP client's configuration for the server
(`-e NAME=value` with `claude mcp add`, or the `env` block). `secrets add`,
`list` and `remove` read the same variables from your terminal. `secrets`
ignores `.env`, `bunfig.toml`, `tsconfig.json` and `package.json` files in
its working directory. Any invalid value of the variables marked *refuses*
stops `secrets` from starting (exit code 78), with one line of text. It never
repeats what you wrote, except the name of a password manager's variable in
`SECRETS_PASS_ENV`. So does a number setting that is not a whole number
(`a SECRETS_ variable in the environment has a value of the wrong type`); a
whole number out of range is clamped.

| Variable | Default | Meaning |
|---|---|---|
| `SECRETS_PROVIDERS` | `local` | The stores to enable: `local`, `onepassword`, or both comma-separated (`local,onepassword`). Refuses an unknown, empty or repeated entry. Unset while `SECRETS_VAULT`, `SECRETS_LINK_VAULTS` or any `OP_*` variable is set refuses too ([1Password variables without a store choice](../guides/1password.md#1password-variables-without-a-store-choice)). |
| `SECRETS_DEFAULT_PROVIDER` | `local` if enabled, else the only store | The store the form preselects for a new secret. Must be one of `SECRETS_PROVIDERS` (refuses). |
| `SECRETS_LOCAL_TTL_SECONDS` | `86400` (24 hours) | The lifetime the form preselects for the local store, and `secrets add`'s default. Clamped to 60 to 604800 (7 days). The bounds themselves cannot be changed. |
| `SECRETS_VAULT` | `Agents` | The one 1Password vault `secrets` uses. Refuses when 1Password is not enabled. |
| `SECRETS_LINK_VAULTS` | (none) | Vaults a 1Password secret may link into, as comma-separated vault names exactly as 1Password shows them, e.g. `Personal,Shared Team`. Empty turns linking off. At most 16; an invalid or repeated name, or the `SECRETS_VAULT` vault itself, refuses (compared as written: if `SECRETS_VAULT` is a vault ID, a link into that vault by its name is refused when used instead). Refuses when 1Password is not enabled. |
| `SECRETS_APPROVAL_TIMEOUT_SECONDS` | `600` | How long an approval prompt waits before the command is refused (clamped to 1 to 3600). |
| `SECRETS_INTAKE_TTL_SECONDS` | `600` | How long a `secret_request` form stays valid (clamped to 1 to 1800). |
| `SECRETS_INTAKE_WAIT_SECONDS` | `45` | With the local-page form: how long `secret_request` waits before telling the agent the form is still open (clamped to 0 to 50). |
| `SECRETS_PASS_ENV` | (none) | Extra variables an approved command gets, as comma-separated names, e.g. `AWS_PROFILE,SSH_AUTH_SOCK`. Every prompt names the ones that are set. Their values are **not masked** in output. At most 32; an invalid name or any `OP_*` name refuses. |

`op` reads its own variables: `OP_SERVICE_ACCOUNT_TOKEN`, or, with the desktop
app and several accounts, `OP_ACCOUNT` (which one to use). 1Password Connect is
not supported: with 1Password enabled, `OP_CONNECT_HOST` or `OP_CONNECT_TOKEN`
refuses.
No setting moves the local store, though it follows `XDG_RUNTIME_DIR`
([Where secrets are kept](../guides/local-store.md#where-secrets-are-kept)),
and none takes or prints a secret value.
