---
title: 1Password
description: Keep secrets in a 1Password vault instead of, or as well as, the local store; link to existing items; add items by hand.
---

1Password is opt-in. Use it **instead of** the local store or **as well**:

| `SECRETS_PROVIDERS` | Stores | The form preselects |
|---|---|---|
| (unset) | local store only | local store |
| `onepassword` | 1Password only | 1Password |
| `local,onepassword` | both | local store (change with `SECRETS_DEFAULT_PROVIDER=onepassword`) |

With both enabled, each secret lives in one store. A name cannot be saved
into one store while the other holds it (letter case is ignored when
comparing), and a name held by both is refused at every `run` until you
remove one copy.

No 1Password account has been used with `secrets` yet: see
[Status](../project/status.md).

## Set it up

**1. A vault for agents.** In 1Password, create a vault named **`Agents`**
and put in it only the credentials agents may use. `secrets` never touches any
other vault. To use a different one, set `SECRETS_VAULT` to its name or ID.

**2. Let `op` reach 1Password.** Install the
[1Password CLI](https://developer.1password.com/docs/cli/get-started/), version
2.33.0 or newer (`op --version`; an older one is refused). `secrets` runs `op`
from `PATH` with the environment the MCP client gives it. `op` can sign in in
two ways:

- **[A service account](#a-service-account)** for the `Agents` vault only.
  Prefer this: a leaked token reaches that vault and nothing else. The token
  sits in your MCP client's configuration file, which any program running as
  you can read, including an agent's own shell tool and a command you approve.
- **[The 1Password desktop app](#the-desktop-app).** No token is stored, but
  `op` acts with your whole account, and an agent with its own shell in the
  same session could probably reuse that authorization (inferred from
  1Password's documentation, not tested). It lasts as long as it is used at
  least every ten minutes, up to 12 hours.

[1Password Connect](https://developer.1password.com/docs/connect/) is not
supported: a Connect server cannot list or store items. `secrets` does not
start with `OP_CONNECT_HOST` or `OP_CONNECT_TOKEN` set.

**3. Add the server**, here with both stores, for all your projects
(`--scope user`):

```sh
claude mcp add --scope user secrets -e SECRETS_PROVIDERS=local,onepassword -- secrets mcp
```

Other clients that read a JSON configuration take the same variables in an
`env` block, like the one below. The server reads them when it starts: restart
the client after every change.

### A service account

1. [Create it](https://developer.1password.com/docs/service-accounts/get-started/)
   with access to the `Agents` vault only: read, and write too if
   `secret_request` should store items there. Do not let it create vaults. With
   the CLI, signed in as yourself:

   ```sh
   op service-account create secrets --vault Agents:read_items,write_items
   ```

2. Copy the token (`ops_...`). 1Password shows it once.
3. Check it in a clean environment, where nothing else can sign `op` in. This
   asks for the token, so that it does not stay in your shell's history, and
   prints the names of the items in the vault, never a value:

   ```sh
   env -i PATH="$PATH" HOME="$(mktemp -d)" bash -c 'read -rsp "Token: " OP_SERVICE_ACCOUNT_TOKEN; echo
     export OP_SERVICE_ACCOUNT_TOKEN; op item list --vault Agents'
   ```

4. Give it to the server. Do not put it in the `claude mcp add` command: close
   Claude Code and add it in an editor, in the `env` block of `secrets` under
   `mcpServers` in `~/.claude.json`:

   ```json
   "env": {
     "SECRETS_PROVIDERS": "local,onepassword",
     "OP_SERVICE_ACCOUNT_TOKEN": "ops_..."
   }
   ```

The token is then in the server's environment only, not in your terminal's. So
if `SECRETS_PROVIDERS` is `local,onepassword` there too, `secrets add` refuses:
it cannot check whether 1Password has the name. To add to the local store, leave
1Password out:

```sh
SECRETS_PROVIDERS=local secrets add NAME
```

This does not look into 1Password. If the name is there too, every `run` that
uses it is refused until you remove one copy.

### The desktop app

Turn on **Integrate with 1Password CLI** in the app's settings, under
**Developer**. On Linux, first turn on **Unlock using system authentication**
under **Security**, which needs PolKit
([1Password's steps](https://www.1password.dev/cli/app-integration)). Then check
it in a terminal: `op vault list` asks in the app and prints the names of your
vaults. With several accounts in the app, set `OP_ACCOUNT` for the server
to the sign-in address of the one that has the vault (`my.1password.com`).

1Password asks for an approval of its own, in its app, besides the one that
`secrets` asks for in your client. How often is not verified: once for a while,
or for every command. `secrets` calls `op` as little as it can: once to list the
vault before it asks you, once per item after you approved. It waits at most 45
seconds for an answer.

## A secret that changed after you approved

An approval is for the item as it was when you were asked. If the item was
edited, renamed, moved, deleted or replaced by another of its name before the
command starts, the command does not run:
`Secret NAME changed after you approved`, or `Secret NAME was not found`. The
agent can ask again. For a [linked](#linking-to-an-existing-item) field this
holds for the link, not for the item it points to.

## 1Password variables without a store choice

The local store is the default. An environment that is set up for 1Password
(`SECRETS_VAULT`, `SECRETS_LINK_VAULTS` or any `OP_*` variable such as
`OP_SERVICE_ACCOUNT_TOKEN` or `OP_ACCOUNT` set) and has no
`SECRETS_PROVIDERS` refuses to start, rather than guess which store you
meant, with:

```
secrets: secrets keeps secrets in a local store by default, and this environment is set up for 1Password; set SECRETS_PROVIDERS to choose: onepassword, local, or local,onepassword
```

**Fix:** add `SECRETS_PROVIDERS` to the server's environment
(`claude mcp add ... -e SECRETS_PROVIDERS=onepassword ...`, or the `env`
block), with one of:

- `onepassword`: use 1Password only;
- `local`: use only the local store (your 1Password items are then not
  used);
- `local,onepassword`: both, with the local store preselected in the form.

`secrets add`, `list` and `remove` read the same variables from your
terminal, so set the same value there (with a service account,
[`add` needs `local`](#a-service-account)).

If you used the 1Password desktop app with the default vault and set none of
those variables, `secrets` cannot tell, and starts with the local store
only: your 1Password secrets are then missing from `secrets_list`. Set
`SECRETS_PROVIDERS` the same way.

## When 1Password is locked

With both stores enabled, a name can be in only one of them, and a name in
both is never used. While `secrets` cannot read 1Password (it is locked, `op`
is not signed in, there is no network), it cannot check that. So:

- `secrets_list`, `secrets list` and `secrets remove` still work for the local
  store. The lists also say that 1Password could not be read, and why.
- Every command that uses a secret is refused before you are asked, also with
  a local secret, and so is storing a new secret in either store.

Unlock 1Password or sign in, and have the agent try again. If you do not need
1Password, leave `onepassword` out of `SECRETS_PROVIDERS` and restart the
client.

## Linking to an existing item

If the credential is already in 1Password, in another vault, a 1Password
secret can link to it instead of holding a copy. This needs that vault in
`SECRETS_LINK_VAULTS` (see [Configuration](../reference/configuration.md)); without the
setting the form does not offer linking, and it never offers it for the
local store. In the form, choose 1Password, paste the field's secret
reference (in 1Password, **Copy Secret Reference** on the field, e.g.
`op://Personal/npm/token`) and choose **Link to the existing item**. Your
client then asks you to approve the link, showing the exact reference;
nothing is stored unless you approve. From then on, every command you approve
with that secret gets the field's current value, and the prompt for it holds
the reference next to the secret:
`NPM_TOKEN <- NPM from 1Password "Agents" linked to "op://Personal/npm/token"`.
Your client may cut off a [long prompt](../start/how-it-works.md#approving-a-command).
Its first line then still says how many secrets are linked: if you do not see
their references, decline.
The agent never sees the reference; `secrets_list` only says that a field is
`linked`.

A reference may hold letters, digits, spaces, `_`, `.` and `-`, but no two
spaces in a row (they are easy to miss). If an item's title
or field label has them, name the item by its ID instead
(`op://Personal/<item ID>/token`). Check the reference in the prompt
character by character: look-alikes such as `l` and `1` are not flagged.

A link reads whatever the item holds when the command runs: whoever can edit
that vault, or rename another item into its place, decides what your approved
commands get, and whoever can write your `SECRETS_VAULT` vault can create
links, which is why every run prompt names them. Links go one step only
(never into `SECRETS_VAULT` under any of its names, never to an item that
is itself a link) and
cannot read one-time passwords. More in
[docs/security.md](../../../../security.md#links).

## Adding a secret to 1Password by hand

`secrets add` works only on the local store. In 1Password, one item in the
vault is one secret:

- **The item's title is the secret's name**: a letter, then letters, digits,
  `_` and `-`, at most 64 characters (`GITHUB`, `stripe-test`). Other items
  are invisible to the agent; two items with one title make the name unusable.
- **Each field's label is a field name**: a lowercase letter, then lowercase
  letters, digits and `_`, at most 32 characters (`value`, `api_key`). For a
  single token, use an **API Credential** item or a field labelled `value`.
- **`NAME` alone** means the field `value`; for an **API Credential** item
  without one, its credential; for a **Password** item, its password. A
  **Login** has no default field: use `NAME.username` and `NAME.password`.
- **Sensitivity comes from the field type.** Every type except plain text,
  email, URL, phone, date, month/year, menu, address and reference is secret.
  A secret field shorter than 8 characters cannot be used with `run`, because
  it cannot be masked safely.

For items it did not create, `secrets_list` guesses field names from the item
type (Login and Database: `username`, `password`; API Credential and Password:
`value`). The guess can be wrong; `run` checks the real item.
