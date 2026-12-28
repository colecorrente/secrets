---
title: The intake form
description: How you type a new secret into the form the agent opens, choose its store and lifetime, and paste a value of several lines.
---

When the agent needs a credential you have not stored, it calls
`secret_request` with a name, the field names (`value` for a single token,
`username` and `password` for a login) and a reason. You get a form in the
chat or a link to a local page on `127.0.0.1`, depending on your client
([what the client must support](../start/getting-started.md#add-the-server-to-your-mcp-client)).
The value goes straight to the store you choose there; the agent learns only
whether it was stored.

The link opens only in a browser on the computer where `secrets` runs. If
your client runs somewhere else (over SSH, in a container and, in some
setups, in WSL), run `secrets add NAME` in a terminal there instead, with
`--field` for each field name if it is not `value`. The prompt with the link
shows the exact command if there is room; the agent can tell you, too, once you
declined the link. That stores the secret in the
[local store](./local-store.md#managing-the-local-store-from-a-terminal); if
only 1Password is enabled, the prompt says to create the item there. Then
decline the link and tell the agent: it finds the secret with `secrets_list`.

The form needs Chrome or Edge 111, Safari 16.4 or Firefox 128, or later.

![The intake form for NPM_TOKEN: the agent's reason, a hidden value marked Secret, and how long to keep it, set to 24 hours](../../../assets/screenshots/intake-form.png)

## Filling it in

- **Type each value.** Every field starts as **Secret** (masked, at least 8
  characters). You can untick it for something like a username; do not
  untick it because the agent's text asks you to. The agent writes the name
  and the reason you see.
- **Choose where to keep it,** if more than one store is enabled. Your
  default (`SECRETS_DEFAULT_PROVIDER`) is preselected.
- **Choose how long to keep it,** for the local store: 1 hour, 24 hours or
  7 days (and your `SECRETS_LOCAL_TTL_SECONDS` default if it is another
  value). On Linux the system may
  [delete it earlier](./local-store.md#where-secrets-are-kept), when you log
  out or restart.
- **Store it.** If a field is empty or its value cannot be accepted, nothing
  is stored: the form goes to the first such field and says what to change.
- **Go back to your client,** if you used a link. If it still shows the
  dialog with the link, say there that you are done: some clients go on only
  then, and ask you to approve a [link to a 1Password
  item](#linking-to-a-1password-item) only after that. If the agent has
  stopped, tell it to go on.

The agent cannot pick the store or the lifetime: you choose here, and the
form says what each choice means.

![The form with both stores enabled: where to keep it, set to the local store, and how long, set to 24 hours](../../../assets/screenshots/intake-form-stores.png)

Open intake links only from your client's own prompt, never from the agent's
messages. A form stays valid for 10 minutes (`SECRETS_INTAKE_TTL_SECONDS`).

## In the chat

What you type in the in-chat form is encrypted before it leaves the form, so
the chat app can't read it from its messages or logs. Only the `secrets`
process that asked for it can decrypt it. The exception is the reference of a
[link](#linking-to-a-1password-item): the chat app shows it to you in the
approval prompt. The chat app also sees that you sent the form, roughly how
much you typed (in steps of 4 KiB), where the secret was stored and until
when, and whether a value was refused, for example as too short. It still
draws the form, so use one you trust.

If the chat app shows the form in a way that gives it no encryption, the form
says "This chat app can't encrypt what you type" and asks for nothing. It
then tells you how to store the secret yourself, usually with
[`secrets add`](./local-store.md) in a terminal.

## A value of several lines

A private key, a JSON key file, a certificate chain: paste it into the
field. The form keeps it hidden and shows only "Hidden value, N lines";
**Show** lets you check or edit it, **Clear** starts over. It is stored with
LF line endings and one line break at the end (OpenSSH refuses a key file
without one); nothing else is changed. You cannot type such a value blind:
paste it, or show the field and edit it. A reference to a 1Password item is
always one line.

![A pasted private key shown as "Hidden value, 12 lines", with Show and Clear](../../../assets/screenshots/intake-form-multiline.png)

How a command then gets such a value, and how masking treats it, is under
[Values of several lines](./local-store.md#values-of-several-lines).

## Replacing a secret

If a secret with that name exists, you are asked first whether to replace
it. The prompt names the store it is in and, for the local store, when it
expires; the form then offers only that store. Replacing replaces the
**whole secret**: afterwards it holds only the fields the form asked for.
The local store keeps no copy of the old values, and the replacement gets a
new lifetime, which you choose again. (1Password keeps the previous version
in the item's history.)

## Linking to a 1Password item

With 1Password enabled and `SECRETS_LINK_VAULTS` set, the form can also link
a 1Password secret to an item you already have instead of storing a copy:
see [Linking to an existing item](./1password.md#linking-to-an-existing-item).
