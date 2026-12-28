---
title: Status
description: What has been tried, and what has not.
---

Early; do not rely on it for anything important yet.

- **Not released.** There is no release yet; everything described here is
  on the main branch only, to be
  [built from source](../start/getting-started.md#build-from-source).
- **Tried in one MCP client.** `secrets` ran in the real Claude Code 2.1.357 on
  Linux, with a scripted model: approving a command, declining, Esc, quitting
  while a command ran, and storing a secret by link. The manual test by a person
  with a live model is still to be done, and no other client was tried
  ([Which clients work](../start/clients.md)).
- **Otherwise tested only by the test suite.** That runs on Linux, and on macOS
  only in CI. The manual test of the local store is still to be done on both.
- **1Password has not been tried with an account.** Everything is tested with a
  stand-in for its CLI. The real one (`op` 2.44.0 and 2.32.0) was run without an
  account, to compare how it takes input, prints an item and fails. Listing,
  creating and editing items in a real vault, and the approvals in the desktop
  app, are unverified.
- The 1Password app shows a concealed field on one line and may flatten the line
  breaks of a value of several lines if you edit it there.
- How Claude Code's approval dialog cuts off long texts was measured (version
  2.1.357), and the approval prompt is built for that. How other clients show the
  prompt, and how any client shows the form in the chat, is unverified.
- On macOS the automated tests pass in CI, but there has been no manual test
  there; treat it as best effort.
- 1Password is the only supported password manager.

Read [what it does not protect against](../what-it-protects.md) before you
rely on it. How it works is in [docs/design.md](../../../../design.md); what
it promises, and the test behind each promise, in
[docs/security.md](../../../../security.md).
