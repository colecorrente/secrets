# Security policy

## Reporting a vulnerability

Report it privately, through GitHub:
**<https://github.com/colecorrente/secrets/security/advisories/new>**.
Please do not open a public issue or pull request for it.

Say, as far as you know:

- what an attacker can do, and what they need for it (a hostile agent, an
  approved command, a web page, another program of the same user);
- the steps to reproduce it, with the exact commands or MCP messages;
- the version (`secrets --version`) or the commit, your operating system, and
  the MCP client you used;
- which promise it breaks, if one of those in the
  [threat model](https://github.com/colecorrente/secrets/blob/main/docs/security.md)
  fits.

**Never include a real secret**, in the report or in its logs and
screenshots. Reproduce the problem with a made-up value, for example
`canary-` and some random letters. If a real one may have leaked, revoke it
first.

## Supported versions

`secrets` is early alpha software. Only the latest 0.0.x version is
supported: fixes go into a new version, not into older ones. Until the first
release, that is the `main` branch.

## What counts

The [threat model](https://github.com/colecorrente/secrets/blob/main/docs/security.md)
lists what `secrets` promises and
[what it does not protect](https://github.com/colecorrente/secrets/blob/main/docs/security.md#what-this-does-not-protect).
Something listed there as not protected is known; a way to make it worse
than described is still worth a report.
