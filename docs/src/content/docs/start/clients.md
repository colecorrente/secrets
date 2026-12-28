---
title: Which clients work
description: How to add secrets to Claude Code, Claude Desktop, VS Code, Cursor and Codex CLI, what each can show, and what was tried.
---

`secrets` needs two things from your MCP client: an approval prompt for
[`run`](./how-it-works.md#approving-a-command), and a way to open the
[form](../guides/intake-form.md) for a new secret. Clients differ in both.

**Only Claude Code was tried with `secrets`.** For the others, the table says
what their own documentation said in December 2026, not what was seen to work.

| Client | Configuration | The form opens | `run` can ask you | Tried with `secrets` |
|---|---|---|---|---|
| [Claude Code](#claude-code) | `claude mcp add` | by link | yes | in part, version 2.1.357 on Linux |
| [Claude Desktop](#claude-desktop) | `claude_desktop_config.json` | in the chat | not known | no |
| [VS Code (Copilot)](#vs-code-with-copilot) | `~/.copilot/mcp-config.json` | in the chat (experimental) or by link | yes, but not in Autopilot | no |
| [Cursor](#cursor) | `~/.cursor/mcp.json` | in the chat | not known | no |
| [Codex CLI](#codex-cli) | `~/.codex/config.toml` | by link | yes | no |

Where `run` cannot ask you, it refuses every command. Where no form can open,
store a secret with `secrets add NAME` in a terminal.

In the snippets below, replace `/home/you/.local/bin/secrets` with the path of
your binary (`command -v secrets` prints it). Clients started from the desktop
often do not see your shell's `PATH`, so give them the full path.

## Claude Code

```sh
claude mcp add --scope user secrets -- secrets mcp
```

- **Use version 2.1.287 or later** (`claude --version`). From that version its
  documentation promises a local server
  [both the prompt and the link](https://code.claude.com/docs/en/mcp#elicitation-modes-claude-code-declares).
- After you stored a secret in the form, go back and choose "I'm done,
  continue" in the dialog with the link.
- It may ask its own question before the approval prompt of `secrets`:
  [two questions, not one](./how-it-works.md#approving-a-command).
- With `claude -p` there is nobody to ask, so no command runs.

What was tried: the compiled `secrets mcp` in the real Claude Code 2.1.357 on
Linux, with a scripted model in place of a live one. Approving, declining, Esc,
quitting while a command ran, and storing a secret by link worked. The
manual test by a person with a live model is still to be done.

## Claude Desktop

In Settings, Developer, choose Edit Config. That opens
`claude_desktop_config.json`
([where it is](https://modelcontextprotocol.io/docs/develop/connect-local-servers)).
Add the server, then quit the app completely and start it again:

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

- The form: Claude Desktop is on the list of clients that
  [show forms in the chat](https://modelcontextprotocol.io/extensions/client-matrix)
  (MCP Apps).
- `run`: its documentation promises approval prompts
  [for remote servers](https://claude.com/docs/connectors/building/elicitation).
  For a server on your computer, such as `secrets`, it does not say.

## VS Code with Copilot

Run "MCP: Add Server" in the Command Palette, choose the command (stdio) kind
and the destination Global, Copilot Global. Or edit
`~/.copilot/mcp-config.json` yourself
([its format](https://code.visualstudio.com/docs/agents/reference/mcp-configuration)):

```json
{
  "mcpServers": {
    "secrets": {
      "type": "stdio",
      "command": "/home/you/.local/bin/secrets",
      "args": ["mcp"],
      "tools": ["*"]
    }
  }
}
```

VS Code's older Local agent reads its own `mcp.json` instead (in `.vscode/` or
your profile), where the servers are under another name. VS Code plans to
remove that agent in February 2027:

```json
{
  "servers": {
    "secrets": {
      "type": "stdio",
      "command": "/home/you/.local/bin/secrets",
      "args": ["mcp"]
    }
  }
}
```

- The form and `run`: Copilot
  [supports prompts and links](https://code.visualstudio.com/api/extension-guides/ai/mcp)
  while it works on your message. In Autopilot it cancels them, so no command
  runs. Forms in the chat (MCP Apps) are experimental there.

## Cursor

Edit `~/.cursor/mcp.json`, for all your projects. Cursor's page about this now
leads to the documentation of Grok Build, which reads the same file
([its format](https://docs.grok.com/build/agents-window/mcp)):

```json
{
  "mcpServers": {
    "secrets": {
      "type": "stdio",
      "command": "/home/you/.local/bin/secrets",
      "args": ["mcp"]
    }
  }
}
```

- The form: that documentation lists forms in the chat (MCP Apps) as supported.
- `run`: it lists requests for input (elicitation) as supported, but not
  whether that includes the kind that an approval needs.

## Codex CLI

Codex reads TOML, not JSON. Add this to `~/.codex/config.toml`
([its format](https://learn.chatgpt.com/docs/extend/mcp)):

```toml
[mcp_servers.secrets]
command = "/home/you/.local/bin/secrets"
args = ["mcp"]
tool_timeout_sec = 1800
```

- `tool_timeout_sec` is how long Codex waits for a tool. Without it that is 60
  seconds, and a command that takes longer
  [is stopped](../reference/troubleshooting.md#running-commands).
- The form and `run`: its
  [changelog](https://learn.chatgpt.com/docs/changelog) names links and input
  fields in such prompts, and a
  [setting](https://learn.chatgpt.com/docs/config-file/config-reference)
  (`approval_policy.granular.mcp_elicitations`) decides whether they are shown
  or refused. Forms in the chat are not documented.

## Another client

Many clients read the JSON of [Claude Desktop](#claude-desktop). Look up in the
client's documentation where it belongs.

### What a client must support

- **MCP over stdio**, in revision 2026-07-28, 2025-11-25, 2025-06-18 or
  2025-03-26. The client picks the revision; every promise is the same in all
  of them.
- `run` needs **form elicitation** (the approval prompt). Without it, `run`
  refuses every command; `secrets_list` still works.
- `secret_request` needs **MCP Apps** (the in-chat form) or **URL-mode
  elicitation** (a link to a page `secrets` serves on `127.0.0.1`). Without
  either, the agent is told to ask you to add the secret yourself, with
  `secrets add` in a terminal (or in 1Password, if it is enabled).

Tried another client, or one of these? Say what happened in a
[report](https://github.com/colecorrente/secrets/issues/new?template=bug_report.yml).
