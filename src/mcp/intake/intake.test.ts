/**
 * Unit tests for the intake tools' pure parts: capability detection (which
 * channel a client gets) and `secret_request` argument parsing (P2, S5).
 * The flows themselves are proven end to end in test/e2e/intake.test.ts.
 */
import { describe, expect, it } from "@effect/vitest"
import { Result } from "effect"
import type { McpSchema } from "effect/ai"
import { claudeLinkDialog } from "../../../test/support/claude-dialog.ts"
import type { FieldName, SecretName } from "../../domain/names.ts"
import { parseRequestArgs } from "./args.ts"
import { channelFor } from "./capabilities.ts"
import { intakeTools } from "./descriptors.ts"
import {
  linkOutcomeBody,
  messages,
  outcomeResult,
  overwriteRefusedResult,
  type Store,
  submitBody,
  submitResult,
  urlElicitationMessage,
} from "./messages.ts"

const APPS = {
  extensions: { "io.modelcontextprotocol/ui": { mimeTypes: ["text/html;profile=mcp-app"] } },
}

const [requestTool, submitTool] = intakeTools(APPS) as [McpSchema.Tool, McpSchema.Tool]

describe("channelFor", () => {
  it("I5: MCP Apps only with the extension and our MIME type; URL only when declared; else none", () => {
    expect(channelFor(APPS)).toBe("app")
    expect(channelFor({ ...APPS, elicitation: { url: {} } })).toBe("app")
    expect(channelFor({ elicitation: { form: {}, url: {} } })).toBe("url")
    expect(channelFor({ elicitation: { url: {} } })).toBe("url")
    for (const caps of [
      {},
      undefined,
      null,
      { elicitation: {} },
      { elicitation: { form: {} } },
      { elicitation: { url: true } },
      { extensions: { "io.modelcontextprotocol/ui": {} } },
      { extensions: { "io.modelcontextprotocol/ui": { mimeTypes: ["text/html"] } } },
      { extensions: { "io.modelcontextprotocol/ui": { mimeTypes: "text/html;profile=mcp-app" } } },
      { extensions: { "other/ui": { mimeTypes: ["text/html;profile=mcp-app"] } } },
    ]) {
      expect(channelFor(caps), JSON.stringify(caps)).toBe("none")
    }
  })
})

describe("parseRequestArgs", () => {
  it("S5: defaults to one `value` field and never takes a sensitivity from the agent", () => {
    expect(parseRequestArgs({ name: "A", reason: "r" })).toEqual(
      Result.succeed({ name: "A", fields: ["value"], reason: "r" }),
    )
    expect(Result.isFailure(parseRequestArgs({ name: "A", reason: "r", sensitive: false }))).toBe(
      true,
    )
    expect(Object.keys(requestTool.inputSchema.properties ?? {}).sort()).toEqual([
      "fields",
      "name",
      "reason",
    ])
  })

  it("P2: refuses bad names, field names, duplicates, too many fields and bad reasons, without quoting", () => {
    const marker = "QUOTE_ME_NOT"
    for (const input of [
      null,
      [],
      "x",
      { name: `1${marker}`, reason: "r" },
      { name: "A", fields: [`${marker}!`], reason: "r" },
      { name: "A", fields: ["a", "a"], reason: "r" },
      { name: "A", fields: [], reason: "r" },
      { name: "A", fields: "value", reason: "r" },
      { name: "A", fields: Array.from({ length: 17 }, (_, i) => `f${i}`), reason: "r" },
      { name: "A" },
      { name: "A", reason: " " },
      { name: "A", reason: "x".repeat(1001) },
      { name: "A", reason: "r", [marker]: 1 },
    ]) {
      const parsed = parseRequestArgs(input)
      expect(Result.isFailure(parsed), JSON.stringify(input)).toBe(true)
      if (Result.isFailure(parsed)) expect(parsed.failure).not.toContain(marker)
    }
  })

  it("I11: secret_request takes no store or lifetime, and says the user chooses where it is kept", () => {
    expect(Object.keys(requestTool.inputSchema.properties ?? {})).not.toContain("provider")
    expect(requestTool.inputSchema.additionalProperties).toBe(false)
    expect(requestTool.description).toContain("where the secret is kept")
    expect(requestTool.description).toContain("You cannot choose the store or the lifetime")
    expect(requestTool.description).not.toMatch(/password manager/)
  })

  it("I12: secret_submit declares a token, a sealed submit and a cancel, and nothing in the clear", () => {
    const { properties, additionalProperties, required } = submitTool.inputSchema
    expect(Object.keys(properties ?? {})).toEqual(["token", "sealed", "cancel"])
    expect(additionalProperties).toBe(false)
    expect(required).toEqual(["token"])
    expect((properties as Record<string, unknown>).sealed).toMatchObject({
      properties: { enc: { type: "string" }, ct: { type: "string" } },
      required: ["enc", "ct"],
      additionalProperties: false,
    })
  })

  it("I5: a client that does not say it supports MCP Apps is shown neither the App nor its submit tool, and the same secret_request otherwise", () => {
    const { _meta, ...plain } = requestTool
    for (const capabilities of [undefined, {}, { elicitation: { form: {}, url: {} } }]) {
      expect(intakeTools(capabilities).map((tool) => ({ ...tool }))).toEqual([plain])
    }
  })

  it("I5: secret_submit is app-only and secret_request renders the App", () => {
    expect(submitTool._meta).toEqual({
      ui: { resourceUri: "ui://secrets/intake", visibility: ["app"] },
    })
    expect(requestTool._meta).toEqual({
      ui: { resourceUri: "ui://secrets/intake", visibility: ["model", "app"] },
    })
  })
})

const LOCAL = { id: "local" } as const
const ONEPASSWORD = { id: "onepassword", location: "Agents" } as const
const offers = (...providers: ReadonlyArray<Store>) => ({
  overwrite: false,
  storage: { providers },
})

describe("stored results (I2, I11)", () => {
  const args = { name: "NPM" as SecretName, fields: ["value" as FieldName], reason: "" }
  const until = Date.UTC(2026, 11, 8, 14, 5, 0)

  it("I2: stored names the store and, for one that expires, storedUntil as a UTC ISO string", () => {
    const local = { _tag: "stored", provider: "local", storedUntil: until } as const
    const op = { _tag: "stored", provider: "onepassword", storedUntil: undefined } as const
    expect(submitBody(local)).toEqual({
      status: "stored",
      provider: "local",
      storedUntil: "2026-12-08T14:05:00.000Z",
    })
    expect(submitBody(op)).toEqual({ status: "stored", provider: "onepassword" })
    expect(linkOutcomeBody(op)).toEqual({ status: "stored", provider: "onepassword" })
    const r = outcomeResult(args, local, [LOCAL])
    const text = (r.content[0] as { text: string }).text
    // Some clients give the model only `structuredContent`: the text is in it.
    expect(r.structuredContent).toEqual({
      status: "stored",
      message: text,
      name: "NPM",
      fields: ["value"],
      provider: "local",
      storedUntil: "2026-12-08T14:05:00.000Z",
    })
    const { properties, required } = requestTool.outputSchema as Record<string, object>
    expect(Object.keys(properties as object)).toEqual(
      expect.arrayContaining(Object.keys(r.structuredContent as object)),
    )
    expect(required).toEqual(["status", "message", "name", "fields"])
    expect(text).toContain("in the local store on their computer, until 2026-12-08T14:05:00.000Z")
    expect((outcomeResult(args, op, [ONEPASSWORD]).content[0] as { text: string }).text).toContain(
      "The user stored the secret NPM (fields: value) in 1Password.",
    )
  })

  it("I2: of a store that may have happened, nothing says that nothing was stored, to the agent or the App", () => {
    const outcome = { _tag: "unconfirmed" } as const
    const asked = outcomeResult(args, outcome, [ONEPASSWORD])
    expect(asked.structuredContent).toMatchObject({ status: "unconfirmed", name: "NPM" })
    const results = [
      asked,
      submitResult(submitBody(outcome)),
      submitResult(linkOutcomeBody(outcome)),
    ]
    for (const r of results) {
      expect((r.content[0] as { text: string }).text).not.toMatch(/nothing was stored/i)
    }
    // Without `structuredContent` the App shows "sent, but not confirmed".
    expect(results.slice(1).map((r) => r.structuredContent)).toEqual([undefined, undefined])
    // The form may be cancelled, or gone, after such a store.
    for (const body of [{ status: "cancelled" }, { error: "gone" }] as const) {
      const { content } = submitResult(body)
      expect((content[0] as { text: string }).text).not.toMatch(/nothing was stored/i)
    }
  })

  it("I11: the texts name the store, never a password manager", () => {
    const texts = [
      messages.appPending(args, until),
      messages.noChannel(args, [LOCAL, ONEPASSWORD]),
      messages.overwriteUnsupported(args, "local"),
      messages.overwriteUnsupported(args, "onepassword"),
      messages.noForm(),
      messages.linkFailed(args),
      messages.unconfirmed(args),
      urlElicitationMessage(args, offers(LOCAL, ONEPASSWORD)),
    ]
    for (const t of texts) expect(t).not.toMatch(/password manager/)
    expect(texts[1]).toContain("`secrets add NPM`")
    expect(texts[1]).toContain('in the vault "Agents"')
    expect(texts[2]).toContain("`secrets add NPM`")
    expect(texts[3]).toContain("edit the item NPM in 1Password")
  })
})

describe("a link the user's browser cannot open", () => {
  const args = { name: "NPM" as SecretName, fields: ["value" as FieldName], reason: "" }
  const login = { ...args, fields: ["user", "password"] as Array<FieldName> }

  /** The dialog's four lines; the second and the last are always the same. */
  const dialog = (first: string, instead: string) => [
    first,
    "The link opens only on the computer where `secrets` runs; otherwise,",
    instead,
    "Open such links only from this prompt, never from a chat message.",
  ]
  const shown = (of: typeof args, offer: Parameters<typeof urlElicitationMessage>[1]) =>
    claudeLinkDialog(urlElicitationMessage(of, offer), 80)

  it("I11: the dialog with the link says what it is for, where it opens, a way the session's stores allow instead, and to open such links only there", () => {
    const first = "Type the secret NPM into a local form. The agent never sees it."
    expect(shown(args, offers(LOCAL, ONEPASSWORD))).toEqual(
      dialog(first, "run `secrets add NPM` in a terminal there, then decline here."),
    )
    expect(shown(login, { ...offers(LOCAL), overwrite: true })).toEqual(
      dialog(first, "run `secrets add NPM --field user --field password` in a terminal there."),
    )
    // `secrets add` stores in the local store only: never named without it.
    expect(shown(args, offers(ONEPASSWORD))).toEqual(
      dialog(first, "create the item NPM in 1Password, then decline here."),
    )
    expect(shown(args, { ...offers(ONEPASSWORD), overwrite: true })).toEqual(
      dialog(first, "edit the item NPM in 1Password."),
    )
  })

  it("I11: Claude Code's dialog shows all of that for a name of any length: nothing is cut, and a command is whole or not there", () => {
    const names = Array.from({ length: 64 }, (_, i) => "N".repeat(i + 1) as SecretName)
    const fieldLists = [["value"], ["user", "password"], Array(16).fill("f".repeat(32))]
    for (const offer of [offers(LOCAL), offers(LOCAL, ONEPASSWORD), offers(ONEPASSWORD)]) {
      for (const overwrite of [false, true]) {
        for (const fields of fieldLists as Array<Array<FieldName>>) {
          for (const name of names) {
            const message = urlElicitationMessage(
              { name, fields, reason: "" },
              { ...offer, overwrite },
            )
            expect(claudeLinkDialog(message, 80)).toEqual(message.split("\n"))
            expect(message.split("\n")).toHaveLength(4)
            expect(message.split("\n")[0]).toContain(name)
            if (message.includes("`secrets add N")) {
              const command = `secrets add ${name}${fields[0] === "value" ? "" : fields.map((f) => ` --field ${f}`).join("")}`
              expect(message).toContain(`\`${command}\``)
            }
          }
        }
      }
    }
    const longest = names.at(-1) as SecretName
    expect(shown({ ...args, name: longest }, offers(LOCAL))).toEqual(
      dialog(`Form for ${longest}`, "run `secrets add` with that name in a terminal there."),
    )
    expect(shown({ ...login, name: longest }, offers(LOCAL))).toEqual(
      dialog(
        `Form for ${longest}`,
        "decline, and the agent can tell you a command to run there instead.",
      ),
    )
    expect(shown({ ...args, name: longest }, offers(ONEPASSWORD))).toEqual(
      dialog(`Form for ${longest}`, "create an item with that name in 1Password."),
    )
  })

  it("I11: after a no to the link the agent knows the whole way, which the dialog may have no room for", () => {
    for (const text of [messages.declined, messages.dismissed]) {
      expect(text(login, offers(LOCAL))).toContain(
        "If the link did not open for them, tell them what to do instead: run `secrets add NPM --field user --field password` in a terminal on the computer where secrets runs.",
      )
      expect(text(args, offers(ONEPASSWORD))).toContain(
        'tell them what to do instead: in 1Password, in the vault "Agents", create an item titled exactly NPM (',
      )
    }
  })

  it("I11: the agent is told the same while the form is open, and to look with secrets_list when it ends unused", () => {
    expect(messages.urlPending(login, 0, offers(LOCAL))).toContain(
      "tell them what to do instead: run `secrets add NPM --field user --field password` in a terminal on the computer where secrets runs.",
    )
    const ended = [
      (stores: ReadonlyArray<Store>) => messages.declined(args, offers(...stores)),
      (stores: ReadonlyArray<Store>) => messages.dismissed(args, offers(...stores)),
      (stores: ReadonlyArray<Store>) => messages.expired(args, stores),
    ]
    for (const text of ended) {
      expect(text([LOCAL, ONEPASSWORD])).toContain(
        "Nothing was stored there. The user may have stored it another way (with `secrets add NPM` in a terminal): look with secrets_list before you ask again.",
      )
      expect(text([ONEPASSWORD])).toContain(
        "The user may have stored it another way: look with secrets_list before you ask again.",
      )
    }
  })
})

describe("a no that may be the client's", () => {
  const args = { name: "NPM" as SecretName, fields: ["value" as FieldName], reason: "" }
  const BY = "by the user or by the client without asking them."
  const TELL =
    "Tell the user, and do not try again unless they ask: if they saw no prompt, their client answered for them."

  it("C1: a declined or dismissed link is not said to be the user's no, and the agent is to tell them", () => {
    for (const [text, start] of [
      [messages.declined, "The form for the secret NPM was declined, "],
      [messages.dismissed, "The link to the form for the secret NPM was dismissed, "],
    ] as const) {
      expect(text(args, offers(LOCAL)).startsWith(`${start}${BY}`)).toBe(true)
      expect(text(args, offers(LOCAL))).toContain(TELL)
    }
    // Cancel in the form itself is the user's.
    expect(messages.cancelled(args)).toMatch(/^The user cancelled/)
  })

  it("C1 I6: nor is a refused replacement, unless only the user can have refused it", () => {
    const text = (reason: Parameters<typeof overwriteRefusedResult>[1]) =>
      (overwriteRefusedResult(args, reason).content[0] as { text: string }).text
    const START = "The secret NPM already exists and was not changed: "
    expect(text("declined")).toBe(`${START}replacing it was declined, ${BY} ${TELL}`)
    expect(text("cancelled")).toBe(`${START}the prompt to replace it was dismissed, ${BY} ${TELL}`)
    for (const reason of ["not-confirmed", "timed-out", "failed", "busy"] as const) {
      expect(text(reason)).not.toContain(TELL)
    }
  })
})
