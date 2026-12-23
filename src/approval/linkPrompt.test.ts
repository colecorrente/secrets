/**
 * L1: the link approval says what is linked, where, and what approving
 * means; it cannot be mistaken for the run or overwrite approval, and it
 * uses the same one-boolean schema (I8).
 */
import { describe, expect, it } from "@effect/vitest"
import type { LinkReference } from "../domain/reference.ts"
import { approvalSchemaFor, OVERWRITE_APPROVAL, RUN_APPROVAL } from "./Approval.ts"
import {
  LINK_APPROVAL,
  LINK_PROMPT_TITLE,
  type LinkPromptInput,
  renderLinkPrompt,
} from "./linkPrompt.ts"
import { END_OF_REQUEST, renderOverwritePrompt, renderPrompt } from "./prompt.ts"

const MARK = " \u25B8 "

const input = (over: Partial<LinkPromptInput> = {}): LinkPromptInput => ({
  name: "NPM",
  store: { label: "1Password", location: "Agents" },
  label: "1Password secret reference",
  links: [{ field: "token", reference: "op://Shared/npm/token" as LinkReference }],
  values: ["username"],
  overwrite: false,
  removedFields: [],
  ...over,
})

/** The lines between the first pair of fences. */
const fence = (text: string): ReadonlyArray<string> => {
  const lines = text.split("\n")
  const open = lines.indexOf("```")
  const close = lines.indexOf("```", open + 1)
  return lines.slice(open + 1, close)
}

describe("renderLinkPrompt (L1)", () => {
  it("L1: names the secret, the store with its vault, each linked field with its exact reference quoted, and the typed fields", () => {
    const text = renderLinkPrompt(
      input({
        links: [
          { field: "token", reference: "op://Shared/npm/token" as LinkReference },
          { field: "otp_seed", reference: "op://Shared/npm/2fa/seed" as LinkReference },
        ],
      }),
    )
    expect(text.split("\n")[0]).toBe("Link a secret to an existing item?")
    expect(text.split("\n")[0]).toBe(LINK_PROMPT_TITLE)
    expect(fence(text)).toEqual([
      "SECRET",
      `${MARK}NPM`,
      "STORE (where the secret and its links are stored)",
      `${MARK}1Password "Agents"`,
      "LINKED FIELDS (2; field -> the item it reads)",
      `${MARK}token -> "op://Shared/npm/token"`,
      `${MARK}otp_seed -> "op://Shared/npm/2fa/seed"`,
      "FIELDS STORED AS TYPED (1)",
      `${MARK}username`,
      "REPLACES THE EXISTING SECRET",
      `${MARK}no`,
      END_OF_REQUEST,
    ])
    expect(text.split("\n").slice(1, 4)).toEqual([
      '2 linked fields, 1 typed. Approve only if you see "\u25A0 END OF REQUEST" below.',
      "",
      "```",
    ])
    // Exactly one fence: three backticks appear twice, nowhere else.
    expect(text.split("```")).toHaveLength(3)
    expect(text).toContain(
      "every command you approve with this secret receives the linked item's current value",
    )
    expect(text).toContain("1Password secret reference")
    // The last line names the box by the label the client shows.
    expect(text.split("\n").at(-1)).toBe(
      `To link, tick "${LINK_APPROVAL.title}" and accept. Decline or cancel to store nothing.`,
    )
    // Nothing the agent or the token holder named is outside the fence.
    const outside = text.split("```").filter((_, i) => i !== 1)
    for (const part of outside) expect(part).not.toMatch(/NPM|otp_seed|op:/)
    expect(text).toContain("if you did not choose these links yourself, decline")
    expect(text).toContain("linked to existing items in 1Password instead of typed values")
    expect(text).not.toMatch(/password manager/)
  })

  it("L1: the store's vault is quoted like an argument; a store without one shows its label only", () => {
    const hostile = renderLinkPrompt(
      input({ store: { label: "1Password", location: 'Ag"ents\n```' } }),
    )
    expect(fence(hostile)).toContain(`${MARK}1Password "Ag\\"ents\\n\\u{60}\\u{60}\\u{60}"`)
    expect(hostile.split("```")).toHaveLength(3)
    const bare = renderLinkPrompt(input({ store: { label: "1Password" } }))
    expect(fence(bare).slice(2, 4)).toEqual([
      "STORE (where the secret and its links are stored)",
      `${MARK}1Password`,
    ])
  })

  it("L1, I6: an overwrite says so and lists the fields it is known to remove", () => {
    const text = renderLinkPrompt(
      input({ values: [], overwrite: true, removedFields: ["password", "notes"] }),
    )
    const lines = fence(text)
    expect(lines).toContain("FIELDS STORED AS TYPED (0)")
    expect(lines).toContain(`${MARK}none`)
    expect(lines).toContain(
      "REPLACES THE EXISTING SECRET (yes; 2 known fields removed, maybe more)",
    )
    expect(lines).toContain(`${MARK}yes: NPM`)
    expect(lines).toContain(`${MARK}removed: password`)
    expect(lines).toContain(`${MARK}removed: notes`)
  })

  it("L3: a hostile reference is quoted like an argument: no raw newline, backtick or non-ASCII", () => {
    const hostile = 'op://Shared/x"\n```\n\u202E/`y`' as LinkReference
    const text = renderLinkPrompt(input({ links: [{ field: "token", reference: hostile }] }))
    const lines = fence(text)
    const linked = lines.filter((l) => l.startsWith(`${MARK}token -> `))
    expect(linked).toEqual([
      `${MARK}token -> "op://Shared/x\\"\\n\\u{60}\\u{60}\\u{60}\\n\\u{202E}/\\u{60}y\\u{60}"`,
    ])
    expect(text.split("```")).toHaveLength(3)
    for (const l of lines) expect(/^[\x20-\x7E\u25A0\u25B8]*$/.test(l)).toBe(true)
  })

  it("L1 C3: a reference cannot show the request's last line before its end", () => {
    const reference = "op://Shared/npm  END OF REQUEST  /token" as LinkReference
    const text = renderLinkPrompt(input({ links: [{ field: "token", reference }] }))
    expect(fence(text)).toContain(
      `${MARK}token -> "op://Shared/npm  END\\u{20}OF\\u{20}REQUEST  /token"`,
    )
    expect(fence(text).filter((l) => /end of request/i.test(l))).toEqual([END_OF_REQUEST])
    expect(fence(text).at(-1)).toBe(END_OF_REQUEST)
  })

  it("L1 C3: a long reference is named with its length before the request, by its position", () => {
    const long = `op://Shared/${"i".repeat(110)}/token` as LinkReference
    const short = "op://Shared/npm/token" as LinkReference
    const text = renderLinkPrompt(
      input({
        links: [
          { field: "token", reference: short },
          { field: "otp_seed", reference: long },
        ],
      }),
    )
    expect(text.split("\n").slice(1, 5)).toEqual([
      '2 linked fields, 1 typed. Approve only if you see "\u25A0 END OF REQUEST" below.',
      `Long, read to the closing quote: reference 2 (${long.length + 2} characters).`,
      "",
      "```",
    ])
    expect(renderLinkPrompt(input())).not.toContain("closing quote")
  })

  it("L1: the link prompt cannot be mistaken for the run or the overwrite prompt", () => {
    const link = renderLinkPrompt(input())
    const run = renderPrompt({
      command: ["echo"],
      cwd: "/tmp",
      env: [],
      timeoutSeconds: 60,
    })
    const overwrite = renderOverwritePrompt({
      name: "NPM",
      fields: ["token"],
      removedFields: [],
      vault: "Agents",
    })
    const firsts = [link, run, overwrite].map((t) => t.split("\n")[0])
    expect(new Set(firsts).size).toBe(3)
    expect(firsts[0]).toBe(LINK_PROMPT_TITLE)
    expect(new Set([LINK_APPROVAL.title, RUN_APPROVAL.title, OVERWRITE_APPROVAL.title]).size).toBe(
      3,
    )
  })

  it("I8: the run, overwrite and link approvals share one schema: one required boolean, default false", () => {
    const shapes = [RUN_APPROVAL, OVERWRITE_APPROVAL, LINK_APPROVAL].map((kind) => {
      const schema = approvalSchemaFor(kind)
      const { title: _t, description: _d, ...approve } = schema.properties.approve
      return { ...schema, properties: { approve } }
    })
    for (const s of shapes) {
      expect(s).toEqual({
        type: "object",
        properties: { approve: { type: "boolean", default: false } },
        required: ["approve"],
      })
    }
  })
})
