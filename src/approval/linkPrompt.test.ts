/**
 * L1: the link approval says what is linked, where, and what approving
 * means, in both forms of the prompt (C3; the layout itself: layout.test.ts);
 * it cannot be mistaken for the run or overwrite approval, and it uses the
 * same one-boolean schema (I8).
 */
import { describe, expect, it } from "@effect/vitest"
import { Result } from "effect"
import { longBlock, PROMPT_ALPHABET, shortParts } from "../../test/support/e2e/prompt.ts"
import { parseFieldName } from "../domain/names.ts"
import type { LinkReference } from "../domain/reference.ts"
import { approvalSchemaFor, OVERWRITE_APPROVAL, RUN_APPROVAL } from "./Approval.ts"
import { type ApprovalPrompt, END } from "./layout.ts"
import { LINK_APPROVAL, type LinkPromptInput, renderLinkPrompt } from "./linkPrompt.ts"
import { renderOverwritePrompt, renderPrompt } from "./prompt.ts"

const MARK = " \u25B8 "

const reference = (text: string) => text as LinkReference

const input = (over: Partial<LinkPromptInput> = {}): LinkPromptInput => ({
  name: "NPM",
  store: { label: "1Password", location: "Agents" },
  label: "1Password secret reference",
  links: [{ field: "token", reference: reference("op://Shared/npm/token") }],
  values: ["username"],
  overwrite: false,
  removedFields: [],
  ...over,
})

/** More linked fields than the short form can show. */
const MORE = ["b", "c", "d", "e"].map((field) => ({
  field,
  reference: reference(`op://Shared/${field}/x`),
}))

const long = (over: Partial<LinkPromptInput> = {}) => {
  const given = input(over)
  return renderLinkPrompt({ ...given, links: [...given.links, ...MORE] })
}

/** The request of a short prompt, a part per entry. */
const parts = (prompt: ApprovalPrompt) => {
  const found = shortParts(prompt.message)
  if (found === undefined) throw new Error(`not in the short form: ${prompt.message}`)
  return found
}

/** What the note says about one link, and about several. */
const CHECK_THEM =
  "Check that each 1Password secret reference names exactly the item you meant. Nothing is stored " +
  "unless you approve."
const ONE_LINK =
  "If you did not choose this link yourself, decline: whoever had the form's link could submit " +
  "it. Every command you approve with this secret receives the linked item's current value, " +
  `whatever that is by then. ${CHECK_THEM}`
const WARNING =
  "If you did not choose these links yourself, decline: whoever had the form's link could submit " +
  "them. Every command you approve with this secret receives the linked items' current values, " +
  `whatever those are by then. ${CHECK_THEM}`

describe("renderLinkPrompt (L1)", () => {
  it("L1: the short form names the secret, the store with its vault, each linked field with its exact reference quoted, and the typed fields", () => {
    const prompt = renderLinkPrompt(
      input({
        links: [
          { field: "token", reference: reference("op://Shared/npm/token") },
          { field: "otp_seed", reference: reference("op://Shared/npm/2fa/seed") },
        ],
      }),
    )
    expect(prompt.message.split("\n")).toEqual([
      '\u25A0 LINK new secret `NPM` in 1Password `"Agents"`',
      `${MARK}field \`token\` to \`"op://Shared/npm/token"\``,
      `${MARK}field \`otp_seed\` to \`"op://Shared/npm/2fa/seed"\` \u25A0 TYPED \`username\``,
      `\u25A0 DECLINE if you did not choose these links yourself             ${END}`,
    ])
    // The warning comes right after the check, and the last sentence names the
    // box by the label the client shows.
    expect(prompt.note).toBe(
      `Decline unless you see \u25A0 LINK and \u25A0 END above. ${WARNING} ` +
        `To link, tick "${LINK_APPROVAL.title}" and accept.`,
    )
    const one = renderLinkPrompt(input({ values: [] }))
    expect(parts(one).slice(-2)).toEqual([
      "TYPED no field",
      "DECLINE if you did not choose this link yourself",
    ])
    expect(one.note).toBe(
      `Decline unless you see \u25A0 LINK and \u25A0 END above. ${ONE_LINK} ` +
        `To link, tick "${LINK_APPROVAL.title}" and accept.`,
    )
  })

  it("L1: that no field is stored as typed looks like no field's name, also in a client that drops the code span", () => {
    const typed = (values: ReadonlyArray<string>) => [
      parts(renderLinkPrompt(input({ values })))
        .at(-2)
        ?.replaceAll("`", ""),
      longBlock(long({ values })).block.at(-3),
    ]
    expect(typed([])).toEqual(["TYPED no field", `${MARK}no field`])
    expect(typed(["none"])).toEqual(["TYPED none", `${MARK}none`])
    // A field's name has no space (P2).
    expect(Result.isFailure(parseFieldName("no field"))).toBe(true)
    expect(Result.isSuccess(parseFieldName("none"))).toBe(true)
  })

  it("L1: the message itself says to decline links the user did not choose, in the short form on its last line, in the long one on its third", () => {
    const seen = { short: 0, long: 0 }
    for (const links of [1, 2, 3, 4, 5]) {
      for (const values of [[], ["username"]]) {
        for (const overwrite of [false, true]) {
          for (const removedFields of overwrite ? [[], ["password", "notes"]] : [[]]) {
            const over = { values, overwrite, removedFields }
            const { message, note } = renderLinkPrompt(
              input({ ...over, links: [...input().links, ...MORE].slice(0, links) }),
            )
            const lines = message.split("\n")
            if (shortParts(message) === undefined) {
              seen.long++
              expect(lines[2]).toBe("Cut off, or a link you did not choose? Decline.")
              expect(longBlock({ message, note }).before[2]).toBe(lines[2])
              continue
            }
            seen.short++
            const which = links === 1 ? "this link" : "these links"
            expect(lines.at(-1)).toMatch(
              new RegExp(`^\u25A0 DECLINE if you did not choose ${which} yourself +${END}$`),
            )
          }
        }
      }
    }
    expect(seen.short).toBeGreaterThanOrEqual(6)
    expect(seen.long).toBeGreaterThanOrEqual(6)
  })

  it("L1 C3: the note of a request too long for it ends with the message's third line", () => {
    const { message, note } = long({
      links: Array.from({ length: 12 }, (_, i) => ({
        field: `field_${i}`,
        reference: reference(`op://Shared/${"i".repeat(120)}/token`),
      })),
    })
    expect(note).toBe(
      "Decline unless you see \u25A0 START and \u25A0 END above. The request is too long for this box. " +
        "Cut off, or a link you did not choose? Decline.",
    )
    expect(message.split("\n")[2]).toBe("Cut off, or a link you did not choose? Decline.")
  })

  it("L1: the long form lists the same on marked lines inside one fence, and warns on its third line", () => {
    const prompt = long()
    const { before, block, after } = longBlock(prompt)
    expect(block).toEqual([
      "SECRET",
      `${MARK}NPM`,
      "STORE (where the secret and its links are stored)",
      `${MARK}1Password "Agents"`,
      "LINKED FIELDS (5; field -> the item it reads)",
      `${MARK}token -> "op://Shared/npm/token"`,
      `${MARK}b -> "op://Shared/b/x"`,
      `${MARK}c -> "op://Shared/c/x"`,
      `${MARK}d -> "op://Shared/d/x"`,
      `${MARK}e -> "op://Shared/e/x"`,
      "FIELDS STORED AS TYPED (1)",
      `${MARK}username`,
      "REPLACES THE EXISTING SECRET",
      `${MARK}no`,
    ])
    expect(before).toEqual([
      "Link a secret to an existing item? 5 linked fields, 1 typed.",
      "Approve only if you see both the \u25A0 START and the \u25A0 END of the request.",
      "Cut off, or a link you did not choose? Decline.",
      "",
    ])
    expect(after.join(" ").trim()).toBe(
      `${WARNING}  To link, tick "${LINK_APPROVAL.title}" and accept.`,
    )
    // Exactly one fence, and nothing the agent or the token holder named outside it.
    expect(prompt.message.split("```")).toHaveLength(3)
    expect([...before, ...after].join("\n")).not.toMatch(/NPM|username|op:/)
  })

  it("L1: the store's vault is quoted like an argument; a store without one shows its label only", () => {
    const hostile = { label: "1Password", location: 'Ag"ents\n```' }
    const quoted = '"Ag\\"ents\\n\\u{60}\\u{60}\\u{60}"'
    expect(parts(renderLinkPrompt(input({ store: hostile })))[0]).toContain(
      `LINK new secret \`NPM\` in 1Password \`${quoted}\` field \`token\` to `,
    )
    expect(longBlock(long({ store: hostile })).block).toContain(`${MARK}1Password ${quoted}`)
    const bare = { label: "1Password" }
    expect(parts(renderLinkPrompt(input({ store: bare })))[0]).toBe(
      'LINK new secret `NPM` in 1Password field `token` to `"op://Shared/npm/token"`',
    )
    expect(longBlock(long({ store: bare })).block.slice(2, 4)).toEqual([
      "STORE (where the secret and its links are stored)",
      `${MARK}1Password`,
    ])
  })

  it("L1, I6: an overwrite says so and lists the fields it is known to remove", () => {
    const over = { values: [], overwrite: true, removedFields: ["password", "notes"] }
    expect(parts(renderLinkPrompt(input(over)))).toEqual([
      'LINK and replace `NPM` in 1Password `"Agents"` field `token` to `"op://Shared/npm/token"`',
      "TYPED no field",
      "REMOVES `password, notes` and maybe more",
      "DECLINE if you did not choose this link yourself",
    ])
    expect(parts(renderLinkPrompt(input({ ...over, removedFields: [] }))).at(-2)).toBe(
      "REMOVES none known, maybe more",
    )
    expect(longBlock(long(over)).block.slice(-6)).toEqual([
      "FIELDS STORED AS TYPED (0)",
      `${MARK}no field`,
      "REPLACES THE EXISTING SECRET (yes; 2 known fields removed, maybe more)",
      `${MARK}yes: NPM`,
      `${MARK}removed: password`,
      `${MARK}removed: notes`,
    ])
  })

  it("L3: a hostile reference is quoted like an argument: no raw newline, backtick or non-ASCII", () => {
    const links = [{ field: "token", reference: reference('op://Shared/x"\n```\n\u202E/`y`') }]
    const quoted = '"op://Shared/x\\"\\n\\u{60}\\u{60}\\u{60}\\n\\u{202E}/\\u{60}y\\u{60}"'
    const short = renderLinkPrompt(input({ links }))
    expect(parts(short)[0]).toBe(
      `LINK new secret \`NPM\` in 1Password \`"Agents"\` field \`token\` to \`${quoted}\``,
    )
    const full = long({ links })
    expect(longBlock(full).block.filter((l) => l.startsWith(`${MARK}token -> `))).toEqual([
      `${MARK}token -> ${quoted}`,
    ])
    expect(full.message.split("```")).toHaveLength(3)
    for (const { message, note } of [short, full]) {
      expect(message).toMatch(PROMPT_ALPHABET)
      expect(note).toMatch(PROMPT_ALPHABET)
    }
  })

  it("L1 C3: a reference cannot show the request's first or last line", () => {
    for (const words of ["END OF REQUEST", "START OF REQUEST"]) {
      const links = [{ field: "token", reference: reference(`op://S/npm  ${words}  /token`) }]
      const quoted = `"op://S/npm\\s{2}${words.replaceAll(" ", "\\u{20}")}\\s{2}/token"`
      expect(parts(renderLinkPrompt(input({ links })))[0]).toContain(
        `field \`token\` to \`${quoted}\``,
      )
      const { message } = long({ links })
      expect(message).toContain(`${MARK}token -> ${quoted}\n`)
      expect(message.split("\n").filter((l) => l.includes(words))).toEqual([`\u25A0 ${words}`])
    }
  })

  it("L1 C3: a long reference is named with its length before the request, by its position", () => {
    const { before } = longBlock(
      renderLinkPrompt(
        input({
          links: [
            { field: "token", reference: reference("op://Shared/npm/token") },
            { field: "otp_seed", reference: reference(`op://Shared/${"i".repeat(200)}/token`) },
          ],
        }),
      ),
    )
    expect(before.slice(3)).toEqual([
      "Long, read to the closing quote: reference 2 (220 characters).",
      "",
    ])
    expect(long().message).not.toContain("closing quote")
  })

  it("L1: the link prompt cannot be mistaken for the run or the overwrite prompt, in either form", () => {
    const run = (command: ReadonlyArray<string>) =>
      renderPrompt({ command, cwd: "/tmp", env: [], timeoutSeconds: 60 })
    const overwrite = (removedFields: ReadonlyArray<string>) =>
      renderOverwritePrompt({
        name: "NPM",
        fields: ["token"],
        removedFields,
        store: { label: "1Password", location: "Agents", keepsHistory: true },
        now: 0,
      })
    const firsts = [
      ...[renderLinkPrompt(input()), run(["echo"]), overwrite([])].map((p) => parts(p)[0]),
      ...[long(), run(["x".repeat(300)]), overwrite(["a".repeat(32), "b".repeat(200)])].map(
        (p) => longBlock(p).before[0],
      ),
    ].map((line) => line?.split(" ")[0])
    expect(firsts).toEqual(["LINK", "RUN", "REPLACE", "Link", "Run", "Replace"])
    expect(new Set([LINK_APPROVAL.title, RUN_APPROVAL.title, OVERWRITE_APPROVAL.title]).size).toBe(
      3,
    )
  })

  it("I8: the run, overwrite and link approvals share one schema: one required boolean, default false", () => {
    const shapes = [RUN_APPROVAL, OVERWRITE_APPROVAL, LINK_APPROVAL].map((kind) => {
      const schema = approvalSchemaFor(kind, "note")
      const { title, ...approve } = schema.properties.approve
      expect(title).toBe(kind.title)
      return { ...schema, properties: { approve } }
    })
    for (const s of shapes) {
      expect(s).toEqual({
        type: "object",
        properties: { approve: { type: "boolean", description: "note", default: false } },
        required: ["approve"],
      })
    }
  })
})
