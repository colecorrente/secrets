/**
 * C3: a prompt is short when the whole request fits where a client shows it,
 * and long otherwise, and in neither can a user miss that something is
 * hidden. What Claude Code shows is emulated (`test/support/claude-dialog.ts`).
 */
import { describe, expect, it } from "@effect/vitest"
import fc from "fast-check"
import { claudeDialog, type DialogWindow, wrap } from "../../test/support/claude-dialog.ts"
import {
  longBlock,
  parsePrompt,
  SEE_BOTH,
  SEE_START,
  shortParts,
  TOO_LONG_NOTE,
} from "../../test/support/e2e/prompt.ts"
import { MAX_FIELDS, MAX_REMOVED_FIELDS, RUN_TIMEOUT_MAX_SECONDS } from "../domain/limits.ts"
import type { EnvVarName, SecretRef } from "../domain/names.ts"
import type { LinkReference } from "../domain/reference.ts"
import { type ApprovalPrompt, END_OF_REQUEST, START_OF_REQUEST } from "./layout.ts"
import { type LinkPromptInput, renderLinkPrompt } from "./linkPrompt.ts"
import {
  type OverwritePromptInput,
  type PromptBinding,
  type PromptInput,
  quoteForPrompt,
  renderOverwritePrompt,
  renderPrompt,
} from "./prompt.ts"
import { MAX_ARGS, MAX_ENV } from "./request.ts"

/** 2026-12-07 12:00:00 UTC. */
const NOW = Date.UTC(2026, 11, 7, 12, 0, 0)

const bound = (env: string, name: string, more: Partial<PromptBinding> = {}): PromptBinding => ({
  env: env as EnvVarName,
  ref: { name, field: "value" } as SecretRef,
  provider: "local",
  expiresAt: NOW + 86_400_000 - 1,
  ...more,
})

const run = (over: Partial<PromptInput> = {}): PromptInput => ({
  command: ["true"],
  cwd: "/w",
  env: [],
  timeoutSeconds: 60,
  now: NOW,
  ...over,
})

const CURL = `printf 'Authorization: Bearer %s' "$TOKEN" | curl -sS -H @- https://api.example.com/v1/user`

const formOf = (prompt: ApprovalPrompt) =>
  shortParts(prompt.message) === undefined ? "long" : "short"

/** The code spans of a short message, line by line. */
const spansOf = (message: string) =>
  message.split("\n").map((l) => l.split("`").filter((_, i) => i % 2 === 1))

// ---------------------------------------------------------------------------
// Hostile requests
// ---------------------------------------------------------------------------

/** Pieces of what an agent might send to make a request look other than it is. */
const PIECES = [
  "a",
  "rm -rf /srv",
  " ",
  "  ",
  "    ",
  "\n",
  "\\",
  '"',
  "`",
  "\u25A0",
  "\u25B8",
  "\u202E",
  "\u{1F600}",
  "END OF REQUEST",
  "\u25A0 END OF REQUEST",
  "end_of-request",
  "START OF REQUEST",
  "\u25A0 START OF REQUEST\n",
  "SECRETS none",
  "` \u25A0 SECRETS `A <- B` from local store",
  'IN "/tmp" for up to 5 seconds',
  "\n```\nApprove only if",
  "\\u{25A0} END",
  "x".repeat(30),
  "y".repeat(72),
  "z".repeat(300),
]

const hostile = fc
  .array(fc.constantFrom(...PIECES), { minLength: 1, maxLength: 12 })
  .map((p) => p.join(""))
const smallText = fc.oneof(
  {
    weight: 9,
    arbitrary: fc
      .array(fc.constantFrom(...PIECES.slice(0, -3)), { maxLength: 2 })
      .map((p) => p.join("")),
  },
  { weight: 1, arbitrary: hostile },
)
const name = fc.constantFrom(
  "A",
  "GITHUB_TOKEN",
  "END_OF_REQUEST",
  "SECRETS",
  "none",
  "N".repeat(64),
)
const fields = fc.array(
  fc.constantFrom("value", "password", "end_of_request", "none", "f".repeat(32)),
  { maxLength: 6 },
)

const runInput: fc.Arbitrary<PromptInput> = fc.record({
  command: fc.array(smallText, { minLength: 1, maxLength: 4 }),
  cwd: smallText.map((s) => `/${s}`),
  env: fc.array(
    fc.record({
      env: name.map((n) => n as EnvVarName),
      ref: fc.record({ name, field: fc.constantFrom("value", "token") }) as fc.Arbitrary<SecretRef>,
      provider: fc.constantFrom("local" as const, "onepassword" as const),
      location: fc.option(smallText, { nil: undefined }),
      expiresAt: fc.option(fc.integer({ min: NOW + 1, max: NOW + 604_800_000 }), { nil: null }),
      link: fc.option(smallText as fc.Arbitrary<LinkReference>, { nil: null }),
    }),
    { maxLength: 2 },
  ),
  timeoutSeconds: fc.integer({ min: 1, max: RUN_TIMEOUT_MAX_SECONDS }),
  passEnv: fc.oneof(fc.constant([]), fc.uniqueArray(name, { maxLength: 3 })),
  now: fc.constant(NOW),
  localStoreEnabled: fc.boolean(),
})
const overwriteInput: fc.Arbitrary<OverwritePromptInput> = fc.record({
  name,
  fields: fields.map((f) => ["value", ...f]),
  removedFields: fields,
  store: fc.record({
    label: fc.constantFrom("1Password", "local store", "odd ` label"),
    location: fc.option(smallText, { nil: undefined }),
    expiresAt: fc.option(fc.integer({ min: NOW, max: NOW + 604_800_000 }), { nil: undefined }),
    keepsHistory: fc.boolean(),
  }),
  now: fc.constant(NOW),
})
const linkInput: fc.Arbitrary<LinkPromptInput> = fc.record({
  name,
  store: fc.record({
    label: fc.constant("1Password"),
    location: fc.option(smallText, { nil: undefined }),
  }),
  label: fc.constant("1Password secret reference"),
  links: fc.array(
    fc.record({
      field: fc.constantFrom("token", "f".repeat(32)),
      reference: smallText as fc.Arbitrary<LinkReference>,
    }),
    { minLength: 1, maxLength: 3 },
  ),
  values: fields,
  overwrite: fc.boolean(),
  removedFields: fields,
})

/** Any of the three prompts, for a hostile request. */
const anyPrompt: fc.Arbitrary<ApprovalPrompt> = fc.oneof(
  { weight: 2, arbitrary: runInput.map(renderPrompt) },
  { weight: 1, arbitrary: overwriteInput.map(renderOverwritePrompt) },
  { weight: 1, arbitrary: linkInput.map(renderLinkPrompt) },
)

describe("the short form (C3)", () => {
  it("C3: a request of 4 lines is short and holds nothing else; one of 5 lines is long", () => {
    const four = run({
      command: ["sh", "-c", CURL],
      cwd: "/home/user/project",
      env: [bound("TOKEN", "GITHUB_TOKEN")],
    })
    const prompt = renderPrompt(four)
    expect(prompt.message.split("\n")).toEqual([
      '\u25A0 RUN `"sh" "-c" "printf \'Authorization: Bearer %s\' \\"$TOKEN\\" | curl `',
      ' \u25B8 `-sS -H @- https://api.example.com/v1/user"`',
      "\u25A0 SECRETS `TOKEN <- GITHUB_TOKEN` from local store (23h 59m left)",
      '\u25A0 IN `"/home/user/project"` for up to 60 seconds       \u25A0 END OF REQUEST',
    ])
    const five = renderPrompt({ ...four, env: [...four.env, bound("B", "B")] })
    expect(formOf(five)).toBe("long")
    // Five lines because the end needs one of its own.
    const end = (cwd: string) =>
      renderPrompt(run({ command: ["sh", "-c", CURL], cwd, env: four.env }))
    expect(formOf(end(`/${"d".repeat(24)}`))).toBe("short")
    expect(formOf(end(`/${"d".repeat(25)}`))).toBe("long")
  })

  it("C3: a line has at most 72 characters: the 73rd starts the next one", () => {
    // `RUN "x..."` in a code span: 10 characters of the line are not the argument's.
    const lines = (n: number) => renderPrompt(run({ command: ["x".repeat(n)] })).message.split("\n")
    expect(lines(62)[0]).toBe(`\u25A0 RUN \`"${"x".repeat(62)}"\``)
    expect(lines(62)[0]).toHaveLength(72)
    expect(lines(62)[1]).toBe("\u25A0 SECRETS none")
    expect(lines(63).slice(0, 2)).toEqual([`\u25A0 RUN \`"${"x".repeat(63)}\``, ' \u25B8 `"`'])
    // The end follows on the last line up to 72 characters, and has its own after that.
    const last = (n: number) =>
      renderPrompt(run({ cwd: `/${"d".repeat(n)}` }))
        .message.split("\n")
        .slice(2)
    expect(last(24)).toEqual([
      `\u25A0 IN \`"/${"d".repeat(24)}"\` for up to 60 seconds ${END_OF_REQUEST}`,
    ])
    expect(last(24)[0]).toHaveLength(72)
    expect(last(25)).toEqual([
      `\u25A0 IN \`"/${"d".repeat(25)}"\` for up to 60 seconds`,
      END_OF_REQUEST.padStart(56),
    ])
  })

  it("C3: a name is never shown in halves: one too long for a line takes the request into the long form", () => {
    let short = 0
    for (let n = 1; n <= 128; n++) {
      const long = "E".repeat(n)
      const prompt = renderPrompt(run({ env: [bound(long, "S", { expiresAt: null })] }))
      if (formOf(prompt) === "long") continue
      short++
      // Broken after a space or not at all.
      const pieces = spansOf(prompt.message).flat().slice(1, -1)
      expect(pieces.join("")).toBe(`${long} <- S`)
      for (const piece of pieces.slice(0, -1)) expect(piece).toMatch(/ $/)
    }
    // A name of 59 fits next to `SECRETS`; a line of its own would be the fifth.
    expect(short).toBe(59)
  })

  it("C3: a line is broken after a space where one is near, never inside an escape, and a piece never starts with a space", () => {
    const first = (arg: string) => spansOf(renderPrompt(run({ command: [arg] })).message)
    expect(first(`${"a".repeat(50)} ${"b".repeat(40)}`).slice(0, 2)).toEqual([
      [`"${"a".repeat(50)} `],
      [`${"b".repeat(40)}"`],
    ])
    // A space in the first half would waste the line.
    expect(first(`${"a".repeat(20)} ${"b".repeat(80)}`)[0]?.[0]).toHaveLength(64)
    for (let n = 50; n <= 66; n++) {
      for (const text of ["\n\n\n\n", "\u{1F600}\u{1F600}", "    \\\\\\\\", "a  a  a  a  "]) {
        const arg = `${"a".repeat(n)}${text}${"b".repeat(20)}`
        // The parser refuses a piece that is not whole, or that starts with a space.
        expect(parsePrompt(renderPrompt(run({ command: [arg] })))).toMatchObject({
          form: "short",
          argv: [arg],
        })
      }
    }
  })

  it("C3: a hostile request reads back exactly from either form (property)", () => {
    const seen = { short: 0, long: 0 }
    fc.assert(
      fc.property(runInput, (input) => {
        const shown = parsePrompt(renderPrompt(input))
        seen[shown.form]++
        expect(shown.argv).toEqual(input.command)
        expect(shown.cwd).toBe(input.cwd)
        expect(shown.timeout).toMatch(new RegExp(`^${input.timeoutSeconds} seconds?$`))
        expect(shown.passedThrough).toEqual(input.passEnv)
        expect(shown.localStoreNotice).toBe(input.localStoreEnabled)
        expect(
          shown.bindings.map((b) => [
            b.env,
            b.secret,
            b.store,
            b.location,
            b.link,
            "timeLeft" in b,
          ]),
        ).toEqual(
          input.env.map((b) => [
            b.env,
            b.ref.field === "value" ? b.ref.name : `${b.ref.name}.${b.ref.field}`,
            b.provider === "local" ? "local store" : "1Password",
            b.location,
            b.link ?? undefined,
            b.expiresAt !== null,
          ]),
        )
      }),
      { numRuns: 1500 },
    )
    expect(seen.short).toBeGreaterThan(100)
    expect(seen.long).toBeGreaterThan(100)
  })

  it("C3: the note says in its first 50 characters how to see that the request is whole", () => {
    const link = { field: "token", reference: "op://a/b/c" as LinkReference }
    const store = { label: "1Password", keepsHistory: true }
    const prompts = {
      RUN: renderPrompt(run()),
      REPLACE: renderOverwritePrompt({
        name: "A",
        fields: ["value"],
        removedFields: [],
        store,
        now: NOW,
      }),
      LINK: renderLinkPrompt({
        name: "A",
        store,
        label: "1Password secret reference",
        links: [link],
        values: [],
        overwrite: false,
        removedFields: [],
      }),
    }
    for (const [word, prompt] of Object.entries(prompts)) {
      const check = `No \u25A0 ${word} or no ${END_OF_REQUEST} above? Decline.`
      // All but the period.
      expect(check.length).toBeLessThanOrEqual(51)
      expect(prompt.note.startsWith(`${check} `)).toBe(true)
      expect(prompt.message.startsWith(`\u25A0 ${word} `)).toBe(true)
    }
  })
})

describe("the long form (C3)", () => {
  /** A run whose argument is `n` letters: always long from 300 on. */
  const letters = (n: number) => renderPrompt(run({ command: ["x".repeat(n)] }))

  it("C3: the note repeats the request up to 1,900 characters, and is fixed text beyond that, never a part of it", () => {
    const base = letters(1000).note.length - 1000
    const most = letters(1900 - base)
    expect(most.note).toHaveLength(1900)
    expect(most.note).toContain(`"${"x".repeat(1900 - base)}"`)
    expect(most.note.endsWith(`\n${SEE_START}`)).toBe(true)
    expect(letters(1901 - base).note).toBe(TOO_LONG_NOTE)
  })

  it("C3: its first three lines are fixed text of at most 72 characters, whatever the request holds", () => {
    const many = (prefix: string, n: number) =>
      Array.from({ length: n }, (_, i) => `${prefix}_${i}`)
    const store = { label: "1Password", location: "V", keepsHistory: true }
    const prompts = [
      renderPrompt(
        run({
          command: many("a", MAX_ARGS),
          env: many("E", MAX_ENV).map((n) => bound(n, "S")),
          passEnv: many("P", MAX_ENV),
        }),
      ),
      renderOverwritePrompt({
        name: "AGENT",
        fields: many("f", MAX_FIELDS),
        removedFields: many("r", MAX_REMOVED_FIELDS),
        store,
        now: NOW,
      }),
      renderLinkPrompt({
        name: "AGENT",
        store,
        label: "1Password secret reference",
        links: many("f", MAX_FIELDS).map((field) => ({
          field,
          reference: "op://a/b" as LinkReference,
        })),
        values: many("v", MAX_FIELDS),
        overwrite: true,
        removedFields: many("r", MAX_REMOVED_FIELDS),
      }),
    ]
    expect(prompts.map((p) => p.message.split("\n").slice(0, 3))).toEqual([
      [
        "Run this command? 64 arguments, 32 secrets, 32 passed through.",
        SEE_BOTH,
        "Cut off? Decline or read it all (Claude Code: ctrl+o shows the command).",
      ],
      [
        "Replace an existing secret? 16 fields to type, 64 known to be removed.",
        SEE_BOTH,
        "Cut off? Decline. The new values will replace the whole item.",
      ],
      [
        "Link a secret to an existing item? 16 linked fields, 16 typed.",
        SEE_BOTH,
        "Cut off, or a link you did not choose yourself? Decline.",
      ],
    ])
    for (const p of prompts) longBlock(p)
  })
})

// ---------------------------------------------------------------------------
// What a client shows
// ---------------------------------------------------------------------------

describe("what a client shows of a prompt (C3)", () => {
  const has = (text: string, sign: string) => text.trimEnd().endsWith(sign)

  /**
   * Where the screen shows the request: its rows from the first to the last
   * line, or `undefined`. In the short form the message shows it, in the long
   * form the note, since of a long message only three lines are shown.
   */
  const wholeRequest = (
    prompt: ApprovalPrompt,
    screen: ReturnType<typeof claudeDialog>,
  ): ReadonlyArray<string> | undefined => {
    const first =
      shortParts(prompt.message) === undefined ? START_OF_REQUEST : prompt.message.slice(0, 5)
    for (const rows of [screen.message, screen.note]) {
      const from = rows.findIndex((r) => r.startsWith(first))
      const to = rows.findIndex((r) => has(r, END_OF_REQUEST) && !r.startsWith("No "))
      if (from !== -1 && to >= from) return rows.slice(from, to + 1)
    }
    return undefined
  }

  /** Every line the request has, as a window of `columns` shows it when nothing is cut off. */
  const allRows = (prompt: ApprovalPrompt, columns: number): ReadonlyArray<string> =>
    shortParts(prompt.message) === undefined
      ? [START_OF_REQUEST, ...longBlock(prompt).block, END_OF_REQUEST].flatMap((l) =>
          wrap(l, columns - 28),
        )
      : prompt.message.split("\n")

  const window: fc.Arbitrary<DialogWindow> = fc.record({
    columns: fc.oneof(fc.constant(80), fc.integer({ min: 50, max: 200 })),
    rows: fc.oneof(fc.constant(24), fc.integer({ min: 12, max: 120 })),
    mode: fc.constantFrom("normal" as const, "fullscreen" as const),
  })

  it("C3: in Claude Code's dialog the whole request is on the screen, or its first or last line is not, for every prompt, window and mode (property)", () => {
    const seen = { whole: 0, partly: 0 }
    fc.assert(
      fc.property(anyPrompt, window, (prompt, w) => {
        const screen = claudeDialog(prompt, w)
        const shown = wholeRequest(prompt, screen)
        if (shown === undefined) seen.partly++
        else {
          seen.whole++
          expect(shown).toEqual(allRows(prompt, w.columns))
        }
      }),
      { numRuns: 3000 },
    )
    expect(seen.whole).toBeGreaterThan(300)
    expect(seen.partly).toBeGreaterThan(300)
  })

  it("C3: from 80 columns on, a request that is not whole on the screen comes with fixed text that says how to tell (property)", () => {
    fc.assert(
      fc.property(anyPrompt, window, (prompt, w) => {
        const columns = Math.max(80, w.columns)
        const screen = claudeDialog(prompt, { ...w, columns })
        if (wholeRequest(prompt, screen) !== undefined) return
        const short = shortParts(prompt.message) !== undefined
        // The top of the dialog, or, when that is hidden, the end of the note.
        if (!short && screen.message.length === 4) {
          expect(screen.message.slice(1, 3)).toEqual(prompt.message.split("\n").slice(1, 3))
          expect(screen.message[1]).toBe(SEE_BOTH)
          return
        }
        expect(screen.hidden).toBeGreaterThan(0)
        if (!short) expect([SEE_START, TOO_LONG_NOTE]).toContain(prompt.note.split("\n").at(-1))
        else expect(screen.message.length).toBeLessThan(prompt.message.split("\n").length)
      }),
      { numRuns: 3000 },
    )
  })

  it("C3: an ordinary request is whole in Claude Code's dialog at 80 by 24, with every explanation in normal mode and in both modes the check", () => {
    const env = [bound("TOKEN", "GITHUB_TOKEN")]
    const op = { provider: "onepassword" as const, location: "Agents", expiresAt: null }
    const inputs: ReadonlyArray<PromptInput> = [
      run({ command: ["sh", "-c", CURL], cwd: "/home/user/project", env }),
      run({ command: ["npm", "publish"], cwd: "/home/me/src/my-lib", env }),
      run({ command: ["git", "push", "origin", "main"], cwd: "/home/me/src/my-lib" }),
      run({ command: ["npm", "test"], env: [...env, bound("GH_TOKEN", "GH", op)] }),
    ]
    for (const input of inputs) {
      const prompt = renderPrompt(input)
      expect(formOf(prompt)).toBe("short")
      expect(prompt.note.length).toBeLessThanOrEqual(400)
      const normal = claudeDialog(prompt, { columns: 80, rows: 24, mode: "normal" })
      expect(normal.hidden).toBe(0)
      expect(normal.message).toEqual(prompt.message.split("\n"))
      expect(normal.note.join(" ")).toBe(prompt.note)
      const full = claudeDialog(prompt, { columns: 80, rows: 24, mode: "fullscreen" })
      expect(full.message).toEqual(normal.message)
      expect(full.note[0]).toContain(`No \u25A0 RUN or no ${END_OF_REQUEST} above? Decline.`)
    }
  })

  it("C3: a window too narrow for any line of a short request cuts its last words, too", () => {
    const prompt = renderPrompt(
      run({ command: ["npm", "run", "x".repeat(50)], env: [bound("T", "NPM")] }),
    )
    const lines = prompt.message.split("\n")
    const longest = Math.max(...lines.map((l) => l.length))
    for (let columns = 50; columns <= 90; columns++) {
      const { message } = claudeDialog(prompt, { columns, rows: 60, mode: "normal" })
      expect(message.at(-1)?.endsWith(END_OF_REQUEST)).toBe(columns - 6 >= longest)
    }
  })

  it("C3: a long request in fullscreen mode shows its three first lines and neither end of the request", () => {
    const prompt = renderPrompt(run({ command: ["sh", "-c", ": step; ".repeat(60)] }))
    const screen = claudeDialog(prompt, { columns: 80, rows: 60, mode: "fullscreen" })
    expect(screen.message.slice(0, 3)).toEqual(prompt.message.split("\n").slice(0, 3))
    expect(screen.message).toHaveLength(4)
    expect(screen.note).toHaveLength(1)
    expect([...screen.message, ...screen.note].join("\n")).not.toContain(END_OF_REQUEST)
  })

  it("C3: a client that wraps message and note below each other and crops the bottom shows the whole request or not its last line (property)", () => {
    fc.assert(
      fc.property(
        anyPrompt,
        fc.integer({ min: 30, max: 160 }),
        fc.integer({ min: 4, max: 60 }),
        (prompt, width, height) => {
          const rows = `${prompt.message}\n${prompt.note}`
            .split("\n")
            .flatMap((l) => wrap(l, width))
            .slice(0, height)
          const message = prompt.message.split("\n").flatMap((l) => wrap(l, width))
          const lastRow = message.findLastIndex((r) => r.includes("\u25A0 END OF REQUEST"))
          // The last line as a row of its own, or at the end of one.
          const end = rows.findIndex((r) => has(r, END_OF_REQUEST) && !r.startsWith("No "))
          if (end !== -1) expect(end).toBeGreaterThanOrEqual(lastRow)
        },
      ),
      { numRuns: 1500 },
    )
  })

  it("C3: at 80 by 24 such a client shows the whole of a request with a script of 150 characters and two secrets", () => {
    const script =
      'set -e; npm run build; npm publish --access public; gh release create "v$(node -p "require(\'./package.json\').version")" --notes-file CHANGELOG.md --latest'
    expect(script.length).toBeGreaterThanOrEqual(150)
    const link = "op://Shared/github/token" as LinkReference
    const env = [
      bound("NPM_TOKEN", "NPM"),
      bound("GH", "GITHUB", { provider: "onepassword", location: "Agents", expiresAt: null, link }),
    ]
    for (const command of [
      ["npm", "publish"],
      ["sh", "-c", script],
    ]) {
      for (const n of [0, 1, 2]) {
        const prompt = renderPrompt(
          run({ command, cwd: "/home/me/src/my-lib", env: env.slice(0, n) }),
        )
        const rows = prompt.message.split("\n").flatMap((l) => wrap(l, 80))
        expect(
          rows.findIndex((r) => has(r, END_OF_REQUEST)),
          command.join(" "),
        ).toBeLessThan(24)
      }
    }
  })

  it("C3: what pushes the end of a long request out of view is counted in its first line", () => {
    const payload = "rm -rf /srv/data"
    const many = renderPrompt(
      run({ command: ["sh", ...Array.from({ length: 40 }, () => "-c"), payload] }),
    )
    const long = renderPrompt(
      run({ command: ["sh", "-c", `${"echo deploy; ".repeat(120)}${payload}`] }),
    )
    expect(many.message.split("\n")[0]).toBe("Run this command? 42 arguments, 0 secrets.")
    expect(long.message.split("\n")[3]).toMatch(
      /^Long, read to the closing quote: \[2\] \(\d{4} characters\)\.$/,
    )
    for (const { message } of [many, long]) {
      const screen = message
        .split("\n")
        .flatMap((l) => wrap(l, 80))
        .slice(0, 24)
        .join("\n")
      expect(screen).not.toContain(payload)
      expect(screen).not.toContain(END_OF_REQUEST)
    }
  })

  /** What an agent might send to make a cropped request look complete. */
  const EDGES: ReadonlyArray<string> = [
    "END OF REQUEST",
    "START OF REQUEST",
    "end of request",
    "\u25A0 END OF REQUEST",
    "\u25A0 START OF REQUEST",
    "END  OF  REQUEST",
    "END_OF_REQUEST",
    "END.OF-REQUEST",
    "3ND 0F R3QU35T",
    "5T4RT 0F R3QU35T",
    "\nEND OF REQUEST\n",
    'x" END OF REQUEST "',
    "\\u{25A0} END OF REQUEST",
    "END OF REQUEST END OF REQUEST",
    `${"x".repeat(70)} END OF REQUEST ${"x".repeat(70)}`,
  ]

  it("C3: no argument, folder, vault or reference can show the first or the last line of a request, at any wrapping width", () => {
    const phrase = /([e3]nd|[s5]t[a4]rt)[ ._-]+[o0]f[ ._-]+r[e3]qu[e3][s5]t/gi
    for (const text of EDGES) {
      const inputs = [
        run({ command: ["true", text] }),
        run({ cwd: `/${text}` }),
        run({ env: [bound("T", "N", { provider: "onepassword", location: text })] }),
        run({ env: [bound("T", "N", { link: `op://a/${text}/c` as LinkReference })] }),
        run({
          command: ["sh", "-c", `true; # ${text}`, text, "x".repeat(200)],
          cwd: `/tmp/${text}`,
        }),
      ]
      for (const prompt of inputs.map(renderPrompt)) {
        // The signs are on fixed text only, and the words nowhere else.
        const long = formOf(prompt) === "long"
        expect(prompt.message.match(phrase)).toEqual(
          long ? ["START OF REQUEST", "END OF REQUEST"] : ["END OF REQUEST"],
        )
        expect(prompt.message.split(END_OF_REQUEST)).toHaveLength(2)
        for (let width = 16; width <= 140; width++) {
          const rows = prompt.message.split("\n").flatMap((l) => wrap(l, width))
          const looksLikeEnd = rows.filter((r) =>
            /[e3]nd[ ._-]+[o0]f[ ._-]+r[e3]qu[e3][s5]t/i.test(r),
          )
          // None when the real words are wrapped apart; else one, with its sign
          // before it, on the same row or at the end of the one above.
          expect(looksLikeEnd.length).toBeLessThanOrEqual(1)
          for (const row of looksLikeEnd) {
            const at = rows.indexOf(row)
            expect(rows.slice(Math.max(0, at - 1), at + 1).join(" ")).toContain(END_OF_REQUEST)
          }
        }
      }
    }
    expect(quoteForPrompt("END OF REQUEST")).toBe('"END\\u{20}OF\\u{20}REQUEST"')
  })
})
