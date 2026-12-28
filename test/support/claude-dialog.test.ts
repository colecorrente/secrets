/** The emulated approval dialog cuts texts off by the rules measured with Claude Code 2.1.357. */
import { describe, expect, it } from "vitest"
import { claudeDialog, claudeLinkDialog, type DialogWindow } from "./claude-dialog.ts"

const normal: DialogWindow = { columns: 80, rows: 100, mode: "normal" }
const lines = (n: number) => Array.from({ length: n }, (_, i) => `line ${i + 1}`)
const messageOf = (message: string, window = normal) =>
  claudeDialog({ message, note: "" }, window).message
const noteOf = (note: string, window = normal) =>
  claudeDialog({ message: "a\nb", note }, window).note

describe("claudeDialog", () => {
  it("shows a message of 4 lines, and of 5 the first 3 and a count, in both modes", () => {
    for (const mode of ["normal", "fullscreen"] as const) {
      const window = { ...normal, mode }
      expect(messageOf(lines(4).join("\n"), window)).toEqual(lines(4))
      expect(messageOf(lines(5).join("\n"), window)).toEqual([
        ...lines(3),
        "\u2026 (+2 more lines)",
      ])
    }
  })

  it("cuts a message's line at the right edge: 74 characters fit in 80 columns, 75 do not", () => {
    expect(messageOf(`${"x".repeat(74)}\n${"x".repeat(75)}`)).toEqual([
      "x".repeat(74),
      `${"x".repeat(73)}\u2026`,
    ])
  })

  it("shows a link's message by the same rules, and one without a newline as one line that is cut", () => {
    expect(claudeLinkDialog(lines(4).join("\n"), 80)).toEqual(lines(4))
    expect(claudeLinkDialog(lines(6).join("\n"), 80)).toEqual([
      ...lines(3),
      "\u2026 (+3 more lines)",
    ])
    expect(claudeLinkDialog("x".repeat(200), 80)).toEqual([`${"x".repeat(73)}\u2026`])
  })

  it("wraps the note in normal mode, up to 2,000 characters, and shows one row of it in fullscreen", () => {
    const words = "word ".repeat(400).trimEnd()
    expect(noteOf(words).join(" ")).toBe(words)
    for (const row of noteOf(words)) expect(row.length).toBeLessThanOrEqual(52)
    expect(noteOf("x".repeat(2000)).join("")).toBe("x".repeat(2000))
    expect(noteOf("x".repeat(2001)).join("")).toBe(`${"x".repeat(2000)}\u2026`)
    const [row, ...more] = noteOf(`a\n${words}`, { ...normal, mode: "fullscreen" })
    expect(more).toEqual([])
    expect(row).toHaveLength(52)
    expect(row).toMatch(/^a\u240Aword .*\u2026$/)
  })

  it("has 9 rows of its own: 4 rows of message and 8 of note fit in 21, and a window of 20 hides one", () => {
    const prompt = { message: lines(4).join("\n"), note: lines(8).join("\n") }
    expect(claudeDialog(prompt, { ...normal, rows: 21 }).hidden).toBe(0)
    expect(claudeDialog(prompt, { ...normal, rows: 20 }).hidden).toBe(1)
  })

  it("hides the top of a dialog taller than the window, never its end", () => {
    const prompt = { message: lines(3).join("\n"), note: lines(20).join("\n") }
    const tall = claudeDialog(prompt, normal)
    expect(tall).toEqual({ message: lines(3), note: lines(20), hidden: 0 })
    const low = claudeDialog(prompt, { ...normal, rows: 24 })
    expect(low.hidden).toBeGreaterThan(0)
    expect(low.message).toEqual([])
    expect(low.note).toEqual(lines(20).slice(-low.note.length))
    expect(low.note.length).toBeGreaterThan(0)
  })
})
