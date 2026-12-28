/**
 * What the approval dialog of Claude Code shows of a prompt (C3): an
 * emulation of the rules measured with Claude Code 2.1.357 in a virtual
 * terminal (docs/design.md, 4.2). It is not Claude Code: measure again when
 * its dialog changes.
 *
 * Measured, the same at every window height and in both display modes unless
 * said otherwise:
 *
 * - The message is split at its newlines. Up to 4 lines are all shown; of more,
 *   the first 3 and `... (+N more lines)`. Each line is cut at the right edge,
 *   not wrapped: 74 characters fit in 80 columns.
 * - The checkbox's description is cut after 2,000 characters. Normal mode
 *   wraps it, about 52 columns wide in 80. Fullscreen shows one row of it, cut
 *   at the edge, a newline as an odd character.
 * - The dialog has 9 rows of its own (title, blank lines, the box, buttons,
 *   key hints): 4 rows of message and 8 of note need 21, and a window of 20
 *   hides one.
 * - Normal mode: of a dialog taller than the window the top is hidden, with
 *   `N more lines` near the bottom. No key scrolls it, nor anything else here.
 *
 * Assumed: other widths keep the same distances to the edge, and how the 9
 * rows are spread (`OWN_ROWS`).
 */

export interface DialogWindow {
  readonly columns: number
  readonly rows: number
  readonly mode: "normal" | "fullscreen"
}

/** The rows on the screen: the message's, and the note's. */
export interface Screen {
  readonly message: ReadonlyArray<string>
  readonly note: ReadonlyArray<string>
  /** How many rows are hidden at the top. */
  readonly hidden: number
}

/** The dialog's own rows: above the message, between it and the note, below the note. */
const OWN_ROWS = { above: 2, between: 2, below: 5 }

const CUT = "\u2026"

const clip = (line: string, width: number): string =>
  line.length <= width ? line : line.slice(0, width - 1) + CUT

/** Wrapped at spaces; a word longer than a row is broken where the row ends. */
export const wrap = (line: string, width: number): ReadonlyArray<string> => {
  const rows: Array<string> = []
  let rest = line
  while (rest.length > width) {
    const space = rest.lastIndexOf(" ", width)
    const at = space > 0 && rest.slice(0, space).trim() !== "" ? space : width
    rows.push(rest.slice(0, at))
    rest = rest.slice(at).replace(/^ /, "")
  }
  return [...rows, rest]
}

const messageRows = (message: string, columns: number): ReadonlyArray<string> => {
  const lines = message.split("\n")
  // Wrapped and cut at 3 rows, by another rule: no prompt may rely on it.
  if (lines.length === 1) throw new Error("a message without a newline is not emulated")
  const shown = lines.length <= 4 ? lines : lines.slice(0, 3)
  return [
    ...shown.map((l) => clip(l, columns - 6)),
    ...(lines.length <= 4 ? [] : [`${CUT} (+${lines.length - 3} more lines)`]),
  ]
}

const noteRows = (note: string, { columns, mode }: DialogWindow): ReadonlyArray<string> => {
  const width = columns - 28
  const text = note.length <= 2000 ? note : note.slice(0, 2000) + CUT
  return mode === "fullscreen"
    ? [clip(text.replaceAll("\n", "\u240A"), width)]
    : text.split("\n").flatMap((l) => wrap(l, width))
}

/**
 * The rows of a link's message (URL elicitation), in both display modes:
 * measured with the same version, by the same rules, but a message without a
 * newline is one line, cut like any other. The dialog shows the link itself
 * below, whole.
 */
export const claudeLinkDialog = (message: string, columns: number): ReadonlyArray<string> =>
  message.includes("\n") ? messageRows(message, columns) : [clip(message, columns - 6)]

/** What `window` shows of a prompt with this message and note. */
export const claudeDialog = (
  prompt: { readonly message: string; readonly note: string },
  window: DialogWindow,
): Screen => {
  const message = messageRows(prompt.message, window.columns)
  const note = noteRows(prompt.note, window)
  const total = OWN_ROWS.above + message.length + OWN_ROWS.between + note.length + OWN_ROWS.below
  const hidden = Math.max(0, total - window.rows)
  const above = Math.max(0, hidden - OWN_ROWS.above)
  return {
    message: message.slice(above),
    note: note.slice(Math.max(0, above - message.length - OWN_ROWS.between)),
    hidden,
  }
}
