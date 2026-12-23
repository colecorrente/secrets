/**
 * L1: the link approval. A valid intake submit that carries a link stores
 * nothing until the user accepts this prompt (form-mode elicitation, the
 * same one-boolean schema as the run and overwrite approvals, I8).
 *
 * Same construction as the other prompts (`prompt.ts`): the title, how much
 * follows, the request in a code fence whose every item starts with the
 * U+25B8 marker and which ends in `END_OF_REQUEST`, then fixed text, with
 * nothing the agent or the token holder chose outside the fence. The secret's
 * name and field names are validated identifiers (P2). Each reference was
 * parsed by the provider's strict grammar (L3), but it is hostile display
 * input all the same (it is what the token holder typed), so it is shown
 * through `quoteForPrompt`, exactly like a command argument. A reference is
 * shown here and in the run prompt only, never in a tool result or a log.
 *
 * The prompt says who could have submitted it (whoever holds the form's
 * link), what is stored where (the store the user chose, by its fixed label,
 * and 1Password's vault quoted like an argument), and what approving means
 * for every later run: each approved command receives the linked item's
 * current value.
 */
import type { LinkReference } from "../domain/reference.ts"
import { LINK_APPROVAL } from "./kinds.ts"
import { item, longTextNotice, plural, quoteForPrompt, requestBlock, sizeLine } from "./prompt.ts"

export { LINK_APPROVAL } from "./kinds.ts"

/** The first line: tells this prompt apart from the run and overwrite prompts. */
export const LINK_PROMPT_TITLE = "Link a secret to an existing item?"

export interface LinkPromptInput {
  /** Validated (P2). */
  readonly name: string
  /**
   * Where the secret, and so the link, is stored: the store's fixed label
   * (`PROVIDER_LABELS`) and its location (1Password's vault, from
   * configuration; quoted).
   */
  readonly store: { readonly label: string; readonly location?: string | undefined }
  /** The provider syntax's fixed label, e.g. "1Password secret reference". */
  readonly label: string
  /** Each linked field (validated name) and its parsed reference (L3). */
  readonly links: ReadonlyArray<{ readonly field: string; readonly reference: LinkReference }>
  /** The fields stored as the values the user typed (validated names). */
  readonly values: ReadonlyArray<string>
  /** I6: whether the store replaces an existing secret (approved earlier). */
  readonly overwrite: boolean
  /** I6: the fields the overwrite is known to remove (validated names). */
  readonly removedFields: ReadonlyArray<string>
}

/** How to read a quoted reference. */
const quotingLegend = (label: string) =>
  `Each reference is a ${label}, in double quotes; \\" is a quote, \\\\ a backslash, and ` +
  "\\u{...} any character outside printable ASCII."

const replaces = (input: LinkPromptInput): ReadonlyArray<string> =>
  input.overwrite
    ? [
        `REPLACES THE EXISTING SECRET (yes; ${input.removedFields.length} known fields removed, maybe more)`,
        item(`yes: ${input.name}`),
        ...input.removedFields.map((f) => item(`removed: ${f}`)),
      ]
    : ["REPLACES THE EXISTING SECRET", item("no")]

/** L1: render the link approval. Pure; the input holds names and parsed references only. */
export const renderLinkPrompt = (input: LinkPromptInput): string =>
  [
    LINK_PROMPT_TITLE,
    sizeLine(
      plural(input.links.length, "linked field", "linked fields"),
      `${input.values.length} typed`,
    ),
    ...longTextNotice(
      input.links.map((l, i) => ({
        name: `reference ${i + 1}`,
        quoted: quoteForPrompt(l.reference),
      })),
    ),
    "",
    ...requestBlock([
      "SECRET",
      item(input.name),
      "STORE (where the secret and its links are stored)",
      item(
        input.store.location === undefined
          ? input.store.label
          : `${input.store.label} ${quoteForPrompt(input.store.location)}`,
      ),
      `LINKED FIELDS (${input.links.length}; field -> the item it reads)`,
      ...input.links.map((l) => item(`${l.field} -> ${quoteForPrompt(l.reference)}`)),
      `FIELDS STORED AS TYPED (${input.values.length})`,
      ...(input.values.length === 0 ? [item("none")] : input.values.map(item)),
      ...replaces(input),
    ]),
    "",
    "The form for this secret was submitted with fields linked to existing items in " +
      `${input.store.label} instead of typed values. Whoever had the form's link could submit it: ` +
      "if you did not choose these links yourself, decline. Nothing is stored unless you approve.",
    "If you approve, every command you approve with this secret receives the linked item's " +
      "current value, whatever that item holds when the command runs. Approve only if each " +
      "reference names exactly the item you meant.",
    quotingLegend(input.label),
    `To link, tick "${LINK_APPROVAL.title}" and accept. Decline or cancel to store nothing.`,
  ].join("\n")
