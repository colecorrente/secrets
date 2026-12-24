/**
 * L1: the link approval. A valid intake submit that carries a link stores
 * nothing until the user accepts this prompt (form-mode elicitation, the
 * same one-boolean schema as the run and overwrite approvals, I8).
 *
 * Laid out like the other prompts (`layout.ts`), with nothing the agent or
 * the token holder chose outside a code span or the fence. The secret's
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
 * current value. That a link the user did not choose is to be declined is
 * part of the short form's message, since a client may not show the note.
 */
import type { LinkReference } from "../domain/reference.ts"
import { LINK_APPROVAL } from "./kinds.ts"
import { type ApprovalPrompt, code, layOut, plural } from "./layout.ts"
import { quoteForPrompt, removedShort } from "./prompt.ts"

export { LINK_APPROVAL } from "./kinds.ts"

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

/** L1: render the link approval. Pure; the input holds names and parsed references only. */
export const renderLinkPrompt = (input: LinkPromptInput): ApprovalPrompt => {
  const { name, store, links, values, overwrite, removedFields } = input
  const vault = store.location === undefined ? undefined : quoteForPrompt(store.location)
  const references = links.map((l) => quoteForPrompt(l.reference))
  const one = links.length === 1
  const notChosen = `you did not choose ${one ? "this link" : "these links"} yourself`
  return layOut({
    title:
      `Link a secret to an existing item? ${plural(links.length, "linked field", "linked fields")}, ` +
      `${values.length} typed.`,
    cutOff: "Cut off, or a link you did not choose? Decline.",
    warning: `DECLINE if ${notChosen}`,
    parts: [
      {
        heading: "SECRET",
        items: [name],
        short: [
          [
            overwrite ? "LINK and replace" : "LINK new secret",
            code(name),
            "in",
            store.label,
            ...(vault === undefined ? [] : [code(vault)]),
          ],
          ...links.map(
            (l, i) => ["field", code(l.field), "to", code(references[i] as string)] as const,
          ),
        ],
      },
      {
        heading: "STORE (where the secret and its links are stored)",
        items: [vault === undefined ? store.label : `${store.label} ${vault}`],
        short: [],
      },
      {
        heading: `LINKED FIELDS (${links.length}; field -> the item it reads)`,
        items: links.map((l, i) => `${l.field} -> ${references[i]}`),
        short: [],
      },
      {
        heading: `FIELDS STORED AS TYPED (${values.length})`,
        // Not "none": a field can have that name, but none with a space.
        items: values.length === 0 ? ["no field"] : values,
        short: [values.length === 0 ? ["TYPED no field"] : ["TYPED", code(values.join(", "))]],
      },
      overwrite
        ? {
            heading: `REPLACES THE EXISTING SECRET (yes; ${removedFields.length} known fields removed, maybe more)`,
            items: [`yes: ${name}`, ...removedFields.map((f) => `removed: ${f}`)],
            short: [removedShort(removedFields)],
          }
        : { heading: "REPLACES THE EXISTING SECRET", items: ["no"], short: [] },
    ],
    quoted: references.map((text, i) => ({ name: `reference ${i + 1}`, text })),
    explanations: [
      `If ${notChosen}, decline: whoever had the form's link could submit ${one ? "it" : "them"}.`,
      "Every command you approve with this secret receives " +
        (one
          ? "the linked item's current value, whatever that is by then."
          : "the linked items' current values, whatever those are by then."),
      `Check that each ${input.label} names exactly the item you meant.`,
      "Nothing is stored unless you approve.",
    ],
    decision: `To link, tick "${LINK_APPROVAL.title}" and accept.`,
  })
}
