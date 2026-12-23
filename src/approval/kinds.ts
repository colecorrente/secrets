/**
 * The approval forms (I8): one checkbox, `approve`, labelled by what it
 * approves. Clients show the `title` as the checkbox's label (never the
 * field's name), so a prompt's last sentence names the box by it. The
 * checkbox's description is the prompt's note (`layout.ts`).
 */

/** The form field the user must set to `true` to approve. */
export const APPROVE_FIELD = "approve"

/**
 * The label of the single `approve` checkbox. Fixed text chosen by the caller
 * (never agent text).
 */
export interface ApprovalKind {
  readonly title: string
}

/** `run` (C1): the default. */
export const RUN_APPROVAL: ApprovalKind = { title: "Run this command" }

/** `secret_request` on an existing secret (I6). */
export const OVERWRITE_APPROVAL: ApprovalKind = { title: "Replace this secret" }

/** A submit that links a field to an existing item (L1). */
export const LINK_APPROVAL: ApprovalKind = { title: "Link to these items" }
