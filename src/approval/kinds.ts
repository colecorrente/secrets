/**
 * The approval forms (I8): one checkbox, `approve`, labelled by what it
 * approves. All fixed text. Clients show the `title` as the checkbox's label
 * (never the field's name), so a prompt's last line names the box by it.
 */

/** The form field the user must set to `true` to approve. */
export const APPROVE_FIELD = "approve"

/**
 * What the single `approve` checkbox says. Fixed text chosen by the caller
 * (never agent text): the prompt itself carries the request.
 */
export interface ApprovalKind {
  readonly title: string
  readonly description: string
}

/** `run` (C1): the default. */
export const RUN_APPROVAL: ApprovalKind = {
  title: "Run this command",
  description: "Set to true, then accept, to run the command exactly as shown.",
}

/** `secret_request` on an existing secret (I6). */
export const OVERWRITE_APPROVAL: ApprovalKind = {
  title: "Replace this secret",
  description:
    "Set to true, then accept, to let the form that opens next replace the secret named above.",
}

/** A submit that links a field to an existing item (L1). */
export const LINK_APPROVAL: ApprovalKind = {
  title: "Link to these items",
  description: "Set to true, then accept, to make the secret named above read the items listed.",
}
