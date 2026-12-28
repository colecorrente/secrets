/**
 * Everything the intake tools say: the model-visible texts of
 * `secret_request` and `secret_submit`, the result builders, and the message
 * of the URL elicitation the user sees (I2, I5, P2).
 *
 * Every text is fixed wording plus validated names (secret, fields, vault),
 * fixed store labels (`PROVIDER_LABELS`) and times the server computed;
 * none quotes an argument, a value, a token, a link's reference (L3) or the
 * storage choice a submit carried (I11). Every text says nothing was
 * stored where that holds, and the pending and refusal texts tell the model
 * never to ask for a value in chat. Only `_meta` may carry the session token
 * (I5): `content` and `structuredContent` never do.
 */
import { McpSchema } from "effect/ai"
import { NOT_ASKED_TEXT, type NotApprovedReason } from "../../approval/Approval.ts"
import { LINE_COLUMNS } from "../../approval/layout.ts"
import { MAX_OPEN_QUESTIONS, MAX_PENDING_INTAKES } from "../../domain/limits.ts"
import { DEFAULT_FIELD } from "../../domain/names.ts"
import { PROVIDER_LABELS, type ProviderId } from "../../domain/storage.ts"
import type { IntakeOutcome, StoredIn, SubmitResult } from "../../intake/IntakeSessions.ts"
import type { SecretSubmitResult } from "../../ui/index.ts"
import { adviceAfterNo, BY_WHOM, NOTHING_STORED, TELL_THE_USER } from "../errors.ts"
import type { RequestArgs } from "./args.ts"

// ---------------------------------------------------------------------------
// Result builders
// ---------------------------------------------------------------------------

export const REQUEST_STATUSES = [
  "stored",
  "pending",
  "declined",
  "cancelled",
  "expired",
  "exists",
  "failed",
  "unconfirmed",
] as const

export type RequestStatus = (typeof REQUEST_STATUSES)[number]

export const textResult = (
  text: string,
  isError: boolean,
  extra: Partial<McpSchema.CallToolResult> = {},
) => new McpSchema.CallToolResult({ content: [{ type: "text", text }], isError, ...extra })

/** A tool error (`isError: true`) with fixed text. */
export const errorResult = (text: string) => textResult(text, true)

/** I2, I11: where a secret was stored, as a result carries it: the store and, if it expires, until when. */
const storedFields = (where: StoredIn) => ({
  provider: where.provider,
  ...(where.storedUntil === undefined
    ? {}
    : { storedUntil: new Date(where.storedUntil).toISOString() }),
})

/**
 * A non-error `secret_request` result: the status, the text, the name and
 * field names, the form's expiry, and for `stored` the store and `storedUntil`
 * (I2, I11). The text is in both parts: clients give the model either `content`
 * or, when there is one, only `structuredContent`, and what to do next is
 * nowhere else.
 */
export const statusResult = (
  args: RequestArgs,
  status: RequestStatus,
  text: string,
  extra: {
    readonly expiresAt?: number
    readonly stored?: StoredIn
    readonly _meta?: Record<string, unknown>
  } = {},
) =>
  textResult(text, false, {
    structuredContent: {
      status,
      message: text,
      name: args.name,
      fields: [...args.fields],
      ...(extra.expiresAt === undefined
        ? {}
        : { expiresAt: new Date(extra.expiresAt).toISOString() }),
      ...(extra.stored === undefined ? {} : storedFields(extra.stored)),
    },
    ...(extra._meta === undefined ? {} : { _meta: extra._meta }),
  })

// ---------------------------------------------------------------------------
// secret_request: argument errors (the parser's; never quoting the input)
// ---------------------------------------------------------------------------

export const argumentErrors = {
  notObject: "The arguments must be an object.",
  unknownKey:
    "Unknown argument. secret_request takes only name, fields and reason; the user decides " +
    "in the form whether each field is secret, where the secret is kept and for how long.",
  name: (pattern: RegExp) => `name must match ${pattern.source}.`,
  fieldsNotList: "fields must be a non-empty list of field names.",
  tooManyFields: (max: number) => `fields may list at most ${max} names.`,
  fieldName: (pattern: RegExp) => `Each field name must match ${pattern.source}.`,
  repeatedField: "fields must not repeat a name.",
  noReason: "reason is required: say in one sentence what the secret is for.",
  reasonTooLong: (max: number) => `reason may be at most ${max} characters.`,
} as const

// ---------------------------------------------------------------------------
// secret_request: texts
// ---------------------------------------------------------------------------

const fieldList = (fields: ReadonlyArray<string>) => fields.join(", ")

const isDefaultFieldOnly = (args: RequestArgs) =>
  args.fields.length === 1 && args.fields[0] === DEFAULT_FIELD

const useIt = (args: RequestArgs) =>
  isDefaultFieldOnly(args)
    ? `Use it in run as "${args.name}".`
    : `Use it in run as ${args.fields.map((f) => `"${args.name}.${f}"`).join(", ")}.`

const NEVER_IN_CHAT = "Never ask the user to paste a secret value into the chat."

/** A store as a sentence names it: "the local store", "1Password" (fixed labels). */
const storeName = (id: ProviderId) =>
  id === "local" ? `the ${PROVIDER_LABELS.local}` : PROVIDER_LABELS[id]

/** I2, I11: where it was stored, for the agent to tell the user. Fixed labels, server times. */
const storedWhere = (where: StoredIn) =>
  where.storedUntil === undefined
    ? `in ${storeName(where.provider)}`
    : `in ${storeName(where.provider)} on their computer, until ` +
      `${new Date(where.storedUntil).toISOString()} (the lifetime the user chose); after that ` +
      "it can no longer be used and the user has to store it again"

/** A store the user can put the secret in: an enabled one, or one a session offers. */
export interface Store {
  readonly id: ProviderId
  readonly location?: string | undefined
}

/** `secrets add NAME`, with the fields when they are not the default one. For the local store only. */
const addCommand = (args: RequestArgs) =>
  "`secrets add " +
  args.name +
  (isDefaultFieldOnly(args) ? "" : args.fields.map((f) => ` --field ${f}`).join("")) +
  "`"

const isLocal = (store: Store) => store.id === "local"

/** What the user can do by hand in one store (the no-channel guidance). */
const byHand = (args: RequestArgs, store: Store) =>
  isLocal(store)
    ? `in a terminal, run ${addCommand(args)}, which asks for each value without showing it ` +
      "and keeps the secret in the local store on this computer"
    : `in 1Password, in the vault ${JSON.stringify(store.location ?? "")}, create an item ` +
      `titled exactly ${args.name} ` +
      (isDefaultFieldOnly(args)
        ? '(an API Credential, or a Password item, or any item with a password field labelled "value")'
        : `with ${args.fields.length === 1 ? "a field" : "fields"} labelled exactly ` +
          `${args.fields.map((f) => `"${f}"`).join(", ")} (a password field for each secret value)`)

/** What a session offers: the enabled stores, or for an overwrite only the one that holds the secret. */
export interface Offer {
  readonly overwrite: boolean
  readonly storage: { readonly providers: ReadonlyArray<Store> }
}

/**
 * What the user can do when the link to the form does not open for them: it
 * needs a browser on the computer this server runs on, and they may sit at
 * another one (SSH, a container). A way the session's stores allow (I11):
 * `secrets add` stores in the local store only.
 */
const withoutLink = (args: RequestArgs, { overwrite, storage }: Offer): string => {
  if (storage.providers.some(isLocal))
    return `run ${addCommand(args)} in a terminal on the computer where secrets runs`
  if (overwrite) return `edit the item ${args.name} in 1Password`
  return storage.providers.map((store) => byHand(args, store)).join("; or ")
}

/**
 * The link was not opened, maybe because it could not be. The dialog has no
 * room for every detail of the other way, so the agent has them too.
 */
const ifItDidNotOpen = (args: RequestArgs, offer: Offer) =>
  `If the link did not open for them, tell them what to do instead: ${withoutLink(args, offer)}.`

/** The form ended with nothing stored, but the user may have used another way meanwhile. */
const lookBeforeAsking = (args: RequestArgs, stores: ReadonlyArray<Store>) =>
  "The user may have stored it another way" +
  (stores.some(isLocal) ? ` (with ${addCommand(args)} in a terminal)` : "") +
  ": look with secrets_list before you ask again."

/** L1, localhost: the link approval is asked inside a `secret_request` call. */
const LINK_NEEDS_A_CALL =
  "If the user says they linked a field to an existing item, call secret_request again with " +
  "the same name and fields: that call asks them to approve the link, and nothing is stored " +
  "until they do."

export const messages = {
  invalidArguments: (problem: string) => `${problem} Nothing was stored.`,
  appPending: (args: RequestArgs, expiresAt: number) =>
    `A form to store the secret ${args.name} (fields: ${fieldList(args.fields)}) is now shown ` +
    "to the user in this chat. The user types the values there and chooses where they are " +
    "kept (and, for a store that expires, for how long); they go straight to that store and " +
    "you will not see them. If the user links a field to an existing item " +
    "instead, they approve that link in a separate prompt. Wait until the user says they stored it, or " +
    `check with secrets_list, before using ${args.name} in run. The form expires at ` +
    `${new Date(expiresAt).toISOString()}. ${NEVER_IN_CHAT}`,
  urlPending: (args: RequestArgs, expiresAt: number, offer: Offer) =>
    `The user got a link to a local form to store the secret ${args.name} (fields: ` +
    `${fieldList(args.fields)}) and has not finished yet. It stays valid until ` +
    `${new Date(expiresAt).toISOString()}. Wait until the user says they stored it, or check ` +
    `with secrets_list, before using ${args.name} in run. If the link does not open for them ` +
    "(it needs a browser on the computer where `secrets` runs), tell them what to do " +
    `instead: ${withoutLink(args, offer)}. ${LINK_NEEDS_A_CALL} ${NEVER_IN_CHAT}`,
  stored: (args: RequestArgs, where: StoredIn) =>
    `The user stored the secret ${args.name} (fields: ${fieldList(args.fields)}) ` +
    `${storedWhere(where)}. ${useIt(args)}`,
  /** The link to the form was declined. */
  declined: (args: RequestArgs, offer: Offer) =>
    `The form for the secret ${args.name} was declined, ${BY_WHOM}. Nothing was stored there. ` +
    `${lookBeforeAsking(args, offer.storage.providers)} ${TELL_THE_USER} ` +
    `${ifItDidNotOpen(args, offer)} ${NEVER_IN_CHAT}`,
  /** The link to the form was dismissed. */
  dismissed: (args: RequestArgs, offer: Offer) =>
    `The link to the form for the secret ${args.name} was dismissed, ${BY_WHOM}. Nothing was ` +
    `stored there. ${lookBeforeAsking(args, offer.storage.providers)} ${TELL_THE_USER} ` +
    `${ifItDidNotOpen(args, offer)} ${NEVER_IN_CHAT}`,
  /** Cancel, in the form itself. */
  cancelled: (args: RequestArgs) =>
    `The user cancelled storing the secret ${args.name}. Nothing was stored. ${NEVER_IN_CHAT}`,
  expired: (args: RequestArgs, stores: ReadonlyArray<Store>) =>
    `The form for the secret ${args.name} expired before the user submitted it. Nothing was ` +
    `stored there. ${lookBeforeAsking(args, stores)} Call secret_request again only if the ` +
    "user still wants to store it.",
  linkDeclined: (args: RequestArgs) =>
    `The user did not approve linking the secret ${args.name} to an existing item. Nothing was ` +
    `stored. ${NEVER_IN_CHAT}`,
  linkFailed: (args: RequestArgs) =>
    `The user approved linking the secret ${args.name}, but it could not be stored: a linked ` +
    "item could not be checked, or the store is unavailable. Nothing was stored. " +
    "Call secret_request again only if the user still wants to store it.",
  /** The store may have the secret: no text may say that nothing was stored. */
  unconfirmed: (args: RequestArgs) =>
    `The user submitted the secret ${args.name}, but the store did not confirm in time that it ` +
    "was stored: it may be there. Look with secrets_list before you ask again, and tell the user.",
  linkBusy: (args: RequestArgs) =>
    `The user is already being asked to approve a link for the secret ${args.name} in another ` +
    "call. Nothing was stored yet. Wait for that call to finish.",
  /** C6: the link's approval could not be shown in time; the session still waits for it. */
  linkNotAsked: (args: RequestArgs) =>
    `The user linked the secret ${args.name} to an existing item but was not asked to approve ` +
    "that yet: another approval is waiting for their answer, or a command is still running in " +
    "this server. Nothing was stored yet. When it has finished, call secret_request again with " +
    "the same name and fields.",
  exists: (args: RequestArgs) =>
    `The secret ${args.name} already exists and was not changed. Use it as it is (see ` +
    "secrets_list), or ask the user whether they want to replace it.",
  overwriteRefused: (args: RequestArgs, reason: string) =>
    `The secret ${args.name} already exists and was not changed: ${reason}.`,
  overwriteUnsupported: (args: RequestArgs, provider: ProviderId) =>
    `The secret ${args.name} already exists in ${storeName(provider)}. This MCP ` +
    "client cannot ask the user to approve replacing it (form elicitation), so it was not " +
    "changed. Nothing was stored. To replace it, the user can " +
    (provider === "local"
      ? `run ${addCommand(args)} in a terminal.`
      : `edit the item ${args.name} in 1Password.`),
  /** The guidance names each enabled store, the default first (fixed text, the vault from configuration). */
  noChannel: (args: RequestArgs, stores: ReadonlyArray<Store>) =>
    "This MCP client can show neither an in-chat form (MCP Apps) nor a link to a local form " +
    "(URL elicitation), so the secret cannot be entered through it. Nothing was stored. Ask " +
    `the user to add it themselves: ${stores.map((s) => byHand(args, s)).join("; or ")}` +
    `. Then call secrets_list to check. ${NEVER_IN_CHAT}`,
  tooMany: () =>
    `Too many secret requests are waiting for the user (at most ${MAX_PENDING_INTAKES}). Wait for one ` +
    "to finish or expire before asking again. Nothing was stored.",
  /** C7: no question can be asked, not even with a link to a form. */
  tooManyQuestions: () => `${NOT_ASKED_TEXT["too-many"]}${NOTHING_STORED}`,
  /** A provider error's own message (fixed text plus validated names, S6). */
  providerFailed: (message: string) => `${message}${NOTHING_STORED}`,
  noForm: () =>
    "The form could not be shown to the user. Nothing was stored. Try again later, or ask the " +
    "user to add the secret themselves, outside this chat.",
  internal: () => "secret_request failed unexpectedly. Nothing was stored.",
} as const

/** The first text that a client's dialog shows whole on one line; the last one always does. */
const fitting = (...texts: readonly [string, ...ReadonlyArray<string>]): string =>
  texts.find((text) => text.length <= LINE_COLUMNS) ?? (texts.at(-1) as string)

/**
 * `withoutLink` as one line of the dialog with the link, after "otherwise". A
 * command is whole or not there: one that is cut off could still be run.
 */
const withoutLinkLine = (args: RequestArgs, { overwrite, storage }: Offer): string => {
  if (storage.providers.some(isLocal)) {
    const command = addCommand(args)
    return fitting(
      `run ${command} in a terminal there, then decline here.`,
      `run ${command} in a terminal there.`,
      `run ${command} there.`,
      isDefaultFieldOnly(args)
        ? "run `secrets add` with that name in a terminal there."
        : "decline, and the agent can tell you a command to run there instead.",
    )
  }
  if (overwrite) {
    return fitting(
      `edit the item ${args.name} in 1Password.`,
      "edit the item with that name in 1Password.",
    )
  }
  return fitting(
    `create the item ${args.name} in 1Password, then decline here.`,
    `create the item ${args.name} in 1Password.`,
    "create an item with that name in 1Password.",
  )
}

/**
 * The message of the URL elicitation: shown to the user by the client, not to
 * the model. Claude Code shows a message of up to 4 lines, each cut at the
 * right edge (`SHORT_LINES`, `LINE_COLUMNS`), and of a longer one or a line
 * that is too long only the start, so this is 4 lines that fit.
 */
export const urlElicitationMessage = (args: RequestArgs, offer: Offer) =>
  [
    fitting(
      `Type the secret ${args.name} into a local form. The agent never sees it.`,
      `Type the secret ${args.name} into a local form.`,
      `Form for ${args.name}`,
    ),
    "The link opens only on the computer where `secrets` runs; otherwise,",
    withoutLinkLine(args, offer),
    "Open such links only from this prompt, never from a chat message.",
  ].join("\n")

// ---------------------------------------------------------------------------
// secret_request: results
// ---------------------------------------------------------------------------

type RefusedReason = Exclude<NotApprovedReason, "unsupported">

const OVERWRITE_REFUSED: Record<RefusedReason, RequestStatus> = {
  declined: "declined",
  "not-confirmed": "declined",
  cancelled: "cancelled",
  "timed-out": "expired",
  "invalid-reply": "exists",
  failed: "exists",
  withdrawn: "exists",
  busy: "exists",
  leftovers: "exists",
  "too-long": "exists",
  "too-many": "exists",
}

const OVERWRITE_REFUSED_TEXT: Record<RefusedReason, string> = {
  declined: `replacing it was declined, ${BY_WHOM}`,
  "not-confirmed": "the user did not confirm replacing it",
  cancelled: `the prompt to replace it was dismissed, ${BY_WHOM}`,
  "timed-out": "the user did not answer the prompt to replace it in time",
  "invalid-reply": "the answer to the prompt to replace it was not a clear yes",
  failed: "the prompt to replace it failed",
  // Nobody gets this text: a prompt is taken back only while no call waits for it (`bridge.ts`).
  withdrawn:
    "the user had not answered the prompt to replace it, and it was taken back for another " +
    "request that had waited its whole turn",
  busy:
    "the user was not asked, because another approval is waiting for their answer or a command " +
    "is still running in this server (try again when it has finished)",
  leftovers:
    "the user was not asked, because processes left behind by an earlier command could not be " +
    "stopped (restart the secrets server)",
  "too-long": "the prompt to replace it would be too long to show in full",
  "too-many":
    `the user was not asked, because too many questions (at most ${MAX_OPEN_QUESTIONS}) are ` +
    "waiting for their answer in this server (try again when one has been answered)",
}

/** I6: the overwrite approval was answered with anything but yes; nothing was created. */
export const overwriteRefusedResult = (args: RequestArgs, reason: RefusedReason) =>
  statusResult(
    args,
    OVERWRITE_REFUSED[reason],
    messages.overwriteRefused(args, OVERWRITE_REFUSED_TEXT[reason]) + adviceAfterNo(reason),
  )

/** The result for a session that ended while the call waited; `stores` are the ones it offered. */
export const outcomeResult = (
  args: RequestArgs,
  outcome: IntakeOutcome,
  stores: ReadonlyArray<Store>,
) => {
  switch (outcome._tag) {
    case "stored":
      return statusResult(args, "stored", messages.stored(args, outcome), { stored: outcome })
    case "cancelled":
      return statusResult(args, "cancelled", messages.cancelled(args))
    case "expired":
      return statusResult(args, "expired", messages.expired(args, stores))
    case "exists":
      return statusResult(args, "exists", messages.exists(args))
    case "declined":
      return statusResult(args, "declined", messages.linkDeclined(args))
    case "failed":
      return statusResult(args, "failed", messages.linkFailed(args))
    case "unconfirmed":
      return statusResult(args, "unconfirmed", messages.unconfirmed(args))
  }
}

// ---------------------------------------------------------------------------
// secret_submit: results (read by the App, not the model)
// ---------------------------------------------------------------------------

/** Any malformed `secret_submit` arguments: one fixed answer (I5). */
export const MALFORMED: SecretSubmitResult = { error: "invalid", fields: {} }

/**
 * The App's result for a submit; `undefined` when nothing says whether it was
 * stored. `confirming` is not expected here (the App path settles the link
 * approval inside the same call), but is kept for completeness.
 */
export const submitBody = (result: SubmitResult): SecretSubmitResult | undefined => {
  switch (result._tag) {
    case "stored":
      return { status: "stored", ...storedFields(result) }
    case "confirming":
      return { status: "confirming" }
    case "invalid":
      return { error: "invalid", fields: { ...result.fields } }
    case "gone":
      return { error: "gone" }
    case "exists":
      return { error: "exists" }
    case "unavailable":
      return { error: "unavailable" }
    case "unconfirmed":
      return undefined
  }
}

/**
 * L1: the App's result once a link approval is settled. The token is spent,
 * so a failure is the final status `failed`, never the retryable
 * `unavailable`; anything that is not an approval is `declined`.
 */
export const linkOutcomeBody = (outcome: IntakeOutcome): SecretSubmitResult | undefined => {
  switch (outcome._tag) {
    case "stored":
      return { status: "stored", ...storedFields(outcome) }
    case "exists":
      return { error: "exists" }
    case "failed":
      return { status: "failed" }
    case "declined":
    case "expired":
    case "cancelled":
      return { status: "declined" }
    case "unconfirmed":
      return undefined
  }
}

const SUBMIT_TEXT: Record<string, string> = {
  stored: "Stored.",
  confirming: "Waiting for the user to approve the link. Nothing is stored until they do.",
  declined: "The link was not approved. Nothing was stored.",
  failed: "The link was approved, but storing failed. Nothing was stored.",
  cancelled: "Cancelled.",
  invalid: "Some fields were refused. Nothing was stored.",
  gone: "This form is no longer valid.",
  exists: "The secret already exists. Nothing was stored.",
  unavailable: "The store is unavailable. Nothing was stored.",
}

/** Without a `body` there is no `structuredContent`, so the App shows "sent, but not confirmed". */
export const submitResult = (body: SecretSubmitResult | undefined) => {
  if (body === undefined) return textResult("The result could not be confirmed.", false)
  const key = "status" in body ? body.status : body.error
  return textResult(SUBMIT_TEXT[key] ?? "", false, { structuredContent: body })
}
