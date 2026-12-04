/**
 * Secret intake over MCP: `secret_request` (model-visible), `secret_submit`
 * (app-only) and the MCP App resource `ui://secrets/intake`.
 *
 * The user types a new secret into a form; the value goes from the form to
 * the password manager and never through the model (I2, I8).
 *
 * `secret_request`, in order (each step fails closed with fixed text):
 *
 * 1. Parse the arguments by hand (`name`, `fields`, `reason`; no
 *    sensitivity: the user decides per field in the form, S5). Errors never
 *    quote the input.
 * 2. Pick the channel from the client's declared capabilities:
 *    - `app`: the client declared the MCP Apps extension
 *      (`capabilities.extensions["io.modelcontextprotocol/ui"].mimeTypes`
 *      includes `text/html;profile=mcp-app`);
 *    - `url`: otherwise, the client declared URL-mode elicitation;
 *    - neither: a fixed message telling the user how to add the item in
 *      their password manager themselves. Nothing is created.
 * 3. Pending cap (I1).
 * 4. Metadata-only existence check (S8). If the secret exists, ask the user
 *    through the form-mode approval (`Approval`, `OVERWRITE_APPROVAL`) whether
 *    the form may replace it (I6). Any answer but an explicit yes ends here
 *    with the secret untouched; a client that cannot show the approval gets an
 *    "already exists" error. An overwrite replaces the whole item, so the
 *    prompt and the form name the item's other fields as far as a second
 *    metadata-only `list` knows them (`removedFields`), and say that any
 *    field it does not know is removed too.
 * 5. Create the session (`IntakeSessions.create`, overwrite only if approved).
 * 6. Present it:
 *    - `app`: return at once with `status: "pending"`. The session and its
 *      token go only in the result's `_meta["secrets/intake"]` (I5), which
 *      the host relays to the App and keeps out of model context. `content`
 *      and `structuredContent` carry the name, field names and expiry only.
 *    - `url`: send a URL-mode elicitation for the localhost page
 *      (`IntakeServer.urlFor`; the URL holds the token and goes only to the
 *      client, never into a result or a log). A decline or cancel ends the
 *      session. After an accept (the user opened the link), wait up to the
 *      configured bound (default 45 s, at most 50 s: under common 60 s client
 *      tool-call timeouts) for the session to end and report the outcome, or
 *      return `pending`. The session lives on either way until it ends or
 *      expires, and `notifications/elicitation/complete` is sent when it
 *      ends, independently of this tool call.
 *
 * `secret_submit` is for the App only (visibility `["app"]`) and also needs
 * the session's token, since a host might not enforce visibility. Its
 * arguments carry the values, so it never lets Effect decode them (a
 * `SchemaError` would quote them): it takes the raw arguments and parses
 * them with intake's own parsers. Every outcome is fixed text. A model that
 * can see it anyway learns nothing: without the token every call answers
 * `gone` or `invalid` exactly as for any other unknown token (I5); with a
 * token (only if the host leaked `_meta` into its context) it could store a
 * value of its own choosing under the requested name or cancel the form,
 * which the security model already lists as the host's responsibility.
 */
import { randomBytes } from "node:crypto"
import { Cause, Context, Duration, Effect, Exit, Layer, Option, Redacted, Result } from "effect"
import { McpSchema, McpServer } from "effect/ai"
import { Approval, type NotApprovedReason, OVERWRITE_APPROVAL } from "../approval/Approval.ts"
import { renderOverwritePrompt } from "../approval/prompt.ts"
import {
  FIELD_NAME_PATTERN,
  type FieldName,
  parseFieldName,
  parseSecretName,
  SECRET_NAME_PATTERN,
  type SecretName,
} from "../domain/names.ts"
import { IntakeServer } from "../intake/IntakeServer.ts"
import {
  type IntakeOutcome,
  type IntakeSession,
  IntakeSessions,
  MAX_PENDING,
  MAX_REMOVED_FIELDS,
  type SubmitResult,
} from "../intake/IntakeSessions.ts"
import { LIMITS, parseSubmittedFields } from "../intake/validate.ts"
import { SecretProvider } from "../provider/SecretProvider.ts"
import {
  INTAKE_APP_MIME_TYPE,
  INTAKE_APP_URI,
  intakeAppResourceContents,
  intakeAppResourceMeta,
  type SecretSubmitResult,
  SUBMIT_TOOL_NAME,
  secretRequestResultMeta,
  secretRequestToolMeta,
  secretSubmitToolMeta,
} from "../ui/index.ts"

export const REQUEST_TOOL_NAME = "secret_request"

/** The MCP Apps extension identifier (ext-apps, stable 2026-01-26). */
export const MCP_APPS_EXTENSION = "io.modelcontextprotocol/ui"

export interface IntakeToolConfig {
  /** The configured vault, for the overwrite prompt and the no-capability guidance. */
  readonly vault: string
  /** Session lifetime (default 10 minutes; `IntakeSessions` refuses outside 1 s..30 min). */
  readonly ttl?: Duration.Input
  /** URL mode: how long the tool call waits for the user before returning `pending`. */
  readonly wait?: Duration.Input
}

export const DEFAULT_WAIT = Duration.seconds(45)

// ---------------------------------------------------------------------------
// Capabilities
// ---------------------------------------------------------------------------

const isObject = (u: unknown): u is Record<string, unknown> =>
  typeof u === "object" && u !== null && !Array.isArray(u)

/** The client declared the MCP Apps extension with our MIME type. */
export const supportsMcpApps = (capabilities: unknown): boolean => {
  if (!isObject(capabilities)) return false
  const extensions = capabilities.extensions
  if (!isObject(extensions)) return false
  const ui = extensions[MCP_APPS_EXTENSION]
  if (!isObject(ui)) return false
  const mimeTypes = ui.mimeTypes
  return Array.isArray(mimeTypes) && mimeTypes.includes(INTAKE_APP_MIME_TYPE)
}

/** The client declared URL-mode elicitation (MCP 2025-11-25). */
export const supportsUrlElicitation = (capabilities: unknown): boolean => {
  if (!isObject(capabilities)) return false
  const elicitation = capabilities.elicitation
  return isObject(elicitation) && isObject(elicitation.url)
}

export type Channel = "app" | "url" | "none"

export const channelFor = (capabilities: unknown): Channel =>
  supportsMcpApps(capabilities) ? "app" : supportsUrlElicitation(capabilities) ? "url" : "none"

// ---------------------------------------------------------------------------
// Arguments
// ---------------------------------------------------------------------------

export interface RequestArgs {
  readonly name: SecretName
  readonly fields: ReadonlyArray<FieldName>
  readonly reason: string
}

const REQUEST_KEYS = new Set(["name", "fields", "reason"])

/** Parses `secret_request`'s arguments. Messages are fixed text; the input is never quoted. */
export const parseRequestArgs = (input: unknown): Result.Result<RequestArgs, string> => {
  if (!isObject(input)) return Result.fail("The arguments must be an object.")
  if (Object.keys(input).some((k) => !REQUEST_KEYS.has(k))) {
    return Result.fail(
      "Unknown argument. secret_request takes only name, fields and reason; the user decides " +
        "in the form whether each field is secret.",
    )
  }
  const name = parseSecretName(input.name)
  if (Result.isFailure(name)) {
    return Result.fail(`name must match ${SECRET_NAME_PATTERN.source}.`)
  }
  const rawFields = input.fields === undefined ? ["value"] : input.fields
  if (!Array.isArray(rawFields) || rawFields.length === 0) {
    return Result.fail("fields must be a non-empty list of field names.")
  }
  if (rawFields.length > LIMITS.maxFields) {
    return Result.fail(`fields may list at most ${LIMITS.maxFields} names.`)
  }
  const fields: Array<FieldName> = []
  for (const raw of rawFields) {
    const field = parseFieldName(raw)
    if (Result.isFailure(field)) {
      return Result.fail(`Each field name must match ${FIELD_NAME_PATTERN.source}.`)
    }
    if (fields.includes(field.success)) return Result.fail("fields must not repeat a name.")
    fields.push(field.success)
  }
  const reason = input.reason
  if (typeof reason !== "string" || reason.trim() === "") {
    return Result.fail("reason is required: say in one sentence what the secret is for.")
  }
  if (reason.length > LIMITS.maxReasonLength) {
    return Result.fail(`reason may be at most ${LIMITS.maxReasonLength} characters.`)
  }
  return Result.succeed({ name: name.success, fields, reason })
}

// ---------------------------------------------------------------------------
// Results the model sees (fixed text plus validated names; never a value or token)
// ---------------------------------------------------------------------------

export type RequestStatus = "stored" | "pending" | "declined" | "cancelled" | "expired" | "exists"

const fieldList = (fields: ReadonlyArray<string>) => fields.join(", ")

const textResult = (
  text: string,
  isError: boolean,
  extra: Partial<McpSchema.CallToolResult> = {},
) => new McpSchema.CallToolResult({ content: [{ type: "text", text }], isError, ...extra })

const toolError = (text: string) => textResult(text, true)

const statusResult = (
  args: RequestArgs,
  status: RequestStatus,
  text: string,
  extra: { readonly expiresAt?: number; readonly _meta?: Record<string, unknown> } = {},
) =>
  textResult(text, false, {
    structuredContent: {
      status,
      name: args.name,
      fields: [...args.fields],
      ...(extra.expiresAt === undefined
        ? {}
        : { expiresAt: new Date(extra.expiresAt).toISOString() }),
    },
    ...(extra._meta === undefined ? {} : { _meta: extra._meta }),
  })

const useIt = (args: RequestArgs) =>
  args.fields.length === 1 && args.fields[0] === "value"
    ? `Use it in run as "${args.name}".`
    : `Use it in run as ${args.fields.map((f) => `"${args.name}.${f}"`).join(", ")}.`

const NEVER_IN_CHAT = "Never ask the user to paste a secret value into the chat."

export const messages = {
  appPending: (args: RequestArgs, expiresAt: number) =>
    `A form to store the secret ${args.name} (fields: ${fieldList(args.fields)}) is now shown ` +
    "to the user in this chat. The user types the values there and they go straight to the " +
    "password manager; you will not see them. Wait until the user says they stored it, or " +
    `check with secrets_list, before using ${args.name} in run. The form expires at ` +
    `${new Date(expiresAt).toISOString()}. ${NEVER_IN_CHAT}`,
  urlPending: (args: RequestArgs, expiresAt: number) =>
    `The user opened a local form to store the secret ${args.name} (fields: ` +
    `${fieldList(args.fields)}) and has not finished yet. It stays valid until ` +
    `${new Date(expiresAt).toISOString()}. Wait until the user says they stored it, or check ` +
    `with secrets_list, before using ${args.name} in run. ${NEVER_IN_CHAT}`,
  stored: (args: RequestArgs) =>
    `The user stored the secret ${args.name} (fields: ${fieldList(args.fields)}) in their ` +
    `password manager. ${useIt(args)}`,
  declined: (args: RequestArgs) =>
    `The user declined to store the secret ${args.name}. Nothing was stored. ${NEVER_IN_CHAT}`,
  cancelled: (args: RequestArgs) =>
    `The user cancelled storing the secret ${args.name}. Nothing was stored. ${NEVER_IN_CHAT}`,
  expired: (args: RequestArgs) =>
    `The form for the secret ${args.name} expired before the user submitted it. Nothing was ` +
    "stored. Call secret_request again only if the user still wants to store it.",
  exists: (args: RequestArgs) =>
    `The secret ${args.name} already exists and was not changed. Use it as it is (see ` +
    "secrets_list), or ask the user whether they want to replace it.",
  overwriteRefused: (args: RequestArgs, reason: string) =>
    `The secret ${args.name} already exists and was not changed: ${reason}.`,
  overwriteUnsupported: (args: RequestArgs) =>
    `The secret ${args.name} already exists. This MCP client cannot ask the user to approve ` +
    "replacing it (form elicitation), so it was not changed. Nothing was stored. To replace " +
    `it, the user can edit the item ${args.name} in their password manager.`,
  noChannel: (args: RequestArgs, vault: string) =>
    "This MCP client can show neither an in-chat form (MCP Apps) nor a link to a local form " +
    "(URL elicitation), so the secret cannot be entered through it. Nothing was stored. Ask " +
    `the user to add it in 1Password themselves: in the vault ${JSON.stringify(vault)}, ` +
    `create an item titled exactly ${args.name} ` +
    (args.fields.length === 1 && args.fields[0] === "value"
      ? '(an API Credential, or a Password item, or any item with a password field labelled "value")'
      : `with ${args.fields.length === 1 ? "a field" : "fields"} labelled exactly ` +
        `${args.fields.map((f) => `"${f}"`).join(", ")} (a password field for each secret value)`) +
    `, then call secrets_list to check. ${NEVER_IN_CHAT}`,
  tooMany: () =>
    `Too many secret requests are waiting for the user (at most ${MAX_PENDING}). Wait for one ` +
    "to finish or expire before asking again. Nothing was stored.",
  noForm: () =>
    "The form could not be shown to the user. Nothing was stored. Try again later, or ask the " +
    "user to add the secret in their password manager directly.",
  internal: () => "secret_request failed unexpectedly. Nothing was stored.",
} as const

const OVERWRITE_REFUSED: Record<Exclude<NotApprovedReason, "unsupported">, RequestStatus> = {
  declined: "declined",
  "not-confirmed": "declined",
  cancelled: "cancelled",
  "timed-out": "expired",
  "invalid-reply": "exists",
  failed: "exists",
}

const OVERWRITE_REFUSED_TEXT: Record<Exclude<NotApprovedReason, "unsupported">, string> = {
  declined: "the user declined to replace it",
  "not-confirmed": "the user did not confirm replacing it",
  cancelled: "the user dismissed the prompt to replace it",
  "timed-out": "the user did not answer the prompt to replace it in time",
  "invalid-reply": "the answer to the prompt to replace it was not a clear yes",
  failed: "the prompt to replace it failed",
}

const outcomeResult = (args: RequestArgs, outcome: IntakeOutcome) => {
  switch (outcome._tag) {
    case "stored":
      return statusResult(args, "stored", messages.stored(args))
    case "cancelled":
      return statusResult(args, "cancelled", messages.cancelled(args))
    case "expired":
      return statusResult(args, "expired", messages.expired(args))
    case "exists":
      return statusResult(args, "exists", messages.exists(args))
  }
}

// ---------------------------------------------------------------------------
// secret_submit
// ---------------------------------------------------------------------------

const exactKeys = (o: Record<string, unknown>, keys: ReadonlyArray<string>) => {
  const own = Object.keys(o)
  return own.length === keys.length && keys.every((k) => Object.hasOwn(o, k))
}

const submitBody = (result: SubmitResult): SecretSubmitResult => {
  switch (result._tag) {
    case "stored":
      return { status: "stored" }
    case "invalid":
      return { error: "invalid", fields: { ...result.fields } }
    case "gone":
      return { error: "gone" }
    case "exists":
      return { error: "exists" }
    case "unavailable":
      return { error: "unavailable" }
  }
}

const SUBMIT_TEXT: Record<string, string> = {
  stored: "Stored.",
  cancelled: "Cancelled. Nothing was stored.",
  invalid: "Some fields were refused. Nothing was stored.",
  gone: "This form is no longer valid. Nothing was stored.",
  exists: "The secret already exists. Nothing was stored.",
  unavailable: "The password manager is unavailable. Nothing was stored.",
}

const submitResult = (body: SecretSubmitResult) => {
  const key = "status" in body ? body.status : body.error
  return textResult(SUBMIT_TEXT[key] ?? "", false, { structuredContent: body })
}

const MALFORMED: SecretSubmitResult = { error: "invalid", fields: {} }

/**
 * `secret_submit`: `{ token, fields }` or `{ token, cancel: true }`. Takes the
 * raw arguments; reads only what it needs and never echoes anything.
 */
export const handleSubmit = (sessions: IntakeSessions["Service"], input: unknown) =>
  Effect.gen(function* () {
    if (!isObject(input) || typeof input.token !== "string") return submitResult(MALFORMED)
    const token = input.token
    if (exactKeys(input, ["token", "cancel"]) && input.cancel === true) {
      const result = yield* sessions.cancel(token)
      return submitResult(result._tag === "cancelled" ? { status: "cancelled" } : { error: "gone" })
    }
    if (!exactKeys(input, ["token", "fields"])) return submitResult(MALFORMED)
    const submitted = parseSubmittedFields(input.fields)
    if (submitted === undefined) return submitResult(MALFORMED)
    return submitResult(submitBody(yield* sessions.submit(token, submitted)))
  })

// ---------------------------------------------------------------------------
// Tool and resource descriptors
// ---------------------------------------------------------------------------

const NOT_READ_ONLY = {
  readOnlyHint: false,
  destructiveHint: false,
  idempotentHint: false,
  openWorldHint: false,
} as McpSchema.ToolAnnotations

export const requestTool = new McpSchema.Tool({
  name: REQUEST_TOOL_NAME,
  title: "Ask the user to store a secret",
  description:
    "Ask the user to type a new secret (an API key, a password, a login) into a form, which " +
    "stores it in their password manager. You never see the value. Use this instead of ever " +
    "asking for a secret in chat. Give the secret's name, the field names (default a single " +
    '"value"; a login is ["username", "password"]) and a one-sentence reason shown to the ' +
    "user. The user decides in the form which fields are secret. If the secret already exists, " +
    "the user is asked whether to replace it. Result status: stored, pending (the form is open; " +
    "wait for the user), declined, cancelled, expired or exists. Then use it with run.",
  inputSchema: {
    type: "object",
    properties: {
      name: {
        type: "string",
        pattern: SECRET_NAME_PATTERN.source,
        description: "The secret's name, e.g. GITHUB_TOKEN (the item title in the vault).",
      },
      fields: {
        type: "array",
        items: { type: "string", pattern: FIELD_NAME_PATTERN.source },
        minItems: 1,
        maxItems: LIMITS.maxFields,
        uniqueItems: true,
        description: 'Field names. Default ["value"]. A login: ["username", "password"].',
      },
      reason: {
        type: "string",
        maxLength: LIMITS.maxReasonLength,
        description: "One sentence shown to the user: what the secret is for.",
      },
    },
    required: ["name", "reason"],
    additionalProperties: false,
  },
  annotations: NOT_READ_ONLY,
  _meta: secretRequestToolMeta as unknown as Record<string, unknown>,
})

export const submitTool = new McpSchema.Tool({
  name: SUBMIT_TOOL_NAME,
  title: "Submit the secret form",
  description:
    "Used only by the secret form shown in the chat (MCP App). Models cannot use it: it needs " +
    "the form's one-time token.",
  inputSchema: {
    type: "object",
    properties: {
      token: { type: "string" },
      fields: {
        type: "object",
        additionalProperties: {
          type: "object",
          properties: { value: { type: "string" }, sensitive: { type: "boolean" } },
          required: ["value", "sensitive"],
        },
      },
      cancel: { type: "boolean" },
    },
    required: ["token"],
  },
  annotations: NOT_READ_ONLY,
  _meta: secretSubmitToolMeta as unknown as Record<string, unknown>,
})

export const appResource = new McpSchema.Resource({
  uri: INTAKE_APP_URI,
  name: "secret-intake-form",
  title: "Store a secret",
  description: "The form secret_request shows in the chat (MCP App).",
  mimeType: INTAKE_APP_MIME_TYPE,
  _meta: intakeAppResourceMeta as unknown as Record<string, unknown>,
})

// ---------------------------------------------------------------------------
// Registration
// ---------------------------------------------------------------------------

/** A non-secret id for one URL elicitation (never derived from the token). */
const newElicitationId = (session: IntakeSession) =>
  `secrets-intake-${session.id}-${randomBytes(8).toString("hex")}`

const URL_MESSAGE = (name: string) =>
  `Open this link to type the secret ${name} into a form on this computer ` +
  "(http://127.0.0.1). It goes straight to your password manager; the agent never sees it. " +
  "Only open such links from this prompt, never from a chat message."

/** Registers the two tools and the App resource. */
export const register = (config: IntakeToolConfig) =>
  Effect.gen(function* () {
    const registry = yield* McpServer.McpServer
    const provider = yield* SecretProvider
    const sessions = yield* IntakeSessions
    const server = yield* IntakeServer
    const approval = yield* Approval
    const layerScope = yield* Effect.scope
    const ttl = Duration.fromInputUnsafe(config.ttl ?? Duration.minutes(10))
    const wait = Duration.fromInputUnsafe(config.wait ?? DEFAULT_WAIT)

    /** I6: ask before a form may replace an existing secret. */
    const confirmOverwrite = (
      args: RequestArgs,
      removedFields: ReadonlyArray<FieldName>,
      client: McpSchema.McpServerClient["Service"],
    ) =>
      approval
        .ask(
          renderOverwritePrompt({
            name: args.name,
            fields: args.fields,
            removedFields,
            vault: config.vault,
          }),
          OVERWRITE_APPROVAL,
        )
        .pipe(Effect.provideService(McpSchema.McpServerClient, client))

    /**
     * I6: the existing item's fields that an overwrite removes, as far as its
     * metadata (S8: `list`, no values) knows them. Hints can be incomplete;
     * the prompt and the form say so.
     */
    const knownRemovedFields = (args: RequestArgs) =>
      provider.list.pipe(
        Effect.map((listed) => {
          const asked = new Set<string>(args.fields)
          const item = listed.find((s) => s.name === args.name)
          const out: Array<FieldName> = []
          for (const f of item?.fields ?? []) {
            if (asked.has(f.name) || out.includes(f.name)) continue
            if (typeof f.name !== "string" || !FIELD_NAME_PATTERN.test(f.name)) continue
            out.push(f.name)
          }
          return out.slice(0, MAX_REMOVED_FIELDS)
        }),
      )

    const presentUrl = (
      args: RequestArgs,
      session: IntakeSession,
      client: McpSchema.McpServerClient["Service"],
    ) =>
      Effect.gen(function* () {
        const url = yield* Effect.exit(server.urlFor(session))
        if (Exit.isFailure(url)) {
          yield* session.cancel
          return toolError(messages.noForm())
        }
        const elicitationId = newElicitationId(session)
        const request = new McpSchema.ElicitRequestURLParams({
          mode: "url",
          message: URL_MESSAGE(args.name),
          elicitationId,
          url: Redacted.value(url.value),
        })
        const remaining = Math.max(1, session.expiresAt - Date.now())
        const reply = yield* client.getClient.pipe(
          Effect.flatMap((reverse) => reverse.elicit(request)),
          Effect.scoped,
          Effect.timeoutOption(Duration.millis(remaining)),
          Effect.exit,
          // The tool call was cancelled before the user answered: end the session.
          Effect.onInterrupt(() => session.cancel),
        )
        if (Exit.isFailure(reply)) {
          yield* session.cancel
          return toolError(messages.noForm())
        }
        if (Option.isNone(reply.value)) {
          yield* session.cancel
          return statusResult(args, "expired", messages.expired(args))
        }
        const action: unknown = (reply.value.value as { readonly action?: unknown }).action
        if (action !== "accept") {
          yield* session.cancel
          return action === "decline"
            ? statusResult(args, "declined", messages.declined(args))
            : statusResult(args, "cancelled", messages.cancelled(args))
        }
        // Tell the client when the page is done, whenever that is (not tied to this call).
        yield* session.outcome.pipe(
          Effect.andThen(
            registry.notifyElicitationComplete({ clientId: client.clientId, elicitationId }),
          ),
          Effect.forkIn(layerScope),
        )
        const outcome = yield* session.outcome.pipe(Effect.timeoutOption(wait))
        if (Option.isSome(outcome)) return outcomeResult(args, outcome.value)
        return statusResult(args, "pending", messages.urlPending(args, session.expiresAt), {
          expiresAt: session.expiresAt,
        })
      })

    const handleRequest = (input: unknown) =>
      Effect.gen(function* () {
        const parsed = parseRequestArgs(input)
        if (Result.isFailure(parsed)) return toolError(`${parsed.failure} Nothing was stored.`)
        const args = parsed.success
        const found = yield* Effect.serviceOption(McpSchema.McpServerClient)
        if (Option.isNone(found)) return toolError(messages.noChannel(args, config.vault))
        const client = found.value
        const channel = channelFor(client.clientCapabilities)
        if (channel === "none") return toolError(messages.noChannel(args, config.vault))
        if ((yield* sessions.pendingCount) >= MAX_PENDING) return toolError(messages.tooMany())

        const exists = yield* Effect.exit(provider.exists(args.name))
        if (Exit.isFailure(exists)) {
          const failure = Cause.findErrorOption(exists.cause)
          return toolError(
            Option.isSome(failure)
              ? `${failure.value.message}. Nothing was stored.`
              : messages.internal(),
          )
        }
        let overwrite = false
        let removedFields: ReadonlyArray<FieldName> = []
        if (exists.value) {
          const known = yield* Effect.exit(knownRemovedFields(args))
          if (Exit.isFailure(known)) {
            const failure = Cause.findErrorOption(known.cause)
            return toolError(
              Option.isSome(failure)
                ? `${failure.value.message}. Nothing was stored.`
                : messages.internal(),
            )
          }
          removedFields = known.value
          const decision = yield* confirmOverwrite(args, removedFields, client)
          if (!decision.approved) {
            yield* Effect.logInfo("secret_request: overwrite not approved", {
              reason: decision.reason,
            })
            if (decision.reason === "unsupported") {
              return toolError(messages.overwriteUnsupported(args))
            }
            return statusResult(
              args,
              OVERWRITE_REFUSED[decision.reason],
              messages.overwriteRefused(args, OVERWRITE_REFUSED_TEXT[decision.reason]),
            )
          }
          overwrite = true
        }

        const created = yield* Effect.exit(
          sessions.create({
            name: args.name,
            fields: args.fields,
            reason: args.reason,
            overwrite,
            removedFields,
            ttl,
          }),
        )
        if (Exit.isFailure(created)) {
          const failure = Cause.findErrorOption(created.cause)
          return toolError(
            Option.isSome(failure) && failure.value._tag === "TooManyPendingIntakes"
              ? messages.tooMany()
              : messages.internal(),
          )
        }
        const session = created.value
        yield* Effect.logInfo(`secret_request: session ${session.id} created (${channel})`)

        if (channel === "app") {
          return statusResult(args, "pending", messages.appPending(args, session.expiresAt), {
            expiresAt: session.expiresAt,
            _meta: secretRequestResultMeta({
              token: Redacted.value(session.token),
              name: session.name,
              fields: [...session.fields],
              reason: session.reason,
              expiresAt: session.expiresAt,
              overwrite: session.overwrite,
              ...(session.overwrite ? { removedFields: [...session.removedFields] } : {}),
            }),
          })
        }
        return yield* presentUrl(args, session, client)
      }).pipe(
        // Interruption (the call was cancelled) propagates; anything else is a
        // fixed error. The cause is never logged: it could hold client data.
        Effect.catchCause((cause) =>
          Cause.hasInterruptsOnly(cause)
            ? Effect.failCause(cause)
            : Effect.succeed(toolError(messages.internal())),
        ),
      )

    const handleSubmitSafely = (input: unknown) =>
      handleSubmit(sessions, input).pipe(
        // No `structuredContent`: the App shows "sent, but not confirmed".
        Effect.catchCause((cause) =>
          Cause.hasInterruptsOnly(cause)
            ? Effect.failCause(cause)
            : Effect.succeed(textResult("The result could not be confirmed.", false)),
        ),
      )

    yield* registry.addTool({
      tool: requestTool,
      annotations: Context.empty(),
      handle: handleRequest,
    })
    yield* registry.addTool({
      tool: submitTool,
      annotations: Context.empty(),
      handle: handleSubmitSafely,
    })
    yield* registry.addResource({
      resource: appResource,
      annotations: Context.empty(),
      handle: Effect.succeed(intakeAppResourceContents as unknown as McpSchema.ReadResourceResult),
    })
  })

/**
 * The registrations. Requires `McpServer`, `SecretProvider` (the exclusive
 * one), `IntakeSessions`, `IntakeServer` and `Approval`.
 */
export const layer = (config: IntakeToolConfig) => Layer.effectDiscard(register(config))
