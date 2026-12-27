/**
 * The intake tool and resource descriptors: what `tools/list` and
 * `resources/list` show (I5: `secret_submit` is app-only, S5: no sensitivity
 * argument, I11: no store or lifetime argument, I12: `secret_submit` takes
 * what the user entered only encrypted). The JSON Schemas are advisory for
 * clients; the handlers parse the raw arguments themselves (`args.ts`).
 *
 * What belongs to the MCP App is shown only to a client that says it can show
 * one, as the MCP Apps specification asks. Others would tell the model of a
 * view that the user cannot see, or offer it a tool that is not for it.
 */
import { McpSchema } from "effect/ai"
import { MAX_FIELDS, MAX_REASON_LENGTH } from "../../domain/limits.ts"
import { FIELD_NAME_PATTERN, SECRET_NAME_PATTERN } from "../../domain/names.ts"
import { PROVIDER_IDS } from "../../domain/storage.ts"
import {
  INTAKE_APP_MIME_TYPE,
  INTAKE_APP_URI,
  intakeAppResourceMeta,
  SUBMIT_TOOL_NAME,
  secretRequestToolMeta,
  secretSubmitToolMeta,
} from "../../ui/index.ts"
import { supportsMcpApps } from "./capabilities.ts"
import { REQUEST_STATUSES } from "./messages.ts"

export const REQUEST_TOOL_NAME = "secret_request"

const NOT_READ_ONLY = {
  readOnlyHint: false,
  destructiveHint: false,
  idempotentHint: false,
  openWorldHint: false,
} as McpSchema.ToolAnnotations

const requestFields = {
  name: REQUEST_TOOL_NAME,
  title: "Ask the user to store a secret",
  description:
    "Ask the user to type a new secret (an API key, a password, a login) into a form. You " +
    "never see the value. Use this instead of ever asking for a secret in chat. Give the " +
    'secret\'s name, the field names (default a single "value"; a login is ["username", ' +
    '"password"]) and a one-sentence reason shown to the user. The user decides in the form ' +
    "which fields are secret and where the secret is kept: in the local store on this " +
    "computer for a time they choose, or in 1Password when it is enabled. You cannot choose " +
    "the store or the lifetime. If the secret already exists, the user is asked whether to " +
    "replace it, in the store that holds it. The user may also link a field to an item that " +
    "already exists in 1Password; nothing is stored until they approve that link " +
    "in a separate prompt. With the local form, that prompt is shown inside a secret_request " +
    "call: if a call returned pending and the user says they linked a field, call " +
    "secret_request again with the same name and fields. Result status: stored, pending (the " +
    "form is open; wait for the user), declined, cancelled, expired, exists, failed or " +
    "unconfirmed (it may be stored: look with secrets_list before you ask again). A " +
    "stored result names the store (provider) and, for a store that expires, storedUntil: tell " +
    "the user, and do not use the secret after that time. Then use it with run.",
  inputSchema: {
    type: "object",
    properties: {
      name: {
        type: "string",
        pattern: SECRET_NAME_PATTERN.source,
        description: "The secret's name, e.g. GITHUB_TOKEN (the item's title in the store).",
      },
      fields: {
        type: "array",
        items: { type: "string", pattern: FIELD_NAME_PATTERN.source },
        minItems: 1,
        maxItems: MAX_FIELDS,
        uniqueItems: true,
        description: 'Field names. Default ["value"]. A login: ["username", "password"].',
      },
      reason: {
        type: "string",
        maxLength: MAX_REASON_LENGTH,
        description: "One sentence shown to the user: what the secret is for.",
      },
    },
    required: ["name", "reason"],
    additionalProperties: false,
  },
  // `statusResult` (`messages.ts`). Clients may check a result against it.
  outputSchema: {
    type: "object",
    properties: {
      status: { type: "string", enum: REQUEST_STATUSES },
      message: { type: "string", description: "What happened, and what to do next." },
      name: { type: "string" },
      fields: { type: "array", items: { type: "string" } },
      expiresAt: { type: "string", description: "Until when the form is open (UTC)." },
      provider: { type: "string", enum: PROVIDER_IDS, description: "The store that has it." },
      storedUntil: { type: "string", description: "When the store deletes it (UTC)." },
    },
    required: ["status", "message", "name", "fields"],
  },
  annotations: NOT_READ_ONLY,
} as const

const requestTool = new McpSchema.Tool(requestFields)

/** The same tool, with the App that shows its form. */
const requestToolWithApp = new McpSchema.Tool({
  ...requestFields,
  _meta: secretRequestToolMeta as unknown as Record<string, unknown>,
})

const submitTool = new McpSchema.Tool({
  name: SUBMIT_TOOL_NAME,
  title: "Submit the secret form",
  description:
    "Used only by the secret form shown in the chat (MCP App). Models cannot use it: it needs " +
    "the form's one-time token, and takes what the user entered only as the form encrypted it. " +
    "A submit with a linked field waits for the user's approval of the link.",
  inputSchema: {
    type: "object",
    properties: {
      token: { type: "string" },
      sealed: {
        type: "object",
        description: "What the user entered, encrypted by the form for this server.",
        properties: { enc: { type: "string" }, ct: { type: "string" } },
        required: ["enc", "ct"],
        additionalProperties: false,
      },
      cancel: { type: "boolean" },
    },
    required: ["token"],
    additionalProperties: false,
  },
  annotations: NOT_READ_ONLY,
  _meta: secretSubmitToolMeta as unknown as Record<string, unknown>,
})

/** The intake tools as `tools/list` shows them to a client with these capabilities. */
export const intakeTools = (capabilities: unknown): ReadonlyArray<McpSchema.Tool> =>
  supportsMcpApps(capabilities) ? [requestToolWithApp, submitTool] : [requestTool]

export const appResource = new McpSchema.Resource({
  uri: INTAKE_APP_URI,
  name: "secret-intake-form",
  title: "Store a secret",
  description: "The form secret_request shows in the chat (MCP App).",
  mimeType: INTAKE_APP_MIME_TYPE,
  _meta: intakeAppResourceMeta as unknown as Record<string, unknown>,
})
