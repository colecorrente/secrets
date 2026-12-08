/**
 * The intake tool and resource descriptors: what `tools/list` and
 * `resources/list` show (I5: `secret_submit` is app-only, S5: no sensitivity
 * argument, I11: no store or lifetime argument). The JSON Schemas are advisory for clients; the handlers parse the
 * raw arguments themselves (`args.ts`).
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

export const REQUEST_TOOL_NAME = "secret_request"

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
    "form is open; wait for the user), declined, cancelled, expired, exists or failed. A " +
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
  annotations: NOT_READ_ONLY,
  _meta: secretRequestToolMeta as unknown as Record<string, unknown>,
})

export const submitTool = new McpSchema.Tool({
  name: SUBMIT_TOOL_NAME,
  title: "Submit the secret form",
  description:
    "Used only by the secret form shown in the chat (MCP App). Models cannot use it: it needs " +
    "the form's one-time token. A submit with a linked field waits for the user's approval of " +
    "the link.",
  inputSchema: {
    type: "object",
    properties: {
      token: { type: "string" },
      fields: {
        type: "object",
        additionalProperties: {
          anyOf: [
            {
              type: "object",
              properties: { value: { type: "string" }, sensitive: { type: "boolean" } },
              required: ["value", "sensitive"],
              additionalProperties: false,
            },
            {
              type: "object",
              properties: { reference: { type: "string" } },
              required: ["reference"],
              additionalProperties: false,
            },
          ],
        },
      },
      storage: {
        type: "object",
        properties: {
          provider: { type: "string", enum: [...PROVIDER_IDS] },
          ttlSeconds: { type: "integer" },
        },
        required: ["provider"],
        additionalProperties: false,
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
