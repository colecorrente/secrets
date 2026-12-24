/**
 * The official MCP clients the e2e harness drives the server with, one per
 * generation of the protocol:
 *
 * - by default `@modelcontextprotocol/sdk`, which opens a session and answers
 *   the server's own requests (2025-11-25);
 * - with `SECRETS_TEST_PROTOCOL=2026-07-28`, `@modelcontextprotocol/client`
 *   pinned to that revision. A call that ends with a question is answered by
 *   the same scripted user, and the client then sends it again with the
 *   answer (C7).
 *
 * The projects whose name ends in `-2026` set the variable and run the same
 * files as the ones without (vitest.config.ts); the harness checks after every
 * test that the client did speak that revision. A test that is about one
 * generation's wire is `it.skipIf(isStateless)` or `it.runIf(isStateless)`,
 * with the reason in a comment.
 */
import { randomUUID } from "node:crypto"
import { Client as StatelessClient } from "@modelcontextprotocol/client"
import { Client as SessionClient } from "@modelcontextprotocol/sdk/client/index.js"
import {
  type ClientCapabilities,
  type ElicitRequest,
  ElicitRequestSchema,
  type ElicitResult,
} from "@modelcontextprotocol/sdk/types.js"
import type { RecordingStdioTransport } from "./transport.ts"

export const STATELESS_PROTOCOL = "2026-07-28"
export const SESSION_PROTOCOL = "2025-11-25"
export type TestProtocol = typeof STATELESS_PROTOCOL | typeof SESSION_PROTOCOL

/** The revision this run of the tests speaks. */
export const TEST_PROTOCOL: TestProtocol = (() => {
  const value = process.env.SECRETS_TEST_PROTOCOL ?? ""
  if (value === "" || value === SESSION_PROTOCOL) return SESSION_PROTOCOL
  if (value === STATELESS_PROTOCOL) return STATELESS_PROTOCOL
  throw new Error(`e2e: unknown SECRETS_TEST_PROTOCOL: ${value}`)
})()

/** MCP 2026-07-28: no session, and a question ends the call. */
export const isStateless = TEST_PROTOCOL === STATELESS_PROTOCOL

export const CLIENT_INFO = { name: "secrets-e2e", version: "0.0.0" }

/** The member of `_meta` in which a request names its revision, from 2026-07-28 on. */
export const PROTOCOL_VERSION_KEY = "io.modelcontextprotocol/protocolVersion"

/** What a request of 2026-07-28 says about its sender, in every `_meta`. */
export const statelessMeta = (capabilities: unknown = { elicitation: { form: {} } }) => ({
  [PROTOCOL_VERSION_KEY]: STATELESS_PROTOCOL,
  "io.modelcontextprotocol/clientCapabilities": capabilities,
  "io.modelcontextprotocol/clientInfo": CLIENT_INFO,
})

/** What both clients can do, with the older one's types. */
export type E2EClient = Pick<
  SessionClient,
  | "listTools"
  | "listResources"
  | "readResource"
  | "getInstructions"
  | "getServerVersion"
  | "getServerCapabilities"
  | "close"
> & {
  readonly callTool: SessionClient["callTool"]
  /** The server answers: `ping`, or `server/discover`, which took its place. */
  readonly ping: () => Promise<unknown>
  readonly connect: () => Promise<void>
}

/** How the scripted user answers one question. */
export interface QuestionContext {
  /** Aborted when the question is withdrawn: by the server with a session, by the caller in both. */
  readonly signal: AbortSignal
  /** Send exactly this JSON as the answer, past the client's own validation. */
  readonly sendRaw: (result: unknown) => ElicitResult
}
export type OnQuestion = (
  params: ElicitRequest["params"],
  context: QuestionContext,
) => Promise<ElicitResult>

export const makeClient = (options: {
  readonly protocol: TestProtocol
  readonly capabilities: ClientCapabilities
  readonly transport: RecordingStdioTransport
  /** `undefined`: the client registers no handler for questions. */
  readonly onQuestion: OnQuestion | undefined
}): E2EClient =>
  options.protocol === STATELESS_PROTOCOL ? statelessClient(options) : sessionClient(options)

type MakeOptions = Parameters<typeof makeClient>[0]

const sessionClient = ({ capabilities, transport, onQuestion }: MakeOptions): E2EClient => {
  const client = new SessionClient(CLIENT_INFO, { capabilities })
  if (onQuestion !== undefined) {
    client.setRequestHandler(ElicitRequestSchema, (request, extra) =>
      onQuestion(request.params, {
        signal: extra.signal,
        sendRaw: (result) => {
          transport.replaceResult(extra.requestId, result)
          return { action: "decline" }
        },
      }),
    )
  }
  return Object.assign(client, { connect: SessionClient.prototype.connect.bind(client, transport) })
}

const statelessClient = ({ capabilities, transport, onQuestion }: MakeOptions): E2EClient => {
  const client = new StatelessClient(CLIENT_INFO, {
    capabilities: capabilities as object,
    versionNegotiation: { mode: { pin: STATELESS_PROTOCOL } },
  })
  if (onQuestion !== undefined) {
    client.setRequestHandler(
      "elicitation/create",
      async (request, context) =>
        (await onQuestion(request.params as ElicitRequest["params"], {
          signal: context.mcpReq.signal,
          sendRaw: (result) => {
            // The client validates its own answer, so it gets a placeholder,
            // which the transport finds in the call that brings the answer.
            const placeholder = randomUUID()
            transport.replaceAnswer(placeholder, result)
            return { action: "accept", content: { placeholder } }
          },
        })) as never,
    )
  }
  const both = {
    listTools: client.listTools.bind(client),
    listResources: client.listResources.bind(client),
    readResource: client.readResource.bind(client),
    getInstructions: () => client.getInstructions(),
    getServerVersion: () => client.getServerVersion(),
    getServerCapabilities: () => client.getServerCapabilities(),
    close: () => client.close(),
    callTool: (params: never, _schema: unknown, requestOptions: never) =>
      client.callTool(params, requestOptions),
    ping: () => client.discover(),
    connect: () => client.connect(transport as never),
  }
  return both as unknown as E2EClient
}
