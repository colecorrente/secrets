/**
 * The server's end of an in-chat form (I12), for browser tests that play the
 * MCP host without a server: a session key, and the server's own code to open
 * what the App under test sealed for it.
 */
import { expect } from "vitest"
import {
  encodeSubmitKey,
  newRecipient,
  openSubmit,
  parseSealedSubmit,
} from "../../../src/domain/sealedSubmit.ts"

/** The `arguments` of a sealed `secret_submit`, as a client sees and may log them. */
export interface SealedArguments {
  readonly token: string
  readonly sealed: { readonly enc: string; readonly ct: string }
}

export interface Receiver {
  /** Goes to the App in `_meta`, beside the token. */
  readonly submitKey: string
  /** What the user sent in a `tools/call`, whose params must be exactly a sealed `secret_submit`. */
  readonly read: (params: unknown) => Promise<unknown>
}

export const makeReceiver = async (): Promise<Receiver> => {
  const recipient = await newRecipient()
  return {
    submitKey: encodeSubmitKey(recipient),
    read: async (params) => {
      expect(params).toEqual({
        name: "secret_submit",
        arguments: {
          token: expect.any(String),
          sealed: { enc: expect.any(String), ct: expect.any(String) },
        },
      })
      const { token, sealed } = (params as { arguments: SealedArguments }).arguments
      const parsed = parseSealedSubmit(sealed)
      const opened = parsed && (await openSubmit(recipient, token, parsed))
      if (opened === undefined) throw new Error("the App's submit does not open")
      return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(opened)) as unknown
    },
  }
}
