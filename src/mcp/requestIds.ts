/**
 * C6: unpredictable ids for the requests this server sends to the client (the
 * elicitations). Effect numbers them 0, 1, 2, ... in every process. The gate
 * keeps a running command away from prompts (`approval/Approval.ts`), but an
 * accept the command wrote just before it ended may still be unread when the
 * next prompt opens. With a counter it could name that prompt's id; with a
 * random one it names nothing.
 *
 * The ids stay numbers, as clients see from most servers: 48 random bits,
 * which every JSON number type holds exactly.
 *
 * `unpredictableIds` wraps a protocol adapter's reverse client: the wrapped
 * `RpcClient.Protocol` gives each request a random id on the way out and
 * puts Effect's own back on the way in. An answer to an id that is not open
 * is dropped here.
 */
import { randomInt } from "node:crypto"
import { Effect } from "effect"
import type { McpProtocol } from "effect/ai"
import { RpcClient } from "effect/rpc"

type Id = string | number

/** One more than the largest id; `randomInt` takes a range below 2^48. */
const ID_LIMIT = 2 ** 48 - 1

/** The same protocol with random ids on the wire. */
export const withRandomIds = (
  inner: RpcClient.Protocol["Service"],
): RpcClient.Protocol["Service"] => {
  /** Open requests: Effect's id by the id on the wire, and back. */
  const own = new Map<Id, Id>()
  const wire = new Map<Id, Id>()
  const newWireId = (id: Id): Id => {
    let random = randomInt(ID_LIMIT)
    while (own.has(random)) random = randomInt(ID_LIMIT)
    own.set(random, id)
    wire.set(id, random)
    return random
  }
  const forget = (wireId: Id, id: Id) => {
    own.delete(wireId)
    wire.delete(id)
  }
  return RpcClient.Protocol.of({
    ...inner,
    send: (clientId, message, transferables) => {
      if (message._tag === "Request") {
        return inner.send(clientId, { ...message, id: newWireId(message.id) }, transferables)
      }
      if (message._tag !== "Interrupt" && message._tag !== "Ack") {
        return inner.send(clientId, message, transferables)
      }
      const wireId = wire.get(message.requestId)
      if (wireId === undefined) return Effect.void
      if (message._tag === "Interrupt") forget(wireId, message.requestId)
      return inner.send(clientId, { ...message, requestId: wireId }, transferables)
    },
    run: (clientId, f) =>
      inner.run(clientId, (message) => {
        if (message._tag !== "Exit" && message._tag !== "Chunk") return f(message)
        const id = own.get(message.requestId)
        if (id === undefined) return Effect.void
        if (message._tag === "Exit") forget(message.requestId, id)
        return f({ ...message, requestId: id })
      }),
  })
}

/** The adapter with `withRandomIds` around the protocol its reverse client uses. */
export const unpredictableIds = <P extends McpProtocol.ProtocolAdapter>(protocol: P): P => ({
  ...protocol,
  makeReverseClient: (profile: unknown) =>
    Effect.flatMap(RpcClient.Protocol, (inner) =>
      Effect.provideService(
        protocol.makeReverseClient(profile),
        RpcClient.Protocol,
        withRandomIds(inner),
      ),
    ),
})
