/**
 * C6: the ids of the requests we send are unpredictable on the wire, and
 * every answer still reaches the request it belongs to. Against the real
 * server: test/e2e/approval-gate.test.ts.
 */
import { describe, expect, it } from "@effect/vitest"
import { Effect } from "effect"
import type { RpcClient } from "effect/rpc"
import { withRandomIds } from "./requestIds.ts"

type Protocol = RpcClient.Protocol["Service"]
type Sent = Parameters<Protocol["send"]>[1]
type Received = Parameters<Parameters<Protocol["run"]>[1]>[0]

const setup = () => {
  const sent: Array<Sent> = []
  let deliver: (message: Received) => Effect.Effect<void> = () => Effect.void
  const inner = {
    send: (_clientId: number, message: Sent) => Effect.sync(() => void sent.push(message)),
    run: (_clientId: number, f: typeof deliver) => {
      deliver = f
      return Effect.never
    },
    supportsAck: false,
    supportsTransferables: false,
  } as unknown as Protocol
  const received: Array<Received> = []
  const protocol = withRandomIds(inner)
  // The wrapper registers its handler as soon as `run` is called.
  void protocol.run(0, (message) => Effect.sync(() => void received.push(message)))
  const wireIds = () => sent.flatMap((m) => (m._tag === "Request" ? [Number(m.id)] : []))
  return {
    received,
    sent,
    wireIds,
    request: (id: number) =>
      protocol.send(0, { _tag: "Request", id, tag: "elicitation/create" } as unknown as Sent),
    send: (message: unknown) => protocol.send(0, message as Sent),
    answer: (requestId: number) =>
      deliver({ _tag: "Exit", requestId, exit: { _tag: "Success", value: null } } as never),
  }
}

describe("request ids on the wire (C6)", () => {
  it.effect("C6: ids are random 48-bit whole numbers, never Effect's own counter", () =>
    Effect.gen(function* () {
      const t = setup()
      for (let id = 0; id < 200; id++) yield* t.request(id)
      const ids = t.wireIds()
      expect(new Set(ids).size).toBe(200)
      for (const id of ids) {
        expect(Number.isSafeInteger(id)).toBe(true)
        expect(id).toBeLessThan(2 ** 48)
      }
      // 200 values spread over the range, not a run: about half are in each half.
      const upper = ids.filter((id) => id >= 2 ** 47).length
      expect(upper).toBeGreaterThan(50)
      expect(upper).toBeLessThan(150)
    }),
  )

  it.effect("C6: an answer reaches its own request once; any other id is dropped", () =>
    Effect.gen(function* () {
      const t = setup()
      yield* t.request(7)
      yield* t.request(8)
      const [seven, eight] = t.wireIds() as [number, number]
      // The ids a counting server would have used, and one never issued.
      for (const guess of [7, 8, 9, seven + 1]) yield* t.answer(guess)
      expect(t.received).toEqual([])
      yield* t.answer(eight)
      yield* t.answer(eight)
      yield* t.answer(seven)
      expect(t.received.map((m) => ("requestId" in m ? m.requestId : undefined))).toEqual([8, 7])
    }),
  )

  it.effect(
    "C6 C1: withdrawing a request names the id the client knows, and a later answer is dropped",
    () =>
      Effect.gen(function* () {
        const t = setup()
        yield* t.request(3)
        const [wire] = t.wireIds() as [number]
        yield* t.send({ _tag: "Interrupt", requestId: 3 })
        expect(t.sent.at(-1)).toEqual({ _tag: "Interrupt", requestId: wire })
        yield* t.answer(wire)
        expect(t.received).toEqual([])
        // Interrupting a request that is not open sends nothing.
        const before = t.sent.length
        yield* t.send({ _tag: "Interrupt", requestId: 3 })
        expect(t.sent).toHaveLength(before)
      }),
  )
})
