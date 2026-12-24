/**
 * L1, C6: what becomes of a submitted link when its approval is answered, and
 * when it could not be asked. The flows themselves are proven end to end in
 * test/e2e/intake.test.ts and test/e2e/approval-gate.test.ts.
 */
import { describe, expect, it } from "@effect/vitest"
import { Deferred, Effect, Fiber } from "effect"
import { TestClock } from "effect/testing"
import {
  type ApprovalDecision,
  type ApprovalService,
  make,
  type NotApprovedReason,
} from "../../approval/Approval.ts"
import { APPROVAL_GATE_WAIT_SECONDS } from "../../domain/limits.ts"
import type { FieldName, SecretName } from "../../domain/names.ts"
import type { LinkReference } from "../../domain/reference.ts"
import type { IntakeOutcome, LinkApproval } from "../../intake/IntakeSessions.ts"
import { askLinkApproval, askLinkApprovalInTurn, type LinkDeps } from "./link.ts"
import { messages, overwriteRefusedResult } from "./messages.ts"

const NAME = "NPM" as SecretName
const TOKEN = "token" as FieldName

/** A claimed link approval that records what is done with it. */
const link = () => {
  const events: Array<string> = []
  const ended = Deferred.makeUnsafe<IntakeOutcome>()
  const approval: LinkApproval = {
    proposal: {
      name: NAME,
      fields: [TOKEN],
      links: [{ name: TOKEN, reference: "op://Shared/npm/token" as LinkReference }],
      values: [],
      overwrite: false,
      removedFields: [],
      storage: { provider: "onepassword", ttlSeconds: undefined },
    },
    outcome: Deferred.await(ended),
    settle: (approved) =>
      Effect.sync(() => {
        events.push(`settled ${approved}`)
        return approved
          ? ({ _tag: "stored", provider: "onepassword" } as IntakeOutcome)
          : { _tag: "declined" }
      }),
    release: Effect.sync(() => void events.push("released")),
  }
  return { approval, events, ended }
}

const deps = (approval: ApprovalService): LinkDeps => ({
  approval,
  secrets: {
    providers: [{ id: "onepassword", label: "1Password", location: "Agents" }],
    referencesFor: () => ({ label: "1Password secret reference" }),
  } as unknown as LinkDeps["secrets"],
})

/** An approval service that decides at once. */
const decides = (decision: ApprovalDecision): ApprovalService => ({
  ask: () => Effect.succeed(decision),
  exclusively: () => Effect.die("unused"),
})

const refused = (reason: NotApprovedReason): ApprovalDecision => ({ approved: false, reason })

describe("askLinkApproval (L1)", () => {
  it.effect(
    "L1 C6: a localhost link whose turn did not come stays as it was, for the next call to ask",
    () =>
      Effect.gen(function* () {
        const l = link()
        const outcome = yield* askLinkApprovalInTurn(deps(decides(refused("busy"))), l.approval)
        expect(outcome).toBeUndefined()
        expect(l.events).toEqual(["released"])
        const text = messages.linkNotAsked({ name: NAME, fields: [TOKEN], reason: "" })
        expect(text).toContain("was not asked to approve that yet")
        expect(text).toContain("Nothing was stored yet.")
        expect(text).toContain("call secret_request again")
      }),
  )

  it.effect("L1 C6: an App link whose turn did not come is declined and stores nothing", () =>
    Effect.gen(function* () {
      const l = link()
      const outcome = yield* askLinkApproval(deps(decides(refused("busy"))), l.approval)
      expect(outcome).toEqual({ _tag: "declined" })
      expect(l.events).toEqual(["settled false"])
    }),
  )

  it.effect(
    "L1: every other refusal settles the link as declined on both paths; a yes stores it",
    () =>
      Effect.gen(function* () {
        for (const ask of [askLinkApproval, askLinkApprovalInTurn]) {
          for (const reason of [
            "declined",
            "timed-out",
            "withdrawn",
            "leftovers",
            "too-long",
            "too-many",
          ] as const) {
            const l = link()
            yield* ask(deps(decides(refused(reason))), l.approval)
            expect(l.events, reason).toEqual(["settled false"])
          }
          const l = link()
          yield* ask(deps(decides({ approved: true })), l.approval)
          expect(l.events).toEqual(["settled true"])
        }
      }),
  )

  it.effect(
    "L1 C6: a session that ends while its approval waits for the gate leaves the queue",
    () =>
      Effect.gen(function* () {
        const approval = make({ cleared: Effect.succeed(true) })
        const release = yield* Deferred.make<void>()
        const holder = yield* Effect.forkChild(approval.exclusively(() => Deferred.await(release)))
        const l = link()
        const asking = yield* Effect.forkChild(askLinkApprovalInTurn(deps(approval), l.approval))
        yield* TestClock.adjust(`${APPROVAL_GATE_WAIT_SECONDS - 1} seconds`)
        expect(asking.pollUnsafe()).toBeUndefined()
        yield* Deferred.succeed(l.ended, { _tag: "expired" })
        yield* Fiber.join(asking)
        expect(l.events).toEqual(["settled false"])
        yield* Deferred.succeed(release, undefined)
        yield* Fiber.join(holder)
      }),
  )

  it("I6 C6: an overwrite nobody was asked about changes nothing and says why", () => {
    const args = { name: NAME, fields: [TOKEN], reason: "" }
    for (const [reason, why] of [
      [
        "busy",
        "another approval is waiting for their answer or a command is still running in this server",
      ],
      ["leftovers", "processes left behind by an earlier command could not be stopped"],
      ["too-long", "too long to show in full"],
      ["too-many", "too many questions (at most 16) are waiting for their answer"],
      ["withdrawn", "taken back for another request that had waited its whole turn"],
    ] as const) {
      const result = overwriteRefusedResult(args, reason)
      expect(result.isError ?? false).toBe(false)
      expect(result.structuredContent).toMatchObject({ status: "exists" })
      expect(JSON.stringify(result.content)).toContain(why)
    }
  })
})
