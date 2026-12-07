/**
 * L1: asking the user to approve a link, inside a tool call the client has
 * in flight (the App's `secret_submit`, or a `secret_request` call for the
 * localhost form), and settling the session with the answer.
 *
 * Only an explicit approval (`approve: true`) stores. Every other answer, a
 * client without form elicitation, a failure, the call being cancelled, and
 * the session ending first (expiry, cancel, shutdown; the open prompt is
 * then withdrawn) settle it `declined` or leave the session's own outcome.
 *
 * Logs carry the session's outcome and the approval's fixed reason only:
 * never a reference (L3) or anything the client sent.
 */
import { Effect } from "effect"
import { McpSchema } from "effect/ai"
import type { Approval, ApprovalDecision } from "../../approval/Approval.ts"
import { LINK_APPROVAL, renderLinkPrompt } from "../../approval/linkPrompt.ts"
import type { IntakeOutcome, LinkApproval } from "../../intake/IntakeSessions.ts"

export interface LinkDeps {
  readonly approval: Approval["Service"]
  /** The configured vault: where the secret and its links are stored. */
  readonly vault: string
  /** The provider syntax's label, for the prompt's legend. */
  readonly label: string
}

type Client = McpSchema.McpServerClient["Service"]

/** The session ended before the user answered: nothing to approve any more. */
const ENDED: ApprovalDecision = { approved: false, reason: "cancelled" }

/**
 * Ask the user to approve `link` through `client`, then settle it. Returns
 * the session's outcome. Never fails.
 */
export const askLinkApproval = (
  deps: LinkDeps,
  link: LinkApproval,
  client: Client,
): Effect.Effect<IntakeOutcome> =>
  Effect.gen(function* () {
    const p = link.proposal
    const prompt = renderLinkPrompt({
      name: p.name,
      vault: deps.vault,
      label: deps.label,
      links: p.links.map((l) => ({ field: l.name, reference: l.reference })),
      values: p.values,
      overwrite: p.overwrite,
      removedFields: p.removedFields,
    })
    const decision = yield* deps.approval.ask(prompt, LINK_APPROVAL).pipe(
      Effect.provideService(McpSchema.McpServerClient, client),
      // The session can end first (expiry, cancel, shutdown): withdraw the prompt.
      Effect.raceFirst(Effect.as(link.outcome, ENDED)),
    )
    if (!decision.approved) {
      yield* Effect.logInfo("intake: link not approved", { reason: decision.reason })
    }
    const outcome = yield* link.settle(decision.approved)
    yield* Effect.logInfo(`intake: link approval settled (${outcome._tag})`)
    return outcome
  }).pipe(
    // The tool call was cancelled while the prompt was open: store nothing.
    Effect.onInterrupt(() => Effect.asVoid(link.settle(false))),
  )
