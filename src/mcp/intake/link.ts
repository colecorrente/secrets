/**
 * L1: asking the user to approve a link, inside a tool call the client has
 * in flight (the App's `secret_submit`, or a `secret_request` call for the
 * localhost form), and settling the session with the answer.
 *
 * Only an explicit approval (`approve: true`) stores. Every other answer, a
 * client without form elicitation, a failure, the call being cancelled, and
 * the session ending first (expiry, cancel, shutdown; the open prompt is
 * then withdrawn) settle it `declined` or leave the session's own outcome.
 * The approval waits for its turn (C6, `Approval.ask`). If that takes too
 * long nobody was asked: on the localhost path the session then stays as it
 * was, for the next `secret_request` to ask (`askLinkApprovalInTurn`); on the
 * App path no later call can, so it is settled `declined`.
 *
 * The prompt names the store the user chose for the secret (L1, I11): its
 * fixed label and, for 1Password, the configured vault. A store the registry
 * does not list, or one without a reference syntax, is never asked about:
 * the session is settled `declined` (intake refuses such a link first).
 *
 * Logs carry the session's outcome and the approval's fixed reason only:
 * never a reference (L3) or anything the client sent.
 */
import { Effect } from "effect"
import { McpSchema } from "effect/ai"
import type { Approval, ApprovalDecision } from "../../approval/Approval.ts"
import { LINK_APPROVAL, renderLinkPrompt } from "../../approval/linkPrompt.ts"
import { PROVIDER_LABELS } from "../../domain/storage.ts"
import type { IntakeOutcome, LinkApproval } from "../../intake/IntakeSessions.ts"
import type { SecretRegistry } from "../../provider/Registry.ts"

export interface LinkDeps {
  readonly approval: Approval["Service"]
  /** The enabled stores (their vault) and each one's reference syntax (the prompt's legend). */
  readonly secrets: Pick<SecretRegistry["Service"], "providers" | "referencesFor">
}

type Client = McpSchema.McpServerClient["Service"]

/** The session ended before the user answered: nothing to approve any more. */
const ENDED: ApprovalDecision = { approved: false, reason: "cancelled" }

/** Ask the user to approve `link` through `client`. Settles nothing. Never fails. */
const ask = (deps: LinkDeps, link: LinkApproval, client: Client): Effect.Effect<ApprovalDecision> =>
  Effect.gen(function* () {
    const p = link.proposal
    const id = p.storage.provider
    const info = deps.secrets.providers.find((s) => s.id === id)
    const syntax = deps.secrets.referencesFor(id)
    if (info === undefined || syntax === undefined) {
      yield* Effect.logWarning("intake: a link for a store without links was not asked")
      return { approved: false, reason: "failed" } as const
    }
    const prompt = renderLinkPrompt({
      name: p.name,
      store: {
        label: PROVIDER_LABELS[id],
        ...(info.location === undefined ? {} : { location: info.location }),
      },
      label: syntax.label,
      links: p.links.map((l) => ({ field: l.name, reference: l.reference })),
      values: p.values,
      overwrite: p.overwrite,
      removedFields: p.removedFields,
    })
    const decision = yield* deps.approval.ask(prompt, LINK_APPROVAL).pipe(
      Effect.provideService(McpSchema.McpServerClient, client),
      // The session can end first (expiry, cancel, shutdown): withdraw the
      // prompt, or leave the queue for it.
      Effect.raceFirst(Effect.as(link.outcome, ENDED)),
    )
    if (!decision.approved) {
      yield* Effect.logInfo("intake: link not approved", { reason: decision.reason })
    }
    return decision
  })

const settle = (link: LinkApproval, decision: ApprovalDecision): Effect.Effect<IntakeOutcome> =>
  link
    .settle(decision.approved)
    .pipe(
      Effect.tap((outcome) => Effect.logInfo(`intake: link approval settled (${outcome._tag})`)),
    )

/** The tool call was cancelled while the prompt was open: store nothing. */
const declineOnInterrupt = (link: LinkApproval) =>
  Effect.onInterrupt(() => Effect.asVoid(link.settle(false)))

/**
 * Ask the user to approve `link` through `client`, then settle it. Returns
 * the session's outcome. Never fails.
 */
export const askLinkApproval = (
  deps: LinkDeps,
  link: LinkApproval,
  client: Client,
): Effect.Effect<IntakeOutcome> =>
  ask(deps, link, client).pipe(
    Effect.flatMap((decision) => settle(link, decision)),
    declineOnInterrupt(link),
  )

/**
 * `askLinkApproval` for the localhost path: `undefined` when the user could
 * not be asked because another approval was open or a command was running all
 * along (C6). The session then still waits, for the next call to ask.
 */
export const askLinkApprovalInTurn = (
  deps: LinkDeps,
  link: LinkApproval,
  client: Client,
): Effect.Effect<IntakeOutcome | undefined> =>
  ask(deps, link, client).pipe(
    Effect.flatMap((decision): Effect.Effect<IntakeOutcome | undefined> =>
      !decision.approved && decision.reason === "busy"
        ? Effect.as(link.release, undefined)
        : settle(link, decision),
    ),
    declineOnInterrupt(link),
  )
