/**
 * An independent oracle for the localhost page's server proof (I10), written
 * out from the protocol rather than imported from `src/intake/proof.ts`, so a
 * bug in the server's own message building cannot hide here:
 *
 *   proof = base64url(HMAC-SHA-256(pageKey, "secrets-intake/v1" LF purpose LF challenge LF result))
 *
 * where `result` is `ready`, `stored`, `confirming`, `exists`, `unavailable`, `unconfirmed`,
 * `cancelled`, or `invalid:` followed by the sorted `field=problem` pairs joined by `,`.
 * Used by the black-box HTTP suite (`./harness.ts`) and the e2e page driver
 * (`test/support/e2e/intake-page.ts`).
 */
import { createHmac, randomBytes } from "node:crypto"

export type ProofPurpose = "hello" | "submit" | "cancel"

/** A reply's outcome, as the page sees it. */
export type ProofOutcome =
  | {
      readonly _tag:
        | "ready"
        | "stored"
        | "confirming"
        | "exists"
        | "unavailable"
        | "unconfirmed"
        | "cancelled"
    }
  | { readonly _tag: "invalid"; readonly fields: Readonly<Record<string, string>> }

/** A fresh page challenge: 32 random bytes, unpadded base64url. */
export const challenge = (): string => randomBytes(32).toString("base64url")

/** The `result` line of the proof message for an outcome. */
export const outcomeText = (outcome: ProofOutcome): string =>
  outcome._tag === "invalid"
    ? `invalid:${Object.keys(outcome.fields)
        .map((field) => `${field}=${outcome.fields[field]}`)
        .sort()
        .join(",")}`
    : outcome._tag

/** The proof the server must send for this page key (base64url), purpose, challenge and result. */
export const expectedProof = (
  pageKey: string,
  purpose: ProofPurpose,
  challengeText: string,
  result: string,
): string =>
  createHmac("sha256", Buffer.from(pageKey, "base64url"))
    .update(["secrets-intake/v1", purpose, challengeText, result].join("\n"), "utf8")
    .digest("base64url")
