/**
 * What the user is told when 1Password cannot be used, and what to do about it.
 * Fixed text: what `op` printed is never shown (S6). Each text is quoted in
 * docs/src/content/docs/reference/troubleshooting.md.
 */
import { ProviderUnavailable } from "../../domain/errors.ts"
import { MIN_OP_VERSION, type OpFailure } from "./OpCli.ts"

export const UNAVAILABLE_TEXT = {
  "not-installed":
    "the 1Password CLI (op) was not found on PATH; install it, or add its directory to PATH",
  "too-old": `the 1Password CLI (op) on PATH is older than ${MIN_OP_VERSION} or does not say its version; install ${MIN_OP_VERSION} or newer`,
  "not-signed-in":
    "the 1Password CLI (op) has no account or is not signed in; turn on the CLI integration in the 1Password app (Settings, Developer), or set OP_SERVICE_ACCOUNT_TOKEN",
  "app-unreachable":
    "the 1Password CLI (op) cannot reach the 1Password app; start and unlock the app, and turn on its CLI integration (Settings, Developer)",
  "not-approved":
    "the request was not approved in the 1Password app; try again and approve it there",
  "invalid-token":
    "OP_SERVICE_ACCOUNT_TOKEN is not a service account token; copy the whole token again, or create a new one",
  "timed-out":
    "the 1Password CLI (op) did not answer in time; 1Password may be locked or waiting for your approval; unlock the app, or approve there, and try again",
  unconfirmed:
    "1Password did not confirm in time that the secret was stored; look in 1Password before you try again",
  "vault-not-found":
    "the 1Password CLI (op) cannot reach exactly one vault with the name or ID in SECRETS_VAULT (Agents if it is not set); create it, give the service account access to it, or set SECRETS_VAULT to the vault's ID",
  "other-vault":
    "the 1Password CLI (op) listed another vault than the one it was asked for; in SECRETS_VAULT and SECRETS_LINK_VAULTS, write each vault's name as 1Password shows it",
  "unexpected-output":
    "the 1Password CLI (op) printed something that secrets cannot read; update it and try again",
  "output-too-large": "the 1Password CLI (op) printed more than secrets reads",
} as const

export const failedText = (exitCode: number | undefined) =>
  exitCode === undefined
    ? "the 1Password CLI (op) could not be run"
    : `the 1Password CLI (op) failed with exit code ${exitCode}; to see why, run \`op vault list\` in a terminal that has the server's OP_ variables`

export const unavailable = ({ kind, exitCode }: OpFailure): ProviderUnavailable =>
  kind === "failed" || kind === "item-not-found"
    ? new ProviderUnavailable({ reason: "failed", detail: failedText(exitCode) })
    : new ProviderUnavailable({ reason: kind, detail: UNAVAILABLE_TEXT[kind] })
