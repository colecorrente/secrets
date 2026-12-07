/**
 * Display of agent-supplied text (I9). Browser code; pure.
 *
 * The secret's name, the field names and the reason are written by the AI
 * agent and may be hostile. The view shows them only through this module:
 * as text nodes (never markup or attributes that act), after `displayText`
 * replaces control and bidi characters, inside elements that isolate their
 * direction (`bdi`, `dir="auto"`). Keep every such path going through here.
 */
import { MAX_REASON_LENGTH } from "../../domain/limits.ts"

/**
 * C0/C1 controls (except tab and newline), the Arabic letter mark, the LRM
 * and RLM marks, bidi embeddings and overrides (U+202A-202E), isolates
 * (U+2066-2069) and the BOM.
 */
const BIDI_AND_CONTROL =
  // oxlint-disable-next-line eslint/no-control-regex -- matching them is the point
  /[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g

const REPLACEMENT = "\uFFFD"

export const ELLIPSIS = "\u2026"

/** Names are at most 64 characters (P2); a longer one is cut rather than trusted. */
export const MAX_NAME_DISPLAY = 64

/**
 * The reason is cut for display after this many code points (the form says
 * so). The server refuses longer reasons, so this only shows when a host
 * passes a longer one on.
 */
export const MAX_REASON_DISPLAY = MAX_REASON_LENGTH

/**
 * Makes agent-written text safe to show as text: control, bidi embedding,
 * override and isolate characters become U+FFFD (visible, so an attempt to
 * reorder text shows up instead of working), and very long text is cut.
 */
export const displayText = (
  text: string,
  max: number,
): { readonly text: string; readonly cut: boolean } => {
  const cleaned = text.replace(BIDI_AND_CONTROL, REPLACEMENT)
  const chars = Array.from(cleaned)
  return chars.length > max
    ? { text: `${chars.slice(0, max).join("")}${ELLIPSIS}`, cut: true }
    : { text: cleaned, cut: false }
}

/** A secret or field name as shown. */
export const displayName = (name: string): string => displayText(name, MAX_NAME_DISPLAY).text

/** The expiry as a local time of day; "soon" if the browser cannot format it. */
export const formatExpiry = (expiresAt: number): string => {
  try {
    return new Date(expiresAt).toLocaleTimeString(undefined, {
      hour: "2-digit",
      minute: "2-digit",
    })
  } catch {
    return "soon"
  }
}

// ---------------------------------------------------------------------------
// Linking (L1, L2): fixed wording. The offer's `label` and `example` come from
// the session data and are shown only through `displayText`, like agent text.

/** The provider's name for a reference ("1Password secret reference"), as shown. */
export const MAX_LINK_LABEL_DISPLAY = 64

/** An example reference, as shown. */
export const MAX_LINK_EXAMPLE_DISPLAY = 128

export const LINK_TEXT = {
  /** The legend of the required choice, around the offer's label. */
  legendStart: "This looks like a ",
  legendEnd: " to an item you already have. Choose one:",
  /** Replaces the Secret switch in link mode. */
  badge: "Link",
  chooseLink: "Link to the existing item",
  chooseValue: "Store this text as the value",
  /** The hint under a field in link mode; the example follows it. */
  linkHint:
    "Link: secrets stores this reference, not a value. Check it before you submit: it will be shown in your MCP client's approval prompt, and the secret is linked only if you approve there. Every command you approve with this secret will receive that item's value.",
  example: "Example: ",
  /** The hint while no choice is made. */
  undecidedHint:
    "This text starts like a reference. Choose whether to link to the existing item or to store this exact text as the value.",
  /** Field problems that only the link choice can cause. */
  undecided: "Choose whether to link to the existing item or to store this text as the value.",
  invalidReference:
    "This isn't a reference secrets can link to. Copy the item's reference from your password manager (in 1Password: Copy Secret Reference) and try again, or choose to store this text as the value.",
  linkNotAllowed:
    "Linking isn't available for this request, so nothing was stored. Choose to store this text as the value, or ask the agent for a new request.",
  /** The pending state while a submit with a link waits (MCP App: in the same call). */
  pending: "Approve the link prompt in your client",
  pendingButton: `Waiting for approval${ELLIPSIS}`,
  pendingDetail:
    "Your MCP client is asking you to approve the link. The secret is stored only if you approve it there.",
  /** Final states. */
  confirmingTitle: "Approve the link in your MCP client",
  confirmingBody:
    "Submitted. Approve the link in your MCP client to finish; it is stored only if you approve. The reference will be shown in that prompt: check it there.",
  declinedTitle: "Not stored: the link was declined",
  declinedBody: "The link prompt was declined or not answered, so nothing was stored for ",
  failedTitle: "Not stored",
  failedBody:
    "The link was approved, but secrets couldn't store it (the item may be missing, or its vault isn't one links may point into). Nothing was stored for ",
  askAgain: ". Ask the agent to make a new request if you still want it.",
} as const
