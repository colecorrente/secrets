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

/**
 * Announced when the form refuses a submit. Not "not stored" (I10): an
 * earlier submit without an answer may have stored.
 */
export const refusedText = (fields: number): string =>
  `Not sent: ${fields} ${fields === 1 ? "field needs" : "fields need"} attention.`

/**
 * I9: values of several lines (a private key, a JSON key file). A paste of
 * several lines into a value field makes it a multi-line field; these are
 * its fixed texts. Only the line count, never any part of the value, is
 * shown, and only in the form.
 */
export const MULTILINE_TEXT = {
  /** The helper text under a multi-line field. */
  hint: "Stored with LF line endings and one line break at the end.",
  /** The summary row of a hidden multi-line field. */
  hidden: (lines: number): string => `Hidden value, ${lines} ${lines === 1 ? "line" : "lines"}`,
  /** The button that empties a multi-line field and makes it one line again. */
  clear: "Clear",
  /** Announced after a paste of several lines into a secret field. */
  pastedHidden: (lines: number): string =>
    `${lines} ${lines === 1 ? "line" : "lines"} pasted; the value is hidden.`,
  /** Announced after a paste of several lines into a field that is not secret. */
  pastedShown: (lines: number): string => `${lines} ${lines === 1 ? "line" : "lines"} pasted.`,
  /** A paste of several lines into a field in link mode is refused. */
  referenceOneLine: "A reference is one line.",
} as const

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
    "Your MCP client will ask you to approve the link, once any other approval or command has finished. The secret is stored only if you approve.",
  /** Final states. */
  confirmingTitle: "Approve the link in your MCP client",
  confirmingBody:
    "Submitted. Approve the link in your MCP client to finish; it is stored only if you approve. The reference will be shown in that prompt: check it there.",
  declinedTitle: "Not stored: the link was not approved",
  declinedBody:
    "The link prompt was declined, not answered or could not be shown, so nothing was stored for ",
  failedTitle: "Not stored",
  failedBody:
    "The link was approved, but secrets couldn't store it (the item may be missing, or its vault isn't one links may point into). Nothing was stored for ",
  askAgain: ". Ask the agent to make a new request if you still want it.",
} as const

// ---------------------------------------------------------------------------
// The local page (the form in the chat shows none of this): where to go on.

const GO_BACK =
  "Go back to your MCP client now. If it is waiting for you, confirm there that you are done with this page"
const GO_ON = "If the agent has stopped, tell it to go on."

/**
 * What the client does while this page is open depends on it, and the page
 * cannot see it: some go on once the link is open, some only when the user
 * says there that they are done, and after a while the agent no longer waits.
 * So the text says what to do in each case, and names no button.
 */
export const PAGE_TEXT = {
  back: `${GO_BACK}. ${GO_ON}`,
  /** L1: the approval of a link comes only after that. */
  backForLink: `${GO_BACK}: it asks about the link only after that. ${GO_ON}`,
  close: "You can close this page.",
} as const

// ---------------------------------------------------------------------------
// Where the secret is kept (I11): fixed wording per store id. The offer's
// `location` (1Password: the vault) is shown only through `displayText`, like
// agent text. The offer's `label` is not shown: these names are fixed here.

/** A store location (a vault name), as shown. */
export const MAX_LOCATION_DISPLAY = 100

/** A lifetime in words: "1 hour", "24 hours", "7 days", "90 minutes". */
export const formatLifetime = (seconds: number): string => {
  const unit = (n: number, one: string) => `${n} ${one}${n === 1 ? "" : "s"}`
  if (seconds >= 2 * 86_400 && seconds % 86_400 === 0) return unit(seconds / 86_400, "day")
  if (seconds >= 3600 && seconds % 3600 === 0) return unit(seconds / 3600, "hour")
  if (seconds % 60 === 0) return unit(seconds / 60, "minute")
  return unit(seconds, "second")
}

/** A date and time in the user's locale ("Tue, Dec 8, 14:05"); `undefined` if it cannot be formatted. */
export const formatDateTime = (ms: number): string | undefined => {
  try {
    return new Date(ms).toLocaleString(undefined, {
      weekday: "short",
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    })
  } catch {
    return undefined
  }
}

export const STORE_TEXT = {
  /** The store picker's label (only when two stores are offered). */
  storeLabel: "Where to keep it",
  /** The lifetime picker's label (only for a store that expires). */
  lifetimeLabel: "How long to keep it",
  /** The store picker's options. */
  option: { local: "Local store, on this computer", onepassword: "1Password" },
  /** How the outcome and notices name a store. */
  name: { local: "the local store", onepassword: "1Password" },
  /** The header when the form shows where the secret goes. */
  titleStart: "Store ",
  lede: "What you type here goes straight to the store shown below. The AI agent is never given it.",
  /** I11: what the local store means; shown whenever it is the selected store. */
  localStart: "Kept on this computer for up to ",
  localEnd:
    ". On Linux the system may delete it earlier, when you log out or restart. Any program running as you can read it, including every command you approve and an AI agent with its own shell.",
  /** Added when 1Password is offered too. */
  localPreferOnePassword: " For a credential that would do real harm if leaked, choose 1Password.",
  /** What 1Password means, with and without a vault name. */
  onePasswordInVaultStart: "Kept in 1Password, in the vault \u201C",
  onePasswordInVaultEnd: "\u201D, until you delete it.",
  onePassword: "Kept in 1Password until you delete it.",
  /** The stored outcome. */
  storedLocalStart: " is now in the local store on this computer",
  storedUntil: ", until ",
  storedForUpTo: ", for up to ",
  storedOnePasswordStart: " is now in 1Password",
  storedInVaultStart: ", in the vault \u201C",
  storedInVaultEnd: "\u201D",
  storedEnd: ". The agent can use it without ever being given it.",
  /** The notice when 1Password refused, and nothing says why. */
  onePasswordUnavailable:
    "1Password couldn't take the secret. Nothing was stored. It may be locked, or its service account may not be allowed to write to this vault.",
  /** Notices and outcomes for the local store, where "password manager" would be wrong. */
  localUnavailable:
    "The local store couldn't take the secret right now. Nothing was stored. Try again; if you also use 1Password, unlock it first: secrets looks there for the same name.",
  localUnconfirmed:
    "Your values were sent, but secrets didn't confirm whether they were stored. Trying again is safe: if it was stored, this page will say the request is no longer valid.",
  localUncertainStart: "An earlier attempt from this page may have reached secrets, so ",
  localUncertainEnd:
    " may be in the local store. Ask the agent to list your secrets before asking again.",
  existsStart: "Nothing was changed: ",
  existsEnd: " already exists, and this request didn't ask to replace it.",
  /** I6: the overwrite callout for the local store. */
  overwriteLocalIntro: " already exists in the local store. Saving replaces it: ",
  overwriteLocalHistory: "The local store keeps no copy of the previous version.",
} as const
