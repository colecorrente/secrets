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
