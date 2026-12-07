/**
 * The submitted fields in the format both servers take. Browser code; pure.
 *
 * Each entry is exactly `{ value, sensitive }` (a typed value and the user's
 * sensitivity choice) or exactly `{ reference }` (L2: only for a field the
 * user chose to link). The server never infers a link from a value.
 *
 * I9: this is where a host's submit implementation unwraps the `Redacted`
 * values and references, right before they go into the request body. The
 * localhost page calls it only after the server has proved itself (I10).
 */
import { Redacted } from "effect"
import type { SubmitEntry, SubmitFields } from "../form/model.ts"

export type WireEntry =
  | { readonly value: string; readonly sensitive: boolean }
  | { readonly reference: string }

/** The fields as the server expects them: `{ name: { value, sensitive } | { reference } }`. */
export type WireFields = Readonly<Record<string, WireEntry>>

const toWire = (entry: SubmitEntry): WireEntry =>
  "reference" in entry
    ? { reference: Redacted.value(entry.reference) }
    : { value: Redacted.value(entry.value), sensitive: entry.sensitive }

/** Whether any entry is a link (the submit then waits for the user's link approval). */
export const carriesReference = (fields: SubmitFields): boolean =>
  Object.values(fields).some((entry) => "reference" in entry)

export const toWireFields = (fields: SubmitFields): WireFields =>
  Object.fromEntries(Object.entries(fields).map(([name, entry]) => [name, toWire(entry)]))
