/**
 * The submitted values in the format both servers take:
 * `{ <field>: { value, sensitive } }`. Browser code; pure.
 *
 * I9: this is where a host's submit implementation unwraps the `Redacted`
 * values, right before they go into the request body. The localhost page
 * calls it only after the server has proved itself (I10).
 */
import { Redacted } from "effect"
import type { SubmitFields } from "../form/model.ts"

/** The values as the server expects them: `{ name: { value, sensitive } }`. */
export type WireFields = Readonly<
  Record<string, { readonly value: string; readonly sensitive: boolean }>
>

export const toWireFields = (fields: SubmitFields): WireFields =>
  Object.fromEntries(
    Object.entries(fields).map(([name, field]) => [
      name,
      { value: Redacted.value(field.value), sensitive: field.sensitive },
    ]),
  )
