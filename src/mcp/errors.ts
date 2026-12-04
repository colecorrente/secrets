/**
 * The failure every tool reports. Tool results and errors are what the model
 * sees, so `message` is built only from fixed text and validated names
 * (S1, S7).
 */
import { Schema } from "effect"
import type { ProviderError } from "../domain/errors.ts"

export class SecretsToolError extends Schema.TaggedError<SecretsToolError>()("SecretsToolError", {
  message: Schema.String,
}) {}

export const toToolError = (error: ProviderError): SecretsToolError =>
  new SecretsToolError({ message: error.message })
