/**
 * S5 policy: which injected values are masked, and when a run is refused.
 *
 * - A sensitive value shorter than 8 characters cannot be masked: the run is
 *   refused (`UnmaskableSecret`, reason `too-short`).
 * - A non-sensitive value shorter than 8 characters (a username, say) is
 *   injected without masking; its label is reported in `unmasked`.
 * - Every other value is masked. A value that collides with the mask token,
 *   or that is too large to mask (16 KiB per value, 32 KiB in all), refuses
 *   the run, sensitive or not.
 */
import { type Redacted, Result } from "effect"
import {
  isTooShortToMask,
  isValidMaskLabel,
  type Masker,
  make as makeMasker,
} from "../masking/Masker.ts"
import { InvalidRunRequest, UnmaskableSecret } from "./errors.ts"

export interface MaskingInput {
  readonly label: string
  readonly value: Redacted.Redacted<string>
  readonly sensitive: boolean
}

export interface MaskingPlan {
  readonly masker: Masker
  /** Labels of non-sensitive short values injected without masking. */
  readonly unmasked: ReadonlyArray<string>
}

export const planMasking = (
  injections: ReadonlyArray<MaskingInput>,
): Result.Result<MaskingPlan, InvalidRunRequest | UnmaskableSecret> => {
  const masked: Array<MaskingInput> = []
  const unmasked: Array<string> = []
  for (const injection of injections) {
    if (!isValidMaskLabel(injection.label)) {
      return Result.fail(new InvalidRunRequest({ reason: "invalid-label" }))
    }
    if (isTooShortToMask(injection.value)) {
      if (injection.sensitive) {
        return Result.fail(new UnmaskableSecret({ label: injection.label, reason: "too-short" }))
      }
      if (!unmasked.includes(injection.label)) unmasked.push(injection.label)
      continue
    }
    masked.push(injection)
  }
  const masker = makeMasker(masked.map(({ label, value }) => ({ label, value })))
  if (Result.isFailure(masker)) {
    const e = masker.failure
    switch (e._tag) {
      case "SecretCollidesWithMaskToken":
        return Result.fail(
          new UnmaskableSecret({ label: e.label, reason: "collides-with-mask-token" }),
        )
      case "SecretTooLargeToMask":
        return Result.fail(new UnmaskableSecret({ label: e.label, reason: "too-large" }))
      case "SecretTooShortToMask":
        // Unreachable: short values were filtered above. Fail closed anyway.
        return Result.fail(new UnmaskableSecret({ label: e.label, reason: "too-short" }))
      default:
        return Result.fail(new InvalidRunRequest({ reason: "invalid-label" }))
    }
  }
  return Result.succeed({ masker: masker.success, unmasked })
}
