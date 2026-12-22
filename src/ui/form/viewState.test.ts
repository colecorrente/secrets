/**
 * I9: what React is given (`viewState`) has no typed value in it. What the
 * view makes of it is in `../IntakeForm.test.ts`; what React then keeps, in
 * `../form.browser.test.ts` and `../memory.browser.test.ts`.
 */
import { Redacted } from "effect"
import { describe, expect, it } from "vitest"
import { makeCanary } from "../../../test/support/canary.ts"
import { scanForLeaks } from "../../../test/support/leak-scanner.ts"
import {
  bothStores,
  came,
  CANCEL,
  changed,
  chose,
  choseStore,
  drive,
  HIDE,
  pasted,
  reference,
  SUBMIT,
  untick,
} from "../../../test/support/ui/form.ts"
import { SubmitOutcome } from "../session.ts"
import { IntakeFormMessage } from "./model.ts"
import { viewState } from "./viewState.ts"

/** Every object `thing` leads to, itself included. */
const objectsIn = (thing: unknown): Array<object> => {
  const seen = new Set<object>()
  const visit = (value: unknown) => {
    if (typeof value !== "object" || value === null || seen.has(value)) return
    seen.add(value)
    for (const key of Reflect.ownKeys(value)) visit(Reflect.get(value, key))
  }
  visit(thing)
  return [...seen]
}

describe("what React is given", () => {
  it("I9: no state of the form puts a typed value into it, as text or as a Redacted", () => {
    const session = { ...bothStores, fields: ["secret", "plain", "linked", "several"] }
    const s = drive(session)
    const { cases } = SubmitOutcome
    for (const message of [
      changed("secret", makeCanary()),
      changed("plain", makeCanary()),
      untick("plain"),
      IntakeFormMessage.ToggledReveal({ field: "secret" }),
      choseStore("onepassword"),
      changed("linked", reference()),
      SUBMIT,
      chose("linked", "link"),
      IntakeFormMessage.PastedLinesIntoReference({ field: "linked" }),
      changed("linked", reference()),
      pasted("several", `${makeCanary()}\n${makeCanary()}\n`),
      IntakeFormMessage.ToggledReveal({ field: "several" }),
      SUBMIT,
      came(cases.Rejected.make({ fields: { secret: "too_long" } })),
      changed("secret", makeCanary()),
      SUBMIT,
      came(cases.Unconfirmed.make({})),
      SUBMIT,
      HIDE,
      came(cases.Unavailable.make({})),
      changed("secret", makeCanary()),
      CANCEL,
    ]) {
      s.send(message)
      const view = viewState(session, s.model)
      expect(objectsIn(view).filter(Redacted.isRedacted), message._tag).toEqual([])
      expect(scanForLeaks(JSON.stringify(view)), message._tag).toEqual([])
    }
    // Control: the search does see one, in the Model.
    expect(
      objectsIn(drive(session).send(changed("secret", "x")).model).some(Redacted.isRedacted),
    ).toBe(true)
  })

  it("I9: a multi-line field is given as its line count, and only that field", () => {
    const session = { ...bothStores, fields: ["one", "several"] }
    const s = drive(session).send(changed("one", makeCanary()))
    s.send(pasted("several", `${makeCanary()}\n${makeCanary()}\n${makeCanary()}\n`))
    const [one, several] = viewState(session, s.model).fields
    expect(one).toMatchObject({ multiline: false, lines: 1 })
    expect(several).toMatchObject({ multiline: true, lines: 3, revealed: false })
  })
})
