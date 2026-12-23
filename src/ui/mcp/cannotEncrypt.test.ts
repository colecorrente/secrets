/** I12: what the App says when it cannot encrypt, for each set of stores. */
import { describe, expect, it } from "vitest"
import type { IntakeFormProps } from "../session.ts"
import { cannotEncrypt } from "./cannotEncrypt.ts"

const local = {
  id: "local",
  label: "Local store",
  links: false,
  expiry: { minSeconds: 60, maxSeconds: 604_800, defaultSeconds: 3600, presets: [3600] },
} as const
const onePassword = {
  id: "onepassword",
  label: "1Password",
  location: "Agents",
  links: true,
} as const

const session = (overrides: Partial<IntakeFormProps> = {}): IntakeFormProps => ({
  name: "API_KEY",
  fields: ["value"],
  reason: "r",
  expiresAt: 1,
  overwrite: false,
  storage: { providers: [local, onePassword], defaultProvider: "local" },
  ...overrides,
})

const INTRO =
  "So this form asks for nothing, and nothing will be stored. You can store the secret yourself. "

describe("cannotEncrypt", () => {
  it("I12: says so, and names the command that stores this secret from a terminal", () => {
    expect(cannotEncrypt(session())).toEqual({
      title: "This chat app can't encrypt what you type",
      body: `${INTRO}In a terminal, run secrets add API_KEY, which asks for each value without showing it and keeps the secret in the local store on this computer.`,
    })
    const login = cannotEncrypt(session({ fields: ["username", "password"] }))
    expect(login.body).toContain("run secrets add API_KEY --field username --field password, which")
  })

  it("I12, I11: names a way this session's stores allow", () => {
    // `secrets add` refuses when only 1Password is enabled.
    const only = { providers: [onePassword], defaultProvider: "onepassword" } as const
    expect(cannotEncrypt(session({ storage: only })).body).toBe(
      `${INTRO}In 1Password, in the vault \u201CAgents\u201D, create an item titled exactly API_KEY, with a field labelled exactly \u201Cvalue\u201D (a password field for each secret value).`,
    )
    expect(cannotEncrypt(session({ storage: only, overwrite: true })).body).toBe(
      `${INTRO}In 1Password, in the vault \u201CAgents\u201D, edit the item API_KEY.`,
    )
    const { storage: _, ...noOffer } = session()
    expect(cannotEncrypt(noOffer).body).toContain("run secrets add API_KEY,")
  })
})
