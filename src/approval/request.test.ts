/**
 * C3/C4: validation and freezing of `run` requests.
 */
import { describe, expect, it } from "@effect/vitest"
import { Result } from "effect"
import { ENVIRONMENT_NOTICE, parsePrompt } from "../../test/support/e2e/prompt.ts"
import { RUN_TIMEOUT_DEFAULT_SECONDS } from "../domain/limits.ts"
import type { LinkReference } from "../domain/reference.ts"
import { MAX_PROMPT_CHARS } from "./layout.ts"
import {
  type BindingState,
  checkRunRequest,
  type FreezeOptions,
  freezeRunRequest,
  type InvalidRunInputReason,
  linkKey,
  RUN_ARGUMENTS,
} from "./request.ts"

/** What an agent sends: anything. */
type RunInput = Record<string, unknown>

const options: FreezeOptions = {
  defaultCwd: "/srv/work",
  providerEnvDenylist: ["OP_SERVICE_ACCOUNT_TOKEN", "OP_SESSION_*"],
}

/** A bound field's state in 1Password with the given link state. */
const stateOf = (link: LinkReference | null): BindingState => ({
  link,
  provider: "onepassword",
  storeLabel: "1Password",
  location: "Agents",
  revision: "0123456789abcdef0123456789abcdef",
  expiresAt: null,
})

/** 2026-12-07 12:00:00 UTC. */
const NOW = Date.UTC(2026, 11, 7, 12, 0, 0)
const CONTEXT = { now: NOW, localStoreEnabled: false }

/** Check, then freeze with `links` (default: no bound field is a link). */
const freeze = (
  input: RunInput,
  opts: FreezeOptions = options,
  links?: ReadonlyMap<string, LinkReference | null>,
) =>
  Result.flatMap(checkRunRequest(input, opts), (checked) =>
    freezeRunRequest(
      checked,
      new Map(
        links === undefined
          ? checked.env.map((b) => [linkKey(b.ref), stateOf(null)])
          : [...links].map(([key, link]) => [key, stateOf(link)]),
      ),
      CONTEXT,
    ),
  )

/** Check, then freeze every binding with `state`. */
const freezeWith = (
  input: RunInput,
  state: BindingState,
  context: { readonly now: number; readonly localStoreEnabled: boolean } = CONTEXT,
) =>
  Result.flatMap(checkRunRequest(input, options), (checked) =>
    freezeRunRequest(checked, new Map(checked.env.map((b) => [linkKey(b.ref), state])), context),
  )

const REVISION = "0123456789abcdef0123456789abcdef"
const localState = (expiresAt: number): BindingState => ({
  link: null,
  provider: "local",
  storeLabel: "local store",
  location: undefined,
  revision: REVISION,
  expiresAt,
})

const reason = (input: RunInput): InvalidRunInputReason | "ok" => {
  const r = freeze(input, options)
  return Result.isSuccess(r) ? "ok" : r.failure.reason
}

describe("freezeRunRequest", () => {
  it("C4: the result is deeply frozen and detached from the input", () => {
    const command = ["echo", "hi"]
    const env: Record<string, unknown> = { TOKEN: "GITHUB", DB: "db.password" }
    const r = Result.getOrThrow(freeze({ command, env }, options))
    command[0] = "rm"
    env.TOKEN = "OTHER"
    expect(r.command).toEqual(["echo", "hi"])
    expect(r.env.map((b) => [b.env, b.label])).toEqual([
      ["TOKEN", "GITHUB"],
      ["DB", "db.password"],
    ])
    expect(Object.isFrozen(r)).toBe(true)
    expect(Object.isFrozen(r.command)).toBe(true)
    expect(Object.isFrozen(r.env)).toBe(true)
    for (const b of r.env) expect(Object.isFrozen(b)).toBe(true)
    expect(r.cwd).toBe("/srv/work")
    expect(r.timeoutSeconds).toBe(RUN_TIMEOUT_DEFAULT_SECONDS)
    expect(Object.isFrozen(r.prompt)).toBe(true)
    expect(parsePrompt(r.prompt)).toMatchObject({
      argv: ["echo", "hi"],
      cwd: "/srv/work",
      env: ['TOKEN <- GITHUB from 1Password "Agents"', 'DB <- db.password from 1Password "Agents"'],
    })
  })

  it("C3: an argument run does not know is refused, whatever its name, before anything else is looked at, and never quoted", () => {
    const refuse = (input: unknown) => {
      const r = checkRunRequest(input, options)
      if (Result.isSuccess(r)) throw new Error("accepted")
      return r.failure
    }
    const names = ["Command", "command ", "cmd", "\u25A0 END", "reason", "", "timeout", "__proto__"]
    for (const name of names) {
      const input = JSON.parse(`{"command":["true"],${JSON.stringify(name)}:["x"]}`)
      const error = refuse(input)
      expect(error.reason, name).toBe("unknown-argument")
      expect(error.message).toBe(
        "Invalid run request: run takes only command, env, cwd and timeoutSeconds. Nothing was run.",
      )
      expect(refuse({ ...input, command: 1 }).reason).toBe("unknown-argument")
    }
    // The known ones are what the text lists.
    for (const name of RUN_ARGUMENTS) {
      expect(refuse({ [name]: 0 }).reason).not.toBe("unknown-argument")
      expect(refuse({ x: 0 }).message).toMatch(new RegExp(`\\b${name}\\b`))
    }
    for (const input of [undefined, null, "x", ["command"]]) {
      expect(refuse(input).reason).toBe("invalid-arguments")
    }
  })

  it("C3 X4 X3 P2: hostile and malformed input is refused with a fixed reason", () => {
    const nul = String.fromCharCode(0)
    const lone = String.fromCharCode(0xdc00)
    const cases: ReadonlyArray<readonly [RunInput, InvalidRunInputReason | "ok"]> = [
      [{ command: ["true"] }, "ok"],
      [{}, "invalid-command"],
      [{ command: "true" }, "invalid-command"],
      [{ command: [] }, "invalid-command"],
      [{ command: [1] }, "invalid-command"],
      [{ command: [""] }, "empty-executable"],
      [{ command: ["a", `x${nul}`] }, "argument-nul"],
      [{ command: ["a", `x${lone}`] }, "argument-invalid-unicode"],
      [{ command: Array(65).fill("a") }, "too-many-arguments"],
      [{ command: ["a", "b".repeat(4097)] }, "argument-too-long"],
      [{ command: ["a", String.fromCodePoint(0x202e).repeat(1000)] }, "too-large-to-display"],
      [{ command: ["true"], env: [] }, "invalid-env"],
      [{ command: ["true"], env: "X=Y" }, "invalid-env"],
      [{ command: ["true"], env: { "1X": "A" } }, "invalid-env-name"],
      [{ command: ["true"], env: { "X-Y": "A" } }, "invalid-env-name"],
      [{ command: ["true"], env: JSON.parse('{"__proto__":"A"}') }, "invalid-env-name"],
      [{ command: ["true"], env: { NODE_OPTIONS: "A" } }, "denied-env-name"],
      [{ command: ["true"], env: { git_dir: "A" } }, "denied-env-name"],
      [{ command: ["true"], env: { OP_SESSION_x: "A" } }, "provider-env-name"],
      [{ command: ["true"], env: { OP_SERVICE_ACCOUNT_TOKEN: "A" } }, "provider-env-name"],
      [{ command: ["true"], env: { a: "A", A: "A" } }, "duplicate-env-name"],
      [{ command: ["true"], env: { A: "A", B: "A" } }, "ok"],
      [{ command: ["true"], env: { A: "a.b.c" } }, "invalid-secret-ref"],
      [{ command: ["true"], env: { A: "A.Field" } }, "invalid-secret-ref"],
      [{ command: ["true"], env: { A: 1 } }, "invalid-secret-ref"],
      [
        {
          command: ["true"],
          env: Object.fromEntries(Array.from({ length: 33 }, (_, i) => [`V${i}`, "A"])),
        },
        "too-many-env",
      ],
      [{ command: ["true"], cwd: "relative" }, "invalid-cwd"],
      [{ command: ["true"], cwd: "" }, "invalid-cwd"],
      [{ command: ["true"], cwd: `/a${nul}` }, "invalid-cwd"],
      [{ command: ["true"], cwd: `/a${lone}` }, "invalid-cwd"],
      [{ command: ["true"], cwd: `/${"a".repeat(1024)}` }, "invalid-cwd"],
      [{ command: ["true"], cwd: 5 }, "invalid-cwd"],
      [{ command: ["true"], timeoutSeconds: 0 }, "invalid-timeout"],
      [{ command: ["true"], timeoutSeconds: -1 }, "invalid-timeout"],
      [{ command: ["true"], timeoutSeconds: 1.5 }, "invalid-timeout"],
      [{ command: ["true"], timeoutSeconds: 1801 }, "invalid-timeout"],
      [{ command: ["true"], timeoutSeconds: Number.NaN }, "invalid-timeout"],
      [{ command: ["true"], timeoutSeconds: "10" }, "invalid-timeout"],
      [{ command: ["true"], timeoutSeconds: 1800 }, "ok"],
    ]
    for (const [input, expected] of cases)
      expect(reason(input), JSON.stringify(input)).toBe(expected)
  })

  it("C3: error messages never quote the input", () => {
    const marker = "MARKER_SHOULD_NOT_APPEAR"
    for (const input of [
      { command: [`${marker}${String.fromCharCode(0)}`] },
      { command: ["a"], env: { [`${marker}-x`]: "A" } },
      { command: ["a"], env: { A: `${marker}.x.y` } },
      { command: ["a"], cwd: marker },
    ] satisfies ReadonlyArray<RunInput>) {
      const r = freeze(input, options)
      expect(Result.isFailure(r)).toBe(true)
      if (Result.isFailure(r)) expect(r.failure.message).not.toContain(marker)
    }
  })

  it("C3: a request too long to show is refused with the limit and what to do about it", () => {
    const messages = [
      { command: ["sh", "-c", "echo step; ".repeat(330)] },
      { command: ["sh", "-c", "x".repeat(4097)] },
    ].map((input) => {
      const r = freeze(input, options)
      return Result.isFailure(r) ? r.failure.message : "accepted"
    })
    for (const message of messages) {
      expect(message).toContain("put a long script in a file the user can read and run that file")
    }
    expect(messages[0]).toContain("too large to show the user in full")
    expect(messages[0]).toContain("at most 3900 characters")
    expect(messages[0]).toContain("shorten the arguments, or bind fewer secrets")
  })

  it("C3: a prompt of 3,900 characters is shown in full; one more and the request is refused", () => {
    expect(MAX_PROMPT_CHARS).toBe(3900)
    const script = (n: number) => freeze({ command: ["sh", "-c", "x".repeat(n)] }, options)
    // Every character of the script is one of the prompt's.
    const others = Result.getOrThrow(script(3000)).prompt.message.length - 3000
    const largest = Result.getOrThrow(script(3900 - others)).prompt
    expect(largest.message).toHaveLength(3900)
    expect(parsePrompt(largest).argv[2]).toBe("x".repeat(3900 - others))
    const r = script(3901 - others)
    expect(Result.isFailure(r) && r.failure.reason).toBe("too-large-to-display")
  })

  it("X7 C4: pass-through names are frozen, sorted and shown; bound, invalid and provider names are dropped", () => {
    const r = Result.getOrThrow(
      freeze(
        { command: ["git", "push"], env: { TOKEN: "GITHUB" } },
        {
          ...options,
          passEnv: [
            "SSH_AUTH_SOCK",
            "AWS_PROFILE",
            "TOKEN",
            "OP_SESSION_x",
            "bad name",
            "AWS_PROFILE",
          ],
        },
      ),
    )
    expect(r.passEnv).toEqual(["AWS_PROFILE", "SSH_AUTH_SOCK"])
    expect(Object.isFrozen(r.passEnv)).toBe(true)
    expect(parsePrompt(r.prompt).passedThrough).toEqual(["AWS_PROFILE", "SSH_AUTH_SOCK"])
    expect(r.prompt.message + r.prompt.note).not.toContain("OP_SESSION_x")
    const none = Result.getOrThrow(freeze({ command: ["true"] }, options))
    expect(none.passEnv).toEqual([])
    expect(parsePrompt(none.prompt).passedThrough).toEqual([])
    expect(none.prompt.note).toContain(ENVIRONMENT_NOTICE.short)
  })

  it("C3 C4: each bound field's link state is frozen with the request and shown on its line", () => {
    const link = "op://Personal/npm/token" as LinkReference
    const r = Result.getOrThrow(
      freeze(
        { command: ["npm", "publish"], env: { NPM_TOKEN: "NPM", DB: "db.password" } },
        options,
        new Map<string, LinkReference | null>([
          ["NPM.value", link],
          ["db.password", null],
        ]),
      ),
    )
    expect(r.env.map((b) => [b.env, b.label, b.link])).toEqual([
      ["NPM_TOKEN", "NPM", link],
      ["DB", "db.password", null],
    ])
    for (const b of r.env) expect(Object.isFrozen(b)).toBe(true)
    expect(parsePrompt(r.prompt).env).toEqual([
      'NPM_TOKEN <- NPM from 1Password "Agents" linked to "op://Personal/npm/token"',
      'DB <- db.password from 1Password "Agents"',
    ])
  })

  it("C4: a bound field whose link state is unknown or malformed is refused, never shown as a plain secret", () => {
    const input = { command: ["true"], env: { A: "ALPHA" } }
    for (const links of [
      new Map<string, LinkReference | null>(),
      new Map<string, LinkReference | null>([["ALPHA", null]]),
      new Map([["ALPHA.value", "op://x/y/z\n```" as LinkReference]]),
      new Map([["ALPHA.value", "" as LinkReference]]),
      new Map([["ALPHA.value", 5 as unknown as LinkReference]]),
    ]) {
      const r = freeze(input, options, links)
      expect(Result.isFailure(r) && r.failure.reason).toBe("unknown-link-state")
      expect(Result.isFailure(r) && r.failure.message).toBe(
        "Invalid run request: whether a secret is a link could not be determined. Nothing was run.",
      )
    }
    // No binding: nothing to look up.
    expect(Result.isSuccess(freeze({ command: ["true"] }, options, new Map()))).toBe(true)
  })

  it("C4 C3: each binding's store, revision and expiry are frozen with the request, and the prompt is built from them", () => {
    const expiresAt = NOW + 3_600_000
    const r = Result.getOrThrow(
      freezeWith({ command: ["true"], env: { T: "NPM" } }, localState(expiresAt), {
        now: NOW,
        localStoreEnabled: true,
      }),
    )
    const [b] = r.env
    expect(b).toMatchObject({
      provider: "local",
      storeLabel: "local store",
      location: undefined,
      revision: REVISION,
      expiresAt,
    })
    expect(Object.isFrozen(b)).toBe(true)
    expect(parsePrompt(r.prompt)).toMatchObject({
      form: "short",
      env: ["T <- NPM from local store (1h 0m left)"],
      localStoreNotice: true,
    })
    const long = Result.getOrThrow(
      freezeWith({ command: ["true", "x".repeat(300)], env: { T: "NPM" } }, localState(expiresAt), {
        now: NOW,
        localStoreEnabled: true,
      }),
    )
    expect(parsePrompt(long.prompt)).toMatchObject({
      form: "long",
      env: ["T <- NPM from local store, expires 2026-12-07 13:00 UTC (in 1 h 0 min)"],
      localStoreNotice: true,
    })
    const off = Result.getOrThrow(
      freezeWith({ command: ["true"], env: { T: "NPM" } }, stateOf(null), {
        now: NOW,
        localStoreEnabled: false,
      }),
    )
    expect(parsePrompt(off.prompt).localStoreNotice).toBe(false)
    const none = Result.getOrThrow(
      freezeWith({ command: ["true"] }, stateOf(null), { now: NOW, localStoreEnabled: true }),
    )
    expect(parsePrompt(none.prompt).localStoreNotice).toBe(true)
  })

  it("C4 T4: a secret that has expired when the request is frozen is refused before anyone is asked", () => {
    const input = { command: ["true"], env: { T: "NPM" } }
    for (const expiresAt of [NOW, NOW - 1, NOW - 86_400_000]) {
      const r = freezeWith(input, localState(expiresAt))
      expect(Result.isFailure(r) && r.failure.message).toBe(
        "Invalid run request: a secret has expired; ask the user to store it again. Nothing was run.",
      )
    }
    expect(Result.isSuccess(freezeWith(input, localState(NOW + 1)))).toBe(true)
  })

  it("C4: a store state that is malformed is refused, never shown", () => {
    const input = { command: ["true"], env: { T: "NPM" } }
    const good = localState(NOW + 60_000)
    for (const bad of [
      { ...good, provider: "inmemory" },
      { ...good, storeLabel: "1Password" },
      { ...good, storeLabel: 'local store"\n```' },
      { ...good, location: 5 },
      { ...good, revision: "NOT-A-REVISION" },
      { ...good, revision: 7 },
      { ...good, expiresAt: Number.NaN },
      { ...good, expiresAt: NOW + 0.5 },
      { ...good, expiresAt: 9e15 },
      { ...good, expiresAt: "2026-12-08T00:00:00Z" },
    ] as ReadonlyArray<unknown>) {
      const r = freezeWith(input, bad as BindingState)
      expect(Result.isFailure(r) && r.failure.reason, JSON.stringify(bad)).toBe("unknown-store")
      expect(Result.isFailure(r) && r.failure.message).toBe(
        "Invalid run request: which store holds a secret, or when it expires, could not be determined. Nothing was run.",
      )
    }
  })
})
