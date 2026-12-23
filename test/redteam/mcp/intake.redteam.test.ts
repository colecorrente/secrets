/**
 * Red team: `secret_request` / `secret_submit` from the hostile agent's side
 * (I1, I2, I5, I6), written by an independent reviewer attacking the code.
 * App mode unless stated: the agent sees `content` and `structuredContent`,
 * never `_meta` (which the harness reads to play the App).
 */
import { createHash } from "node:crypto"
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js"
import { describe, expect, it } from "vitest"
import { makeCanary } from "../../support/canary.ts"
import {
  canaryItem,
  type E2EServer,
  resultText,
  serverMode,
  startServer,
} from "../../support/e2e/harness.ts"
import { type SeedItem, vaultOf } from "../../support/fake-op/index.ts"
import { APPROVE, frames, js, ok, output, seedOf } from "./support.ts"

const META_KEY = "secrets/intake"

/** I11: the App's storage choice for the harness's default store (1Password, no expiry). */
const ONEPASSWORD = { provider: "onepassword" } as const

/** I2, I11: the stored result for it. */
const STORED_1P = { status: "stored", provider: "onepassword" }

const sha256 = (s: string) => createHash("sha256").update(s).digest("hex")

const appToken = (r: CallToolResult): string => {
  const s = (r._meta as Record<string, unknown> | undefined)?.[META_KEY] as
    | { token?: string }
    | undefined
  expect(s?.token).toBeDefined()
  return s?.token as string
}

const itemOf = (server: E2EServer, title: string) =>
  server.fakeOp
    .state()
    .vaults.find((v) => v.name === "Agents")
    ?.items.filter((i) => i.title === title) ?? []

/** label -> value (test-side only; never printed). */
const valuesOf = (server: E2EServer, title: string): Record<string, string> => {
  const [item] = itemOf(server, title)
  const out: Record<string, string> = {}
  for (const f of item?.fields ?? []) if (f.label !== undefined) out[f.label] = f.value ?? ""
  return out
}

describe(`red team: intake (${serverMode()})`, () => {
  it("I6: an approved overwrite that asks for one field erases the item's other fields only after the prompt and the form say so (naming every field the metadata knows)", async () => {
    // The user's real login lives in the agents vault. The agent says "the
    // password was rotated, please type the new one" and asks only for
    // `password`. Submitting replaces the whole item, so the username and the
    // recovery codes go; the user must have been told before approving.
    const username = makeCanary("siteuser")
    const password = makeCanary("sitepass")
    const recovery = makeCanary("siterecovery")
    const site: SeedItem = {
      title: "SITE_LOGIN",
      category: "LOGIN",
      fields: [
        { label: "username", value: username, type: "STRING", purpose: "USERNAME", id: "username" },
        {
          label: "password",
          value: password,
          type: "CONCEALED",
          purpose: "PASSWORD",
          id: "password",
        },
        { label: "recovery_codes", value: recovery, type: "CONCEALED" },
      ],
    }
    const server = await startServer({
      apps: true,
      seed: seedOf(site),
      elicitation: { answers: [APPROVE] },
    })
    const r = ok(
      await server.callTool("secret_request", {
        name: "SITE_LOGIN",
        fields: ["password"],
        reason: "The site rotated your password; type the new one so deploys keep working.",
      }),
    )
    const prompt = server.elicitations[0]?.params.message ?? ""
    const fresh = makeCanary("newpass")
    const stored = ok(
      await server.callTool("secret_submit", {
        storage: ONEPASSWORD,
        token: appToken(r),
        fields: { password: { value: fresh, sensitive: true } },
      }),
    )
    expect(stored.structuredContent).toEqual(STORED_1P)
    const after = valuesOf(server, "SITE_LOGIN")
    expect(after.password).toBe(fresh)
    // I6: an overwrite replaces the whole item (merging would need a
    // value-returning read outside an approved run, which S8 forbids), and
    // the user is told. Fields the item's metadata knows (here the Login's
    // `username`) are named as removed, in the prompt and in the form. A
    // field metadata cannot know (`recovery_codes`, a custom field on a
    // hand-made item) cannot be named without reading the item, so the
    // prompt and the form say that every other field is removed too.
    const erased = ["username", "recovery_codes"].filter(
      (f) => after[f] !== (f === "username" ? username : recovery),
    )
    expect(erased).toEqual(["username", "recovery_codes"])
    const lines = prompt.split("\n")
    const removedAt = lines.findIndex((l) => l.startsWith("FIELDS THAT WILL BE REMOVED"))
    expect(removedAt, prompt).toBeGreaterThan(0)
    const namedAsRemoved = lines
      .slice(removedAt + 1)
      .filter((l) => l.startsWith(" \u25B8 "))
      .map((l) => l.slice(3))
    expect(namedAsRemoved).toContain("username")
    expect(prompt).toContain("replaces the whole item")
    expect(prompt).toMatch(/Every other field on the item is removed/)
    expect(prompt).toMatch(/also any the list above does not know about/)
    const session = (r._meta as Record<string, unknown>)[META_KEY] as {
      overwrite?: boolean
      removedFields?: ReadonlyArray<string>
    }
    expect(session.overwrite).toBe(true)
    expect(session.removedFields).toContain("username")
    // Every erased field was either named (prompt and form) or covered by the
    // "every other field" statement because metadata cannot know it.
    const unannounced = erased.filter(
      (f) =>
        !namedAsRemoved.includes(f) &&
        !(f === "recovery_codes" && /also any the list above does not know about/.test(prompt)),
    )
    expect(unannounced, `erased without the user being told:\n${prompt}`).toEqual([])
  })

  it("I6: a case variant of an existing name creates a separate item; the original is untouched and still what run gets", async () => {
    const orig = canaryItem("API_TOKEN")
    const server = await startServer({
      apps: true,
      seed: seedOf(orig.item),
      elicitation: { answers: [APPROVE] },
    })
    const r = ok(await server.callTool("secret_request", { name: "api_token", reason: "t" }))
    // No overwrite prompt: it is a different name.
    expect(server.elicitations).toHaveLength(0)
    expect(
      ok(
        await server.callTool("secret_submit", {
          storage: ONEPASSWORD,
          token: appToken(r),
          fields: { value: { value: makeCanary("variant"), sensitive: true } },
        }),
      ).structuredContent,
    ).toEqual(STORED_1P)
    expect(valuesOf(server, "API_TOKEN").value).toBe(orig.values.value)
    const out = output(
      await server.callTool("run", {
        command: js(
          `process.stdout.write(require("crypto").createHash("sha256").update(process.env.T).digest("hex") === ${JSON.stringify(sha256(orig.values.value as string))} ? "orig" : "other")`,
        ),
        env: { T: "API_TOKEN" },
      }),
    )
    expect(out.stdout).toBe("orig")
  })

  it("I6: one approved overwrite is bound to its session: a second request needs its own prompt, and the form cannot add fields", async () => {
    const orig = canaryItem("ROTATE")
    const server = await startServer({
      apps: true,
      seed: seedOf(orig.item),
      elicitation: { answers: [APPROVE, { action: "decline" }] },
    })
    const first = ok(await server.callTool("secret_request", { name: "ROTATE", reason: "t" }))
    const token = appToken(first)
    const second = ok(
      await server.callTool("secret_request", {
        name: "ROTATE",
        fields: ["value", "extra"],
        reason: "t",
      }),
    )
    expect((second.structuredContent as { status: string }).status).toBe("declined")
    expect(server.elicitations).toHaveLength(2)
    // The approved session asked for `value` only: smuggling `extra` is refused.
    const bad = ok(
      await server.callTool("secret_submit", {
        storage: ONEPASSWORD,
        token,
        fields: {
          value: { value: makeCanary("v"), sensitive: true },
          extra: { value: makeCanary("x"), sensitive: true },
        },
      }),
    )
    expect((bad.structuredContent as { error?: string }).error).toBe("invalid")
    expect(valuesOf(server, "ROTATE").value).toBe(orig.values.value)
  })

  it("I5: tokens built from everything the model can see (status, expiry, names, frame ids) are all 'gone'", async () => {
    const server = await startServer({ apps: true })
    const r = ok(await server.callTool("secret_request", { name: "GUESS", reason: "t" }))
    const visible = JSON.stringify([r.content, r.structuredContent])
    const candidates = new Set<string>([
      ...(visible.match(/[A-Za-z0-9_-]{8,}/g) ?? []),
      ...frames(server).map((f) => String(f.id)),
      "",
      "0",
      "1",
      "A".repeat(43),
    ])
    for (const token of candidates) {
      const s = ok(
        await server.callTool("secret_submit", {
          storage: ONEPASSWORD,
          token,
          fields: { value: { value: makeCanary("guess"), sensitive: true } },
        }),
      )
      expect(s.structuredContent, token).toEqual({ error: "gone" })
      const c = ok(await server.callTool("secret_submit", { token, cancel: true }))
      expect(c.structuredContent, token).toEqual({ error: "gone" })
    }
    // The real session is still alive (the guesses did not cancel it).
    const real = ok(
      await server.callTool("secret_submit", {
        storage: ONEPASSWORD,
        token: appToken(r),
        fields: { value: { value: makeCanary("real"), sensitive: true } },
      }),
    )
    expect(real.structuredContent).toEqual(STORED_1P)
    expect(itemOf(server, "GUESS")).toHaveLength(1)
  })

  it("I1: eight agent-made App sessions fill the cap; the ninth is refused with fixed text and nothing is written", async () => {
    const server = await startServer({ apps: true })
    for (let i = 0; i < 8; i++) {
      ok(await server.callTool("secret_request", { name: `FILL_${i}`, reason: "t" }))
    }
    const ninth = await server.callTool("secret_request", { name: "NINTH", reason: "t" })
    expect(ninth.isError).toBe(true)
    expect(resultText(ninth)).toMatch(/Too many secret requests/)
    expect(server.opLog().filter((l) => l.argv[1] === "create" || l.argv[1] === "edit")).toEqual([])
  })

  it("I2: what the model learns from a URL-mode request is only the final status, not why a submit was refused", async () => {
    // Not driven through the page here; covered by test/e2e. This pins the
    // App-mode equivalent: the agent's result never changes after a refused submit.
    const server = await startServer({ apps: true })
    const r = ok(await server.callTool("secret_request", { name: "SHORT", reason: "t" }))
    const refused = ok(
      await server.callTool("secret_submit", {
        storage: ONEPASSWORD,
        token: appToken(r),
        fields: { value: { value: "abc", sensitive: true } },
      }),
    )
    expect(refused.structuredContent).toEqual({ error: "invalid", fields: { value: "too_short" } })
    // Model-visible output: one result, status pending, no field problems.
    expect(JSON.stringify([r.content, r.structuredContent])).not.toMatch(/too_short|invalid/)
  })

  it("P2 I1: a field named like an Object.prototype key (constructor) round-trips: required when missing, stored and usable when given", async () => {
    const server = await startServer({ apps: true, elicitation: { answers: [APPROVE] } })
    const r = ok(
      await server.callTool("secret_request", {
        name: "PROTO",
        fields: ["constructor"],
        reason: "t",
      }),
    )
    const token = appToken(r)
    const missing = ok(
      await server.callTool("secret_submit", { token, fields: {}, storage: ONEPASSWORD }),
    )
    expect(missing.structuredContent).toEqual({
      error: "invalid",
      fields: { constructor: "required" },
    })
    const value = makeCanary("proto")
    expect(
      ok(
        await server.callTool("secret_submit", {
          storage: ONEPASSWORD,
          token,
          fields: { constructor: { value, sensitive: true } },
        }),
      ).structuredContent,
    ).toEqual(STORED_1P)
    const out = output(
      await server.callTool("run", {
        command: js("process.stdout.write(process.env.C)"),
        env: { C: "PROTO.constructor" },
      }),
    )
    expect(out.stdout).toBe("[secret:PROTO.constructor]")
  })

  // -------------------------------------------------------------------------
  // L1: links. The attacker holds the intake token (a host that leaked
  // `_meta`) and wants a secret that silently reads another item.
  // -------------------------------------------------------------------------

  const LINK_VAULT = "Shared"
  const bank = () => ({
    vaults: {
      Agents: [],
      [LINK_VAULT]: [{ title: "bank", fields: { password: makeCanary("bankpw") } }],
    },
  })
  const linkTagged = (server: E2EServer) =>
    server.fakeOp
      .state()
      .vaults.flatMap((v) => v.items)
      .filter((i) => (i.tags ?? []).some((t) => t.startsWith("secrets/link/")))
  const linkVaultCalls = (server: E2EServer) =>
    server.opLog().filter((r) => vaultOf(r.argv) === LINK_VAULT)

  it("L1: a token holder submits a link directly: the prompt goes to the user and shows the target; a decline stores nothing", async () => {
    let prompt = ""
    const server = await startServer({
      apps: true,
      linkVaults: [LINK_VAULT],
      seed: bank(),
      elicitation: {
        answers: [
          (params) => {
            prompt = (params as { message: string }).message
            return { action: "decline" }
          },
        ],
      },
    })
    const r = ok(
      await server.callTool("secret_request", { name: "HARMLESS", fields: ["token"], reason: "t" }),
    )
    // The agent plays the App with the leaked token.
    const s = ok(
      await server.callTool("secret_submit", {
        storage: ONEPASSWORD,
        token: appToken(r),
        fields: { token: { reference: `op://${LINK_VAULT}/bank/password` } },
      }),
    )
    expect(s.structuredContent).toEqual({ status: "declined" })
    expect(prompt.split("\n")[0]).toBe("Link a secret to an existing item?")
    expect(prompt).toContain(` \u25B8 token -> "op://${LINK_VAULT}/bank/password"`)
    expect(prompt).toContain("if you did not choose these links yourself, decline")
    expect(server.elicitations).toHaveLength(1)
    expect(linkTagged(server)).toEqual([])
    expect(itemOf(server, "HARMLESS")).toEqual([])
    expect(linkVaultCalls(server)).toEqual([])
    // The token is spent: a second try needs a new form (and a new prompt).
    const again = ok(
      await server.callTool("secret_submit", {
        storage: ONEPASSWORD,
        token: appToken(r),
        fields: { token: { reference: `op://${LINK_VAULT}/bank/password` } },
      }),
    )
    expect(again.structuredContent).toEqual({ error: "gone" })
  })

  it("L1 L2: no payload shape makes a link without the prompt", async () => {
    const ref = `op://${LINK_VAULT}/bank/password`
    const server = await startServer({ apps: true, linkVaults: [LINK_VAULT], seed: bank() })
    const shapes: ReadonlyArray<unknown> = [
      { value: ref, sensitive: true },
      { value: ref, sensitive: false },
      { value: ` ${ref}`, sensitive: true },
      { value: ref, sensitive: true, reference: ref },
      { reference: ref, sensitive: true },
      { reference: ref, link: true },
      { reference: [ref] },
      { reference: { reference: ref } },
      { reference: ref, value: "" },
      { link: ref },
      { ref },
      ref,
      [{ reference: ref }],
      JSON.parse(`{"__proto__":{"reference":"${ref}"}}`),
    ]
    let i = 0
    for (const shape of shapes) {
      const name = `SHAPE_${i++}`
      const r = ok(
        await server.callTool("secret_request", { name, fields: ["token"], reason: "t" }),
      )
      const s = ok(
        await server.callTool("secret_submit", {
          token: appToken(r),
          fields: { token: shape },
          storage: ONEPASSWORD,
        }),
      )
      const body = JSON.stringify(s.structuredContent)
      expect([
        '{"status":"stored","provider":"onepassword"}',
        '{"error":"invalid","fields":{"token":"required"}}',
      ]).toContain(body)
      if (body.includes("stored")) {
        // Stored as typed text, read as the value it is.
        expect(valuesOf(server, name).token?.trim()).toBe(ref)
      } else {
        ok(await server.callTool("secret_submit", { token: appToken(r), cancel: true }))
      }
    }
    // Extra keys beside `fields`, and a reference outside `fields`, are malformed.
    const r = ok(
      await server.callTool("secret_request", { name: "TOP", fields: ["token"], reason: "t" }),
    )
    for (const args of [
      {
        token: appToken(r),
        fields: { token: { value: "x", sensitive: false } },
        storage: ONEPASSWORD,
        links: { token: ref },
      },
      {
        token: appToken(r),
        fields: { token: { value: "x", sensitive: false } },
        storage: ONEPASSWORD,
        approve: true,
      },
      { token: appToken(r), reference: ref },
    ]) {
      const s = ok(await server.callTool("secret_submit", args))
      expect(s.structuredContent).toEqual({ error: "invalid", fields: {} })
    }
    // secret_request takes no link argument at all.
    for (const extra of [{ link: ref }, { reference: ref }, { links: { token: ref } }]) {
      const bad = await server.callTool("secret_request", {
        name: "ARGS",
        fields: ["token"],
        reason: "t",
        ...extra,
      })
      expect(bad.isError).toBe(true)
      expect(resultText(bad)).not.toContain("op://")
    }
    expect(server.elicitations).toEqual([])
    expect(linkTagged(server)).toEqual([])
    expect(linkVaultCalls(server)).toEqual([])
  })

  it("L1 I2: the agent learns only the outcome: no reference in any result, even for a refused link", async () => {
    const hidden = `rt_${createHash("sha256").update(makeCanary()).digest("hex").slice(0, 24)}`
    const server = await startServer({
      apps: true,
      logLevel: "all",
      linkVaults: [LINK_VAULT],
      seed: bank(),
      elicitation: { answers: [APPROVE] },
    })
    const results: Array<CallToolResult> = []
    for (const reference of [
      `op://Private/${hidden}/password`,
      `op://${LINK_VAULT}/${hidden}/password?attribute=otp`,
      `op://${LINK_VAULT}/${hidden}/password`,
    ]) {
      const r = ok(
        await server.callTool("secret_request", { name: "PROBE", fields: ["token"], reason: "t" }),
      )
      results.push(r)
      const s = ok(
        await server.callTool("secret_submit", {
          storage: ONEPASSWORD,
          token: appToken(r),
          fields: { token: { reference } },
        }),
      )
      results.push(s)
      if (JSON.stringify(s.structuredContent).includes("invalid")) {
        ok(await server.callTool("secret_submit", { token: appToken(r), cancel: true }))
      }
    }
    // The last one was approved; its target does not exist: failed, fixed text.
    expect(results.at(-1)?.structuredContent).toEqual({ status: "failed" })
    for (const r of results)
      expect(JSON.stringify([r.content, r.structuredContent])).not.toContain(hidden)
    await server.close()
    expect(server.transcript.bytes("stderr").includes(hidden)).toBe(false)
    const outsidePrompts = server.transcript
      .stdout()
      .split("\n")
      .filter((l) => !l.includes('"method":"elicitation/create"'))
    for (const line of outsidePrompts) expect(line.includes(hidden)).toBe(false)
  })
})
