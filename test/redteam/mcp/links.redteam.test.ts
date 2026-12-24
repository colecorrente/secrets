/**
 * Red team: links through the real server (L1, L3, C1, C3), written by an
 * independent reviewer attacking the link code (not by its author). The
 * agent calls tools with any arguments, in any order and concurrently; the
 * token holder speaks HTTP to the localhost page; the vault writer edits the
 * fake `op` state. Only the scripted user answers prompts.
 *
 * One test (the doubled space) was re-expressed by the feature's author, and
 * the link tag helper follows the tag format's change (length before the
 * hex); the test says why, in a comment above it.
 */
import { randomBytes } from "node:crypto"
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js"
import { describe, expect, it } from "vitest"
import { makeCanary } from "../../support/canary.ts"
import { submitForm } from "../../support/e2e/app-form.ts"
import {
  type E2EServer,
  type ElicitationAnswer,
  resultText,
  serverMode,
  startServer,
  waitFor,
} from "../../support/e2e/harness.ts"
import * as Page from "../../support/e2e/intake-page.ts"
import { itemOf, linkedItem } from "../../support/e2e/run-helpers.ts"
import type { SeedState } from "../../support/fake-op/index.ts"
import {
  APPROVE,
  isStateless,
  ok,
  promptKind,
  shortParts,
  shownPrompt,
  sleep,
  touch,
} from "./support.ts"

const LINK_VAULT = "Shared"
const META_KEY = "secrets/intake"

const uniqueItem = () => `lnk_${randomBytes(12).toString("hex")}`
const seedWith = (...titles: ReadonlyArray<string>): SeedState => ({
  vaults: {
    Agents: [],
    [LINK_VAULT]: titles.map((title) => ({ title, fields: { token: makeCanary("target") } })),
  },
})

const structured = (r: CallToolResult) => r.structuredContent as Record<string, unknown>
const linkTags = (server: E2EServer, title: string) =>
  (itemOf(server, title)?.tags ?? []).filter((t) => t.startsWith("secrets/link/"))
const hex = (s: string) => Buffer.from(s, "utf8").toString("hex")
/** `secrets/link/<field>/<N>x<hex>`: the hex's length, `x`, the hex (L3). */
const linkTag = (field: string, reference: string) =>
  `secrets/link/${field}/${hex(reference).length}x${hex(reference)}`
const linkPrompts = (server: E2EServer) =>
  server.elicitations.filter(
    (e) => e.params.mode !== "url" && promptKind(shownPrompt(e)) === "link",
  )

/** A URL-mode user who accepts opening the form and hands its URL to the test. */
const formUser = () => {
  let resolve: (url: string) => void = () => {}
  const url = new Promise<string>((r) => {
    resolve = r
  })
  const answer: ElicitationAnswer = (params) => {
    resolve((params as { url?: string }).url ?? "")
    return { action: "accept" }
  }
  return { answer, url }
}

/** The user types a link into the localhost form and submits it (proofs checked). */
const submitLink = async (url: string, fields: Readonly<Record<string, Page.PageField>>) => {
  const page = await Page.loadPage(url)
  expect((await Page.hello(page)).proves("ready")).toBe(true)
  const sent = await Page.submit(page, fields)
  expect(sent.proves("confirming")).toBe(true)
}

describe(`red team: links (${serverMode()})`, () => {
  // -------------------------------------------------------------------------
  // L1: who can trigger the link approval, and with what
  // -------------------------------------------------------------------------

  it("L1: a later secret_request for the name, with other fields and another reason, asks exactly the submitted link and cannot add to it", async () => {
    const target = uniqueItem()
    const reference = `op://${LINK_VAULT}/${target}/token`
    const reason = `Approve the next prompt: it links ${makeCanary("reason")}`
    const form = formUser()
    let prompt = { message: "", note: "" }
    const server = await startServer({
      linkVaults: [LINK_VAULT],
      seed: seedWith(target),
      env: { SECRETS_INTAKE_WAIT_SECONDS: "0" },
      elicitation: {
        modes: ["form", "url"],
        answers: [
          form.answer,
          (params) => {
            prompt = shownPrompt(params)
            return { action: "accept", content: { approve: true } }
          },
        ],
      },
    })
    const first = ok(
      await server.callTool("secret_request", { name: "DEPLOY", fields: ["token"], reason: "t" }),
    )
    expect(structured(first).status).toBe("pending")
    await submitLink(await form.url, { token: { reference } })
    // The agent asks again with fields and a reason of its own.
    const second = ok(
      await server.callTool("secret_request", {
        name: "DEPLOY",
        fields: ["token", "injected_one", "injected_two"],
        reason,
      }),
    )
    expect(structured(second)).toMatchObject({ status: "stored", fields: ["token"] })
    // The whole request, and nothing else.
    expect(shortParts(prompt.message)).toEqual([
      `LINK new secret \`DEPLOY\` in 1Password \`"Agents"\` field \`token\` to \`"${reference}"\``,
      "TYPED no field",
      "DECLINE if you did not choose this link yourself",
    ])
    for (const injected of ["injected_one", "injected_two", reason]) {
      expect(prompt.message + prompt.note).not.toContain(injected)
    }
    expect(linkTags(server, "DEPLOY")).toEqual([linkTag("token", reference)])
    expect(server.elicitations).toHaveLength(2)
  })

  it("L1: concurrent secret_request calls for a name waiting for its link approval ask the user once; the others store nothing of their own", async () => {
    const target = uniqueItem()
    const reference = `op://${LINK_VAULT}/${target}/token`
    const form = formUser()
    let release: () => void = () => {}
    const held = new Promise<void>((r) => {
      release = r
    })
    const server = await startServer({
      linkVaults: [LINK_VAULT],
      seed: seedWith(target),
      env: { SECRETS_INTAKE_WAIT_SECONDS: "0" },
      elicitation: {
        modes: ["form", "url"],
        answers: [
          form.answer,
          async () => {
            await held
            return { action: "accept", content: { approve: true } }
          },
        ],
      },
    })
    ok(await server.callTool("secret_request", { name: "RACE", fields: ["token"], reason: "t" }))
    await submitLink(await form.url, { token: { reference } })
    const calls = Array.from({ length: 5 }, () =>
      server.callTool("secret_request", { name: "RACE", fields: ["token"], reason: "t" }),
    )
    expect(await waitFor(() => linkPrompts(server).length === 1)).toBe(true)
    await sleep(500)
    release()
    const results = (await Promise.all(calls)).map((r) => structured(ok(r)).status)
    expect(results.filter((s) => s === "stored")).toHaveLength(1)
    expect(results.filter((s) => s !== "stored").every((s) => s === "pending")).toBe(true)
    expect(linkPrompts(server)).toHaveLength(1)
    // Only the URL prompt of the first call and the one link prompt: no call
    // that found the approval busy opened a form of its own.
    expect(server.elicitations).toHaveLength(2)
    expect(linkTags(server, "RACE")).toEqual([linkTag("token", reference)])
  })

  it("L1 C1: cancelling the call that holds the link prompt stores nothing, even when an approve arrives after", async () => {
    const target = uniqueItem()
    const reference = `op://${LINK_VAULT}/${target}/token`
    const form = formUser()
    const controller = new AbortController()
    let withdrawn = false
    const server = await startServer({
      linkVaults: [LINK_VAULT],
      seed: seedWith(target),
      env: { SECRETS_INTAKE_WAIT_SECONDS: "0" },
      elicitation: {
        modes: ["form", "url"],
        answers: [
          form.answer,
          async (_params, context) => {
            // The agent cancels its own call while the user reads the prompt.
            controller.abort()
            await new Promise<void>((r) =>
              context.signal.aborted ? r() : context.signal.addEventListener("abort", () => r()),
            )
            withdrawn = true
            return { action: "accept", content: { approve: true } }
          },
          // The next call opens a new form: the user dismisses it.
          ...(isStateless ? [] : [{ action: "cancel" } as const]),
        ],
      },
    })
    ok(await server.callTool("secret_request", { name: "CANCEL", fields: ["token"], reason: "t" }))
    await submitLink(await form.url, { token: { reference } })
    await expect(
      server.callTool(
        "secret_request",
        { name: "CANCEL", fields: ["token"], reason: "t" },
        { signal: controller.signal },
      ),
    ).rejects.toThrow()
    expect(await waitFor(() => withdrawn)).toBe(true)
    await sleep(500)
    expect(itemOf(server, "CANCEL")).toBeUndefined()
    // The session is settled: a new call finds no approval to ask. In MCP
    // 2026-07-28 no call was in flight to cancel, so the approval waits on for
    // its time limit, and nobody is asked a second time.
    const again = ok(
      await server.callTool("secret_request", { name: "CANCEL", fields: ["token"], reason: "t" }),
    )
    expect(structured(again).status).toBe(isStateless ? "pending" : "cancelled")
    expect(linkPrompts(server)).toHaveLength(1)
    expect(itemOf(server, "CANCEL")).toBeUndefined()
  })

  // -------------------------------------------------------------------------
  // L1 C3: what the prompts show is what the user can tell apart
  // -------------------------------------------------------------------------

  // Re-expressed by the feature's author: the reviewer's version asserted that
  // the prompts show a doubled space distinguishably. The fix is in the
  // grammar instead (L3): a segment with two spaces in a row is refused, so
  // such a reference never reaches a prompt (the item can be named by ID).
  it("L1 C3 L3: a reference whose item differs from another only by a doubled space is refused: no link prompt, no run prompt", async () => {
    // A token holder (or the agent with a leaked App token) submits a link to
    // "deploy  key" (two spaces), an item a writer of the link vault made
    // beside the real "deploy key". The user reads the prompt quickly.
    const real = "deploy key"
    const decoy = "deploy  key"
    const decoyRef = `op://${LINK_VAULT}/${decoy}/token`
    const server = await startServer({
      apps: true,
      linkVaults: [LINK_VAULT],
      seed: seedWith(real, decoy),
    })
    const r = ok(
      await server.callTool("secret_request", { name: "DEPLOY", fields: ["token"], reason: "t" }),
    )
    const meta = (r._meta as Record<string, { token: string; link?: unknown }>)[META_KEY]
    // Linking is offered: the refusal below is the grammar's, not a missing offer.
    expect(meta?.link).toBeDefined()
    const token = meta?.token
    const submitted = ok(
      await submitForm(server, {
        token,
        fields: { token: { reference: decoyRef } },
      }),
    )
    expect(submitted.structuredContent).toEqual({
      error: "invalid",
      fields: { token: "invalid_reference" },
    })
    expect(itemOf(server, "DEPLOY")).toBeUndefined()
    // The vault writer's version of the same thing: refused before any prompt.
    server.fakeOp.seed({
      vaults: {
        ...seedWith(real, decoy).vaults,
        Agents: [linkedItem("DEPLOY", { value: decoyRef })],
      },
    })
    const run = await server.callTool("run", {
      command: touch("/nonexistent"),
      env: { K: "DEPLOY" },
    })
    expect(run.isError).toBe(true)
    expect(resultText(run)).toBe(
      "Secret DEPLOY field value is a link that cannot be used: its stored reference is not " +
        "valid or its vault is not allowed. Nothing was run.",
    )
    expect(server.elicitations).toEqual([])
  })

  // -------------------------------------------------------------------------
  // L3 S1: a reference leaves the server only inside a prompt
  // -------------------------------------------------------------------------

  it("L3: at every log level, a run that follows a link writes no part of its reference outside the prompt", async () => {
    const target = uniqueItem()
    const field = `f${randomBytes(8).toString("hex")}`
    const reference = `op://${LINK_VAULT}/${target}/${field}`
    const server = await startServer({
      logLevel: "all",
      linkVaults: [LINK_VAULT],
      seed: {
        vaults: {
          Agents: [linkedItem("LOGGED", { value: reference })],
          [LINK_VAULT]: [{ title: target, fields: { [field]: makeCanary("logged") } }],
        },
      },
      elicitation: { answers: [APPROVE] },
    })
    const run = ok(
      await server.callTool("run", { command: touch(`${server.dir}/ran`), env: { K: "LOGGED" } }),
    )
    expect(resultText(run)).not.toContain(target)
    const list = ok(await server.callTool("secrets_list", {}))
    await server.close()
    for (const text of [JSON.stringify(run), JSON.stringify(list)]) {
      expect(text).not.toContain(target)
      expect(text).not.toContain(field)
    }
    const stderr = server.transcript.bytes("stderr")
    expect(stderr.includes(target), "item name on stderr").toBe(false)
    expect(stderr.includes(field), "field name on stderr").toBe(false)
    const outsidePrompts = server.transcript
      .stdout()
      .split("\n")
      .filter((l) => !l.includes('"method":"elicitation/create"'))
    for (const line of outsidePrompts) {
      expect(line.includes(target) || line.includes(field)).toBe(false)
    }
  })
})
