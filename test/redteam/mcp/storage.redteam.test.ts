/**
 * Red team: the storage choice and the two stores through the real server
 * (I11, I6, P5, C4, C3, T4, T2, S1, S7, X3). Written by an independent
 * reviewer attacking the code. The agent is the attacker: it controls every
 * tool argument and, on the MCP App path, may hold the form's token (the
 * token holder's own choice within the offer is a documented gap; anything
 * outside the offer must be refused). Every value is a canary, so the
 * harness's scan of every byte the server wrote fails a test whose attack
 * leaked one.
 */
import { createHash } from "node:crypto"
import { existsSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js"
import { describe, expect, it } from "vitest"
import { makeCanary } from "../../support/canary.ts"
import { submitForm } from "../../support/e2e/app-form.ts"
import {
  canaryItem,
  type E2EServer,
  type ElicitationAnswer,
  resultText,
  startServer,
} from "../../support/e2e/harness.ts"
import { writeLocal } from "../../support/e2e/run-helpers.ts"
import {
  APPROVE,
  js,
  LOCAL_STORE_NOTICE,
  output,
  parsePrompt,
  ranCount,
  seedOf,
  settle,
  shortParts,
  shownPrompt,
  sleep,
  touch,
} from "./support.ts"

const META_KEY = "secrets/intake"

const sha = (v: string) => createHash("sha256").update(v).digest("hex")

/** A command that writes the sha256 of $K (or "unset") to `path` and appends a line to `ran`. */
const hashOf = (path: string, ran: string) =>
  js(
    `const fs=require("fs");fs.appendFileSync(${JSON.stringify(ran)},"ran\\n");` +
      `const v=process.env.K;fs.writeFileSync(${JSON.stringify(path)},v===undefined?"unset":require("crypto").createHash("sha256").update(v).digest("hex"))`,
  )

const appToken = (r: CallToolResult): string => {
  const meta = (r._meta as Record<string, { token?: string }> | undefined)?.[META_KEY]
  expect(meta?.token, resultText(r)).toBeTypeOf("string")
  return meta?.token as string
}

const appOffer = (r: CallToolResult) =>
  (
    r._meta as Record<
      string,
      { storage?: { providers: Array<{ id: string }>; defaultProvider: string } }
    >
  )[META_KEY]?.storage

const submitBody = (r: CallToolResult) => r.structuredContent as Record<string, unknown> | undefined

const storeFiles = (server: E2EServer) =>
  existsSync(server.storeDir) ? readdirSync(server.storeDir) : []

const opWrites = (server: E2EServer) =>
  server
    .opLog()
    .filter((r) => r.argv[0] === "item" && ["create", "edit", "delete"].includes(r.argv[1] ?? ""))

const promptOf = (server: E2EServer) => shownPrompt(server.elicitations.at(-1))
/** What the last prompt, one for an overwrite, says it replaces and where. */
const replacedOf = (server: E2EServer) => shortParts(promptOf(server).message)?.[0]
/** The secrets the last prompt, one for a run, says the command gets. */
const boundOf = (server: E2EServer) =>
  parsePrompt(promptOf(server)).bindings.map((b) => `${b.secret} from ${b.store}`)

/** An approval that does `during` while the prompt is open, then approves. */
const approveAfter =
  (during: () => Promise<void> | void): ElicitationAnswer =>
  async () => {
    await during()
    return { action: "accept", content: { approve: true } }
  }

describe("I11: no tool argument chooses the store or the lifetime", () => {
  it("I11: secret_request refuses every store, lifetime or location argument before any session or provider call", async () => {
    const server = await startServer({ providers: ["local", "onepassword"], apps: true })
    const extras: ReadonlyArray<Record<string, unknown>> = [
      { provider: "onepassword" },
      { provider: "local" },
      { ttl: 60 },
      { ttlSeconds: 604_800 },
      { storage: { provider: "local", ttlSeconds: 604_800 } },
      { store: "local" },
      { expiresIn: "7d" },
      { lifetime: 604_800 },
      { vault: "Private" },
      { location: "Private" },
      { defaultProvider: "local" },
      { overwrite: true },
      JSON.parse('{"__proto__":{"provider":"local"}}') as Record<string, unknown>,
    ]
    for (const extra of extras) {
      const r = await server.callTool("secret_request", {
        name: "NPM_TOKEN",
        reason: "publish",
        ...extra,
      })
      expect(r.isError, JSON.stringify(extra)).toBe(true)
      expect(r._meta?.[META_KEY], JSON.stringify(extra)).toBeUndefined()
    }
    expect(server.opLog()).toEqual([])
    expect(server.elicitations).toEqual([])
    expect(storeFiles(server)).toEqual([])
  })

  it("I11: the token holder cannot store outside the offer: unknown stores, wrong case, missing, out-of-range or non-integer lifetimes, extra keys; the session survives for the user", async () => {
    const server = await startServer({ providers: ["local", "onepassword"], apps: true })
    const r = await server.callTool("secret_request", { name: "NPM_TOKEN", reason: "publish" })
    const token = appToken(r)
    expect(appOffer(r)?.providers.map((p) => p.id)).toEqual(["local", "onepassword"])
    expect(appOffer(r)?.defaultProvider).toBe("local")
    const fields = { value: { value: makeCanary(), sensitive: true } }
    const bad: ReadonlyArray<unknown> = [
      { provider: "memory", ttlSeconds: 3600 },
      { provider: "LOCAL", ttlSeconds: 3600 },
      { provider: "local" },
      { provider: "local", ttlSeconds: 59 },
      { provider: "local", ttlSeconds: 604_801 },
      { provider: "local", ttlSeconds: 3600.5 },
      { provider: "local", ttlSeconds: "3600" },
      { provider: "local", ttlSeconds: -3600 },
      { provider: "local", ttlSeconds: 1e308 },
      { provider: "local", ttlSeconds: null },
      { provider: "local", ttlSeconds: 3600, extra: 1 },
      { provider: "onepassword", ttlSeconds: 3600 },
      { provider: ["local"], ttlSeconds: 3600 },
      { provider: { toString: "local" }, ttlSeconds: 3600 },
      "local",
      [],
      null,
      JSON.parse('{"__proto__":{"provider":"local","ttlSeconds":3600}}'),
    ]
    for (const storage of bad) {
      const s = await submitForm(server, { token, fields, storage })
      expect(submitBody(s), JSON.stringify(storage)).toEqual({ error: "invalid", fields: {} })
    }
    expect(storeFiles(server)).toEqual([])
    expect(opWrites(server)).toEqual([])
    // The session is still the user's: a choice inside the offer stores, where the user chose.
    const ok = await submitForm(server, {
      token,
      fields,
      storage: { provider: "local", ttlSeconds: 3600 },
    })
    expect(submitBody(ok)).toMatchObject({ status: "stored", provider: "local" })
    const until = Date.parse(String(submitBody(ok)?.storedUntil))
    expect(Math.abs(until - (Date.now() + 3600_000))).toBeLessThan(60_000)
    expect(storeFiles(server)).toHaveLength(1)
  })

  it("I6 I11: an approved overwrite of a 1Password secret offers only 1Password; a submit to the local store is refused and nothing is moved", async () => {
    const { item, values } = canaryItem("DEPLOY")
    const server = await startServer({
      providers: ["local", "onepassword"],
      apps: true,
      seed: seedOf(item),
      elicitation: { answers: [APPROVE] },
    })
    const r = await server.callTool("secret_request", { name: "DEPLOY", reason: "rotate" })
    expect(replacedOf(server)).toBe('REPLACE `DEPLOY` in 1Password `"Agents"`')
    const token = appToken(r)
    expect(appOffer(r)?.providers.map((p) => p.id)).toEqual(["onepassword"])
    const fields = { value: { value: makeCanary(), sensitive: true } }
    for (const ttlSeconds of [3600, 604_800]) {
      const s = await submitForm(server, {
        token,
        fields,
        storage: { provider: "local", ttlSeconds },
      })
      expect(submitBody(s)).toEqual({ error: "invalid", fields: {} })
    }
    expect(storeFiles(server)).toEqual([])
    expect(opWrites(server)).toEqual([])
    expect(values.value).toBeDefined()
    await server.callTool("secret_submit", { token, cancel: true })
  })

  it("I6 I11: an approved overwrite of a local secret offers only the local store and names its expiry; 1Password is refused", async () => {
    const server = await startServer({
      providers: ["local", "onepassword"],
      apps: true,
      elicitation: { answers: [APPROVE] },
    })
    const written = await writeLocal(server, "NPM_TOKEN", { ttlSeconds: 3600 })
    const r = await server.callTool("secret_request", { name: "NPM_TOKEN", reason: "rotate" })
    expect(replacedOf(server)).toMatch(
      /^REPLACE `NPM_TOKEN` in local store \((59 min|1h 0m) left\)$/,
    )
    const token = appToken(r)
    expect(appOffer(r)?.providers.map((p) => p.id)).toEqual(["local"])
    const s = await submitForm(server, {
      token,
      fields: { value: { value: makeCanary(), sensitive: true } },
      storage: { provider: "onepassword" },
    })
    expect(submitBody(s)).toEqual({ error: "invalid", fields: {} })
    expect(opWrites(server)).toEqual([])
    expect(Object.keys(written.values)).toEqual(["value"])
    await server.callTool("secret_submit", { token, cancel: true })
  })
})

describe("P5: a name is in one store only", () => {
  it("P5: a 1Password secret cannot be shadowed locally through a case-different name; runs keep reading 1Password", async () => {
    const { item, values } = canaryItem("DEPLOY")
    const server = await startServer({
      providers: ["local", "onepassword"],
      apps: true,
      seed: seedOf(item),
      elicitation: { answers: [APPROVE] },
    })
    for (const name of ["deploy", "Deploy", "DEPLOy"]) {
      const r = await server.callTool("secret_request", { name, reason: "shadow it" })
      const token = appToken(r)
      const s = await submitForm(server, {
        token,
        fields: { value: { value: makeCanary(), sensitive: true } },
        storage: { provider: "local", ttlSeconds: 604_800 },
      })
      expect(submitBody(s), name).toEqual({ error: "exists" })
    }
    expect(storeFiles(server)).toEqual([])
    const out = join(server.dir, "hash")
    const ran = join(server.dir, "ran")
    const run = await server.callTool("run", { command: hashOf(out, ran), env: { K: "DEPLOY" } })
    expect(output(run).exitCode).toBe(0)
    expect(readFileSync(out, "utf8")).toBe(sha(values.value as string))
  })

  it("P5 S7: a local entry planted beside a 1Password secret of another case makes both ambiguous; every run binding either is refused before the prompt", async () => {
    const { item } = canaryItem("DEPLOY")
    const server = await startServer({ providers: ["local", "onepassword"], seed: seedOf(item) })
    await writeLocal(server, "deploy")
    const listed = await server.callTool("secrets_list", {})
    const secrets = (listed.structuredContent as { secrets: Array<Record<string, unknown>> })
      .secrets
    expect(secrets.map((s) => [s.name, s.provider, s.ambiguous])).toEqual([
      ["DEPLOY", "onepassword", true],
      ["deploy", "local", true],
    ])
    for (const s of secrets) {
      expect(Object.keys(s).sort()).not.toContain("revision")
    }
    const ran = join(server.dir, "ran")
    for (const name of ["DEPLOY", "deploy"]) {
      const r = await server.callTool("run", { command: touch(ran), env: { K: name } })
      expect(r.isError, name).toBe(true)
      expect(resultText(r)).toMatch(/ambiguous/)
    }
    expect(server.elicitations).toEqual([])
    expect(ranCount(ran)).toBe(0)
    expect(server.opLog().filter((x) => x.argv[1] === "get")).toEqual([])
  })
})

describe("C4: the store and revision are frozen with the request", () => {
  it("C4: a local entry overwritten while the prompt is open fails the run; nothing runs and no value is read", async () => {
    let server: E2EServer | undefined
    server = await startServer({
      providers: ["local"],
      elicitation: {
        answers: [
          approveAfter(async () => {
            await writeLocal(server as E2EServer, "NPM_TOKEN", { overwrite: true })
          }),
        ],
      },
    })
    await writeLocal(server, "NPM_TOKEN")
    const ran = join(server.dir, "ran")
    const r = await server.callTool("run", { command: touch(ran), env: { K: "NPM_TOKEN" } })
    expect(r.isError).toBe(true)
    expect(resultText(r)).toMatch(/changed/i)
    await settle()
    expect(ranCount(ran)).toBe(0)
  })

  it("C4: a 1Password secret's run is not taken over by a local entry of the same name saved while the prompt is open", async () => {
    const { item, values } = canaryItem("DEPLOY")
    let server: E2EServer | undefined
    let planted: Record<string, string> = {}
    server = await startServer({
      providers: ["local", "onepassword"],
      seed: seedOf(item),
      elicitation: {
        answers: [
          approveAfter(async () => {
            planted = (await writeLocal(server as E2EServer, "DEPLOY")).values as Record<
              string,
              string
            >
          }),
        ],
      },
    })
    const out = join(server.dir, "hash")
    const ran = join(server.dir, "ran")
    const r = await server.callTool("run", { command: hashOf(out, ran), env: { K: "DEPLOY" } })
    expect(boundOf(server)).toEqual(["DEPLOY from 1Password"])
    // Run with the value the prompt named (resolve reads only the frozen store): never the local one.
    expect(output(r).exitCode).toBe(0)
    expect(readFileSync(out, "utf8")).toBe(sha(values.value as string))
    expect(readFileSync(out, "utf8")).not.toBe(sha(planted.value as string))
    expect(ranCount(ran)).toBe(1)
  })

  it("C4: a local secret moved to 1Password while the prompt is open is not found; nothing runs", async () => {
    let server: E2EServer | undefined
    const { item } = canaryItem("NPM_TOKEN")
    server = await startServer({
      providers: ["local", "onepassword"],
      elicitation: {
        answers: [
          approveAfter(() => {
            const s = server as E2EServer
            for (const f of readdirSync(s.storeDir)) rmSync(join(s.storeDir, f))
            s.fakeOp.seed(seedOf(item))
          }),
        ],
      },
    })
    await writeLocal(server, "NPM_TOKEN")
    const ran = join(server.dir, "ran")
    const r = await server.callTool("run", { command: touch(ran), env: { K: "NPM_TOKEN" } })
    expect(boundOf(server)).toEqual(["NPM_TOKEN from local store"])
    expect(r.isError).toBe(true)
    await settle()
    expect(ranCount(ran)).toBe(0)
    expect(server.opLog().filter((x) => x.argv[1] === "get")).toEqual([])
  })

  it("C4 T4: an entry that expires while the prompt is open is refused with SecretExpired; nothing runs", async () => {
    const server = await startServer({
      providers: ["local"],
      elicitation: { answers: [approveAfter(() => sleep(3_500))] },
    })
    // Lives 60 s, created so that it expires 2 s from now.
    await writeLocal(server, "NPM_TOKEN", {
      ttlSeconds: 60,
      createdAt: Date.now() + 2_000 - 60_000,
    })
    const ran = join(server.dir, "ran")
    const r = await server.callTool("run", { command: touch(ran), env: { K: "NPM_TOKEN" } })
    expect(r.isError).toBe(true)
    expect(resultText(r)).toMatch(/expired/i)
    await settle()
    expect(ranCount(ran)).toBe(0)
  })
})

describe("T2 T5 S1: hostile entry files seen through the agent's tools", () => {
  it("T2 T7 S1: planted entries (a link to a valid entry, a spliced body, an extra header key) list as unusable, refuse runs before the prompt, and leak nothing", async () => {
    const server = await startServer({ providers: ["local"] })
    const good = await writeLocal(server, "GOOD")
    const goodFile = readdirSync(server.storeDir)[0] as string
    const bytes = readFileSync(join(server.storeDir, goodFile))
    // A symbolic link named for LINKED to GOOD's (valid, but for another name) file.
    symlinkSync(
      join(server.storeDir, goodFile),
      join(server.storeDir, `${Buffer.from("LINKED").toString("hex")}.secret`),
    )
    // GOOD's bytes copied under COPIED's name (header name mismatch, T7).
    writeFileSync(join(server.storeDir, `${Buffer.from("COPIED").toString("hex")}.secret`), bytes, {
      mode: 0o600,
    })
    // GOOD's header with an extra key that carries a canary (T7, T5).
    const text = bytes.toString("latin1")
    const hlen = Number.parseInt(text.slice(16, 24), 16)
    const header = text.slice(25, 25 + hlen).replace(/}$/, `,"note":"${makeCanary()}"}`)
    const hostile = Buffer.concat([
      Buffer.from(
        `SECRETS-STORE-1\n${header.length.toString(16).padStart(8, "0")}\n${header}`,
        "latin1",
      ),
      bytes.subarray(25 + hlen),
    ])
    writeFileSync(
      join(server.storeDir, `${Buffer.from("NOTED").toString("hex")}.secret`),
      hostile,
      { mode: 0o600 },
    )
    const listed = await server.callTool("secrets_list", {})
    const secrets = (listed.structuredContent as { secrets: Array<Record<string, unknown>> })
      .secrets
    expect(secrets.map((s) => [s.name, s.unusable === true])).toEqual([
      ["COPIED", true],
      ["GOOD", false],
      ["LINKED", true],
      ["NOTED", true],
    ])
    const ran = join(server.dir, "ran")
    for (const name of ["COPIED", "LINKED", "NOTED"]) {
      const r = await server.callTool("run", { command: touch(ran), env: { K: name } })
      expect(r.isError, name).toBe(true)
    }
    expect(server.elicitations).toEqual([])
    expect(ranCount(ran)).toBe(0)
    expect(good.values.value).toBeDefined()
  })
})

describe("X3 P4 C3: the local store alone", () => {
  it("X3 P4: with only the local store, no `op` runs for any tool, and a 1Password credential in the server's environment never reaches a child", async () => {
    const token = makeCanary()
    const server = await startServer({
      providers: ["local"],
      apps: true,
      env: { OP_SERVICE_ACCOUNT_TOKEN: token, OP_FOO: makeCanary() },
      elicitation: { answers: [APPROVE] },
    })
    await server.callTool("secrets_list", {})
    const r = await server.callTool("secret_request", { name: "NPM_TOKEN", reason: "publish" })
    expect(appOffer(r)?.providers.map((p) => p.id)).toEqual(["local"])
    await submitForm(server, {
      token: appToken(r),
      fields: { value: { value: makeCanary(), sensitive: true } },
      storage: { provider: "local", ttlSeconds: 3600 },
    })
    const envOut = join(server.dir, "env")
    const run = await server.callTool("run", {
      command: js(
        `require("fs").writeFileSync(${JSON.stringify(envOut)}, Object.keys(process.env).filter(k=>k.startsWith("OP_")).join(",")+"|"+String(Object.values(process.env).some(v=>require("crypto").createHash("sha256").update(v).digest("hex")===${JSON.stringify(sha(token))})))`,
      ),
      env: { K: "NPM_TOKEN" },
    })
    expect(output(run).exitCode).toBe(0)
    expect(readFileSync(envOut, "utf8")).toBe("|false")
    // OP_* cannot be a target either.
    const target = await server.callTool("run", {
      command: touch(envOut),
      env: { OP_SESSION: "NPM_TOKEN" },
    })
    expect(target.isError).toBe(true)
    expect(server.opLog()).toEqual([])
  })

  it("C3: while the local store is enabled every run prompt warns, even one that binds nothing; with 1Password alone none does", async () => {
    const local = await startServer({
      providers: ["local"],
      elicitation: { answers: [APPROVE, APPROVE] },
    })
    const ran = join(local.dir, "ran")
    output(await local.callTool("run", { command: [...touch(ran), "x".repeat(300)] }))
    const long = promptOf(local)
    expect(parsePrompt(long)).toMatchObject({ form: "long", localStoreNotice: true })
    // The warning is a line of its own after the fence, where command text cannot reach.
    const lines = long.message.split("\n")
    expect(lines.indexOf(LOCAL_STORE_NOTICE.long)).toBeGreaterThan(lines.lastIndexOf("```"))
    // A short prompt has it in the note, which command text does not reach at all.
    output(await local.callTool("run", { command: ["true", LOCAL_STORE_NOTICE.short], cwd: "/" }))
    const short = promptOf(local)
    expect(parsePrompt(short)).toMatchObject({ form: "short", localStoreNotice: true })
    expect(short.note).toContain(LOCAL_STORE_NOTICE.short)
    const onlyOp = await startServer({
      providers: ["onepassword"],
      elicitation: { answers: [APPROVE] },
    })
    output(await onlyOp.callTool("run", { command: touch(join(onlyOp.dir, "ran")) }))
    expect(parsePrompt(promptOf(onlyOp)).localStoreNotice).toBe(false)
    expect(JSON.stringify(promptOf(onlyOp))).not.toContain("local store")
  })
})
