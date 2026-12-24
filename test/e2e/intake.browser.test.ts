/**
 * The real localhost page in headless Chromium, served by the real
 * `secrets mcp` (source, or the compiled binary when `SECRETS_BIN` is set)
 * after a URL-mode elicitation: the user opens the link, types, submits and
 * sees the stored state, and `run` can use the secret at once.
 *
 * Runtime guards in every frame (`test/support/ui/browser.ts`) record any use
 * of storage, cookies, history state, `window.name`, eval or any request but
 * the page's own (I9); CSP violations and console output fail the test.
 */
import { randomBytes } from "node:crypto"
import { existsSync, readdirSync } from "node:fs"
import { join } from "node:path"
import { afterAll, describe, expect, it } from "vitest"
import { makeCanary } from "../support/canary.ts"
import { isStateless } from "../support/e2e/client.ts"
import { serverMode, startServer, waitFor } from "../support/e2e/harness.ts"
import {
  entryPath,
  holdersOf,
  listSecrets,
  storeThroughApp,
  storeThroughLocalPage,
} from "../support/e2e/local-store.ts"
import { shortParts, shownPrompt } from "../support/e2e/prompt.ts"
import { APPROVE, itemOf, linkTag, NODE, ok } from "../support/e2e/run-helpers.ts"
import { scanForLeaks } from "../support/leak-scanner.ts"
import {
  chosen,
  closeBrowser,
  frameSurfaces,
  lifetimeSelect,
  offered,
  openPage,
  storeSelect,
} from "../support/ui/browser.ts"

afterAll(closeBrowser)

const APPROVE_REPLY = { action: "accept", content: { approve: true } } as const

describe(`secret intake in a real browser (${serverMode()})`, { timeout: 60_000 }, () => {
  it("I2/I9/I10/S5: the user opens the link, types a login, submits and sees Stored; run uses it, masked", async () => {
    let url = ""
    let elicitationId = ""
    const server = await startServer({
      elicitation: {
        modes: ["form", "url"],
        answers: [
          (params) => {
            const p = params as { url: string; elicitationId: string }
            url = p.url
            elicitationId = p.elicitationId
            return { action: "accept" }
          },
          APPROVE,
        ],
      },
    })
    const username = makeCanary("browseruser")
    const password = makeCanary("browserpass")
    const pending = server.callTool("secret_request", {
      name: "BROWSER_LOGIN",
      fields: ["username", "password"],
      reason: "Log in to the staging dashboard.",
    })
    expect(await waitFor(() => url !== "", 10_000)).toBe(true)

    const recorded = await openPage()
    try {
      const { page } = recorded
      await page.goto(url)
      await page.getByRole("heading", { level: 1 }).waitFor()
      await page.getByRole("checkbox", { name: "Secret (username)" }).click()
      await page.getByLabel("username", { exact: true }).fill(username)
      await page.getByLabel("password", { exact: true }).fill(password)
      await page.getByRole("button", { name: "Store secret" }).click()
      await page.getByRole("heading", { name: "Stored" }).waitFor()

      const surfaces = await frameSurfaces(page)
      expect(scanForLeaks(JSON.stringify(surfaces))).toEqual([])
      expect(await recorded.violations()).toEqual([])
      expect(await recorded.touches()).toEqual([])
      const allowed = new Set([`GET ${url}`, `POST ${url}`, `POST ${url}/hello`])
      expect(
        recorded.requests.filter((r) => !allowed.has(r) && !r.endsWith("/favicon.ico")),
      ).toEqual([])
      expect(recorded.console.filter((m) => !/Failed to load resource/.test(m))).toEqual([])
    } finally {
      await recorded.close()
    }

    const result = ok(await pending)
    expect((result.structuredContent as { status: string }).status).toBe("stored")
    // MCP 2026-07-28 has neither the id nor the notification.
    if (isStateless) expect(server.elicitationCompletes()).toEqual([])
    else {
      expect(await waitFor(() => server.elicitationCompletes().includes(elicitationId))).toBe(true)
    }

    const item = itemOf(server, "BROWSER_LOGIN")
    const types = Object.fromEntries(
      (item?.fields ?? [])
        .filter((f) => f.label === "username" || f.label === "password")
        .map((f) => [
          f.label,
          [f.type, f.value === (f.label === "username" ? username : password)],
        ]),
    )
    expect(types).toEqual({ username: ["STRING", true], password: ["CONCEALED", true] })

    const ran = ok(
      await server.callTool("run", {
        command: [NODE, "-e", "console.log(process.env.U, process.env.P)"],
        env: { U: "BROWSER_LOGIN.username", P: "BROWSER_LOGIN.password" },
      }),
    )
    expect((ran.structuredContent as { stdout: string }).stdout).toBe(
      "[secret:BROWSER_LOGIN.username] [secret:BROWSER_LOGIN.password]\n",
    )
  })

  for (const answer of ["approve", "decline"] as const) {
    it(`L1/L2/I9/I10: the user links a field in the page, then ${answer}s the link prompt in the client: ${answer === "approve" ? "stored with its link tag" : "nothing stored"}`, async () => {
      const item = `lnk_${randomBytes(12).toString("hex")}`
      const ref = `op://Shared/${item}/token`
      let url = ""
      let prompt = ""
      const server = await startServer({
        linkVaults: ["Shared"],
        seed: {
          vaults: {
            Agents: [],
            Shared: [{ title: item, fields: { token: makeCanary("linktarget") } }],
          },
        },
        elicitation: {
          modes: ["form", "url"],
          answers: [
            (params) => {
              url = (params as { url: string }).url
              return { action: "accept" }
            },
            (params) => {
              prompt = shownPrompt(params).message
              return answer === "approve" ? APPROVE_REPLY : { action: "decline" }
            },
          ],
        },
      })
      const pending = server.callTool("secret_request", {
        name: "BROWSER_LINK",
        fields: ["username", "token"],
        reason: "Publish the package.",
      })
      expect(await waitFor(() => url !== "", 10_000)).toBe(true)
      const recorded = await openPage()
      try {
        const { page } = recorded
        await page.goto(url)
        await page.getByRole("heading", { level: 1 }).waitFor()
        await page.getByRole("checkbox", { name: "Secret (username)" }).click()
        await page.getByLabel("username", { exact: true }).fill("publisher")
        await page.getByLabel("token", { exact: true }).fill(ref)
        await page.getByRole("radio", { name: "Link to the existing item (token)" }).check()
        await page.getByRole("button", { name: "Store secret" }).click()
        await page.getByRole("heading", { name: "Approve the link in your MCP client" }).waitFor()
        const surfaces = await frameSurfaces(page)
        expect(surfaces.inputValues).toEqual([])
        expect(scanForLeaks(JSON.stringify(surfaces))).toEqual([])
        expect(await recorded.violations()).toEqual([])
        expect(await recorded.touches()).toEqual([])
        const allowed = new Set([`GET ${url}`, `POST ${url}`, `POST ${url}/hello`])
        expect(
          recorded.requests.filter((r) => !allowed.has(r) && !r.endsWith("/favicon.ico")),
        ).toEqual([])
      } finally {
        await recorded.close()
      }
      const result = ok(await pending)
      expect(shortParts(prompt)?.[0]).toBe(
        `LINK new secret \`BROWSER_LINK\` in 1Password \`"Agents"\` field \`token\` to \`"${ref}"\``,
      )
      const status = (result.structuredContent as { status: string }).status
      const stored = itemOf(server, "BROWSER_LINK")
      if (answer === "approve") {
        expect(status).toBe("stored")
        expect((stored?.tags ?? []).filter((t) => t.startsWith("secrets/link/"))).toEqual([
          linkTag("token", ref),
        ])
      } else {
        expect(status).toBe("declined")
        expect(stored).toBeUndefined()
      }
      expect(JSON.stringify(result)).not.toContain(item)
      await server.close()
      expect(server.transcript.bytes("stderr").includes(item)).toBe(false)
    })
  }

  // -------------------------------------------------------------------------
  // I11: where and for how long, chosen in the real form
  // -------------------------------------------------------------------------

  const BOTH = ["local", "onepassword"] as const
  /** How the form names them. */
  const STORES = ["Local store, on this computer", "1Password"]

  it("I11 I9 I10: both stores, URL mode: the real page preselects the local store and 24 hours; the user picks 1Password, which hides the lifetime; the item is in the vault and the local store is untouched", async () => {
    let url = ""
    const server = await startServer({
      providers: [...BOTH],
      elicitation: {
        modes: ["form", "url"],
        answers: [
          (params) => {
            url = (params as { url: string }).url
            return { action: "accept" }
          },
        ],
      },
    })
    const value = makeCanary("pickedop")
    const pending = server.callTool("secret_request", { name: "PICKED_OP", reason: "t" })
    expect(await waitFor(() => url !== "", 10_000)).toBe(true)
    const run = await storeThroughLocalPage(url, value, { store: "1Password" }, async (page) => {
      expect(await offered(storeSelect(page))).toEqual(STORES)
      expect(await chosen(storeSelect(page))).toBe("Local store, on this computer")
      expect(await offered(lifetimeSelect(page))).toEqual(["1 hour", "24 hours", "7 days"])
      expect(await chosen(lifetimeSelect(page))).toBe("24 hours")
      await storeSelect(page).selectOption({ label: "1Password" })
      expect(await lifetimeSelect(page).count()).toBe(0)
      expect(await page.getByRole("combobox").count()).toBe(1)
      expect(await page.locator(".store-note").textContent()).toBe(
        "Kept in 1Password, in the vault \u201CAgents\u201D, until you delete it.",
      )
    })
    expect(run.outcome).toContain("is now in 1Password")
    expect(scanForLeaks(run.seen)).toEqual([])
    const result = ok(await pending)
    expect(result.structuredContent).toMatchObject({ status: "stored", provider: "onepassword" })
    expect((result.structuredContent as { storedUntil?: unknown }).storedUntil).toBeUndefined()
    expect(itemOf(server, "PICKED_OP")).toBeDefined()
    // The value is only in the fake op's files (its vault, and the stdin it logged).
    const fakeOpDir = join(server.fakeOp.binDir, "..")
    const holders = holdersOf(value, [server.dir])
    expect(holders.length).toBeGreaterThan(0)
    expect(holders.filter((f) => !f.startsWith(`${fakeOpDir}/`))).toEqual([])
    expect(existsSync(server.storeDir) ? readdirSync(server.storeDir) : []).toEqual([])
    expect((await listSecrets(server)).map((s) => [s.name, s.provider])).toEqual([
      ["PICKED_OP", "onepassword"],
    ])
  })

  it("I11 I9 I2 I12: both stores, MCP App in a real host forwarding to the real server: the user keeps the local store and picks 1 hour; the entry expires in an hour, nothing reaches 1Password, the host sees no value, and it is only in the entry file", async () => {
    const server = await startServer({ apps: true, providers: [...BOTH] })
    const value = makeCanary("pickedlocal")
    const args = { name: "PICKED_LOCAL", reason: "t" }
    const requested = ok(await server.callTool("secret_request", args))
    const run = await storeThroughApp(
      server,
      args,
      requested,
      value,
      { lifetime: "1 hour" },
      async (frame) => {
        expect(await offered(storeSelect(frame))).toEqual(STORES)
        expect(await chosen(storeSelect(frame))).toBe("Local store, on this computer")
        expect(await frame.locator(".store-note").textContent()).toContain(
          "For a credential that would do real harm if leaked, choose 1Password.",
        )
      },
    )
    expect(run.outcome).toContain("is now in the local store on this computer, until")
    expect(scanForLeaks(run.seen)).toEqual([])
    const stored = run.calls.at(-1)?.structuredContent as {
      provider?: string
      storedUntil?: string
    }
    expect(stored.provider).toBe("local")
    const left = Date.parse(stored.storedUntil ?? "") - Date.now()
    expect(left).toBeGreaterThan(3500 * 1000)
    expect(left).toBeLessThanOrEqual(3600 * 1000)
    expect(server.opLog().filter((r) => r.argv[1] === "create" || r.argv[1] === "edit")).toEqual([])
    expect(holdersOf(value, [server.dir])).toEqual([entryPath(server.storeDir, "PICKED_LOCAL")])
  })
})
