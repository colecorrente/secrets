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
import { afterAll, describe, expect, it } from "vitest"
import { makeCanary } from "../support/canary.ts"
import { serverMode, startServer, waitFor } from "../support/e2e/harness.ts"
import { APPROVE, itemOf, NODE, ok } from "../support/e2e/run-helpers.ts"
import { scanForLeaks } from "../support/leak-scanner.ts"
import { closeBrowser, frameSurfaces, openPage } from "../support/ui/browser.ts"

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
    expect(await waitFor(() => server.elicitationCompletes().includes(elicitationId))).toBe(true)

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
              prompt = (params as { message: string }).message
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
      expect(prompt.split("\n")[0]).toBe("Link a secret to an existing item?")
      expect(prompt).toContain(` \u25B8 token -> "${ref}"`)
      const status = (result.structuredContent as { status: string }).status
      const stored = itemOf(server, "BROWSER_LINK")
      if (answer === "approve") {
        expect(status).toBe("stored")
        expect((stored?.tags ?? []).filter((t) => t.startsWith("secrets/link/"))).toEqual([
          `secrets/link/token/${Buffer.from(ref, "utf8").toString("hex")}`,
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
})
