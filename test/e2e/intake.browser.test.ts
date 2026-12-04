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
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js"
import { afterAll, describe, expect, it } from "vitest"
import { makeCanary } from "../support/canary.ts"
import {
  type ElicitationAnswer,
  resultText,
  serverMode,
  startServer,
  waitFor,
} from "../support/e2e/harness.ts"
import { scanForLeaks } from "../support/leak-scanner.ts"
import { closeBrowser, frameSurfaces, openPage } from "../support/ui/browser.ts"

afterAll(closeBrowser)

const APPROVE: ElicitationAnswer = { action: "accept", content: { approve: true } }

const ok = (r: CallToolResult) => {
  expect(r.isError ?? false, resultText(r)).toBe(false)
  return r
}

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

    const item = server.fakeOp
      .state()
      .vaults.find((v) => v.name === "Agents")
      ?.items.find((i) => i.title === "BROWSER_LOGIN")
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
        command: [process.execPath, "-e", "console.log(process.env.U, process.env.P)"],
        env: { U: "BROWSER_LOGIN.username", P: "BROWSER_LOGIN.password" },
      }),
    )
    expect((ran.structuredContent as { stdout: string }).stdout).toBe(
      "[secret:BROWSER_LOGIN.username] [secret:BROWSER_LOGIN.password]\n",
    )
  })
})
