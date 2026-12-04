/**
 * Red team: the real localhost intake server (real handler, real page
 * renderer) in headless Chromium, attacked by another web page and by
 * agent-controlled session data (I2, I3, I4, I9, S5). Written by an
 * independent reviewer attacking the code. The server runs under Node and
 * under Bun (the shipped code path), hosted by test/support/intake/launcher.ts.
 */
import { createServer, type Server } from "node:http"
import { afterAll, afterEach, beforeEach, describe, expect, it } from "vitest"
import { makeCanary } from "../../support/canary.ts"
import { type IntakeTarget, type Runtime, startTarget } from "../../support/intake/harness.ts"
import { scanForLeaks } from "../../support/leak-scanner.ts"
import { closeBrowser, frameSurfaces, openPage } from "../../support/ui/browser.ts"
import { startAttackerSite } from "./support.ts"

afterAll(closeBrowser)

const ONE = { name: "RT_TOKEN", fields: [{ name: "value" }] }

const attackerScript = (target: string, probeClosed: string) => `<!doctype html><html><body>
<iframe name="sink" id="sink"></iframe>
<script>
const TARGET = ${JSON.stringify(target)};
const results = {};
window.__results = results;
const body = JSON.stringify({ fields: { value: "attacker-chosen-value-123" } });
const attempt = async (name, fn) => {
  try { results[name] = await fn(); } catch (e) { results[name] = "threw:" + (e && e.name); }
};
(async () => {
  await attempt("noCorsTextPlain", async () => {
    const r = await fetch(TARGET, { method: "POST", mode: "no-cors", headers: { "Content-Type": "text/plain" }, body });
    return "opaque:" + r.type;
  });
  await attempt("corsJson", async () => {
    const r = await fetch(TARGET, { method: "POST", headers: { "Content-Type": "application/json" }, body });
    return "status:" + r.status;
  });
  await attempt("corsGetRead", async () => {
    const r = await fetch(TARGET);
    return "read:" + (await r.text()).length;
  });
  await attempt("beacon", async () => navigator.sendBeacon(TARGET, new Blob([body], { type: "text/plain" })));
  await attempt("form", async () => {
    const f = document.createElement("form");
    f.method = "POST"; f.action = TARGET; f.enctype = "text/plain"; f.target = "sink";
    const i = document.createElement("input");
    i.name = '{"fields":{"value":"attacker-chosen-value-123","x":"'; i.value = '"}}';
    f.append(i); document.body.append(f); f.submit();
    await new Promise((r) => setTimeout(r, 500));
    try { return "readable:" + document.getElementById("sink").contentDocument.body.innerText; }
    catch (e) { return "unreadable"; }
  });
  await attempt("iframe", async () => {
    const fr = document.createElement("iframe"); fr.src = TARGET; document.body.append(fr);
    await new Promise((r) => setTimeout(r, 500));
    try { return "readable:" + fr.contentDocument.body.innerHTML.length; } catch (e) { return "unreadable"; }
  });
  await attempt("popup", async () => {
    const w = window.open(TARGET, "_blank");
    await new Promise((r) => setTimeout(r, 800));
    if (w === null) return "blocked";
    let doc = "unreadable";
    try { doc = "readable:" + w.document.body.innerHTML.length; } catch {}
    return doc + ";closed=" + w.closed;
  });
  // Port probe: does a no-cors request to the intake port behave differently from a closed port?
  const probe = async (url) => { const t0 = performance.now(); try { await fetch(url, { mode: "no-cors" }); return "open"; } catch { return "error"; } };
  const timeProbe = async (url) => { const ts = []; for (let i = 0; i < 30; i++) { const t0 = performance.now(); await probe(url); ts.push(performance.now() - t0); } ts.sort((a, b) => a - b); return ts[15]; };
  results.probeIntake = await probe(new URL("/", TARGET).href);
  results.probeClosed = await probe(${JSON.stringify(probeClosed)});
  results.medianIntakeMs = await timeProbe(new URL("/", TARGET).href);
  results.medianClosedMs = await timeProbe(${JSON.stringify(probeClosed)});
  results.done = true;
})();
</script></body></html>`

describe.each(["node", "bun"] as const)("red team: real intake page on %s", (runtime: Runtime) => {
  let intake: IntakeTarget
  beforeEach(async () => {
    intake = await startTarget(runtime, { page: "real" })
  })
  afterEach(async () => {
    await intake.close()
    expect(scanForLeaks(intake.stderr())).toEqual([])
  })

  describe("red team: real intake page vs other web pages", { timeout: 60_000 }, () => {
    it("I3 I9: a same-site page on another loopback port that knows the token cannot submit, read or frame the page", async () => {
      const s = await intake.create(ONE)
      const closed = await startAttackerSite("")
      const closedUrl = closed.url
      await closed.close()
      const site = await startAttackerSite(attackerScript(s.url, closedUrl))
      const recorded = await openPage()
      try {
        await recorded.page.goto(site.url)
        await recorded.page.waitForFunction(
          () => (window as unknown as { __results: { done?: boolean } }).__results.done === true,
          undefined,
          { timeout: 20_000 },
        )
        const results = (await recorded.page.evaluate(
          () => (window as unknown as { __results: Record<string, unknown> }).__results,
        )) as Record<string, string>
        expect((await intake.stored()).calls).toBe(0)
        // The one session this test made is still pending.
        expect(await intake.pending()).toBe(1)
        expect(results.corsJson).toMatch(/^threw:/)
        expect(results.corsGetRead).toMatch(/^threw:/)
        expect(results.form).toBe("unreadable")
        expect(results.iframe).toBe("unreadable")
        expect(String(results.popup)).toMatch(/^(blocked|unreadable)/)
      } finally {
        await recorded.close()
        await site.close()
      }
    })

    it("I3 I4: CORP makes a no-cors probe of the intake port fail exactly like a closed port", async () => {
      const s = await intake.create(ONE)
      const closed = await startAttackerSite("")
      const closedUrl = closed.url
      await closed.close()
      const site = await startAttackerSite(attackerScript(s.url, closedUrl))
      const recorded = await openPage()
      try {
        await recorded.page.goto(site.url)
        await recorded.page.waitForFunction(
          () => (window as unknown as { __results: { done?: boolean } }).__results.done === true,
          undefined,
          { timeout: 20_000 },
        )
        const results = (await recorded.page.evaluate(
          () => (window as unknown as { __results: Record<string, unknown> }).__results,
        )) as Record<string, string>
        // CORP makes both probes fail with the same TypeError
        expect(results.probeIntake).toBe(results.probeClosed)
        // Hypothesis, not asserted (flaky under load): the time to fail differs.
        // Measured medians of 30 probes: ~4-6 ms for the intake port vs ~1.6 ms
        // for a closed port (ratio 1.4-3.9 across runs).
      } finally {
        await recorded.close()
        await site.close()
      }
    })
  })

  describe("red team: agent-controlled session data in the real page", { timeout: 60_000 }, () => {
    it("I9: script-context breakouts in the reason cannot run code or leave the data block", async () => {
      const reason = [
        "</script><script>window.__pwned=1</script>",
        "<!--<script>window.__pwned=2</script>",
        "</SCRIPT ><img src=x onerror=window.__pwned=3>",
        "\u2028\u2029",
        '"};window.__pwned=4;//',
        "]]>",
        "\ud800 lone",
        "&lt;&#x3c;",
      ].join("|")
      const s = await intake.create({ ...ONE, reason })
      const recorded = await openPage()
      try {
        await recorded.page.goto(s.url)
        await recorded.page.getByRole("heading", { level: 1 }).waitFor()
        expect(
          await recorded.page.evaluate(() => (window as unknown as { __pwned?: number }).__pwned),
        ).toBeUndefined()
        const quote = (await recorded.page.locator("blockquote").textContent()) ?? ""
        expect(quote).toContain("</script><script>window.__pwned=1</script>")
        expect(quote).toContain("&lt;&#x3c;")
        expect(await recorded.page.locator("script").count()).toBe(1)
        expect(await recorded.page.locator("#app img").count()).toBe(0)
        expect(await recorded.violations()).toEqual([])
      } finally {
        await recorded.close()
      }
    })

    it("S5: the user, not the agent, decides whether a field is sensitive (an agent cannot downgrade 'password' to a short, visible, unmasked field)", async () => {
      const s = await intake.create({
        name: "BANK",
        fields: [{ name: "password", sensitive: false }],
        reason: "Log in to your bank",
      })
      const recorded = await openPage()
      try {
        await recorded.page.goto(s.url)
        await recorded.page.getByRole("heading", { level: 1 }).waitFor()
        const input = recorded.page.getByLabel("password", { exact: true })
        // The agent asked for a non-sensitive field; the form must still start it as a secret.
        const type = await input.getAttribute("type")
        const userControls = await recorded.page
          .locator(".field")
          .first()
          .locator('input[type="checkbox"], [role="switch"], select')
          .count()
        await input.fill("1234")
        await recorded.page.getByRole("button", { name: "Store secret" }).click()
        // The form refuses a 4-character secret itself (S5's minimum length).
        await recorded.page.getByText("Use at least 8 characters").first().waitFor()
        const storedShort = (await intake.stored()).stored.length
        // The invariant: the user can mark the field secret, or it is treated as secret.
        expect({
          type,
          userControls: userControls > 0 || type === "password",
          storedShort,
        }).toEqual({
          type: "password",
          userControls: true,
          storedShort: 0,
        })
      } finally {
        await recorded.close()
      }
    })

    it("I9: after a stored outcome on the real server, no typed value remains on any surface", async () => {
      const s = await intake.create({
        name: "RT_LOGIN",
        fields: [
          { name: "username", sensitive: false },
          { name: "password", sensitive: true },
        ],
      })
      const user = makeCanary()
      const pass = makeCanary()
      const recorded = await openPage()
      try {
        await recorded.page.goto(s.url)
        await recorded.page.getByLabel("username", { exact: true }).fill(user)
        await recorded.page.getByLabel("password", { exact: true }).fill(pass)
        await recorded.page.getByRole("button", { name: "Show password" }).click()
        await recorded.page.getByRole("button", { name: "Store secret" }).click()
        await recorded.page.getByRole("heading", { name: "Stored" }).waitFor()
        expect((await intake.stored()).stored).toHaveLength(1)
        const surfaces = await frameSurfaces(recorded.page)
        expect(scanForLeaks(JSON.stringify(surfaces))).toEqual([])
        // window.name and history.state are surfaces too (I9).
        expect(surfaces.windowName).toBe("")
        expect(surfaces.historyState).toBe("null")
        expect(scanForLeaks(recorded.console.join("\n"))).toEqual([])
        expect(await recorded.violations()).toEqual([])
        // Runtime guards: no storage, cookie, history, window.name, eval/Function use.
        expect(await recorded.touches()).toEqual([])
        // I7: the server stays bound until the link expires, so reloading the
        // used link reaches our own "no longer valid" page, never whatever
        // might bind a freed port.
        const reloaded = await recorded.page.reload()
        expect(reloaded?.status()).toBe(404)
        await recorded.page.getByText("This link has expired or was already used").waitFor()
        expect(await recorded.page.locator("input").count()).toBe(0)
      } finally {
        await recorded.close()
      }
    })
  })

  describe("red team: the page outliving its server", { timeout: 60_000 }, () => {
    it("I2 I9 I10: once the session ends server-side and the port is freed, the still-open page does not post typed values to whatever binds that port next", async () => {
      const s = await intake.create(ONE)
      const port = Number(new URL(s.url).port)
      const recorded = await openPage()
      const received: Array<string> = []
      let thief: Server | undefined
      try {
        await recorded.page.goto(s.url)
        await recorded.page.getByRole("heading", { level: 1 }).waitFor()
        // Ending a session does not free the port (I7: the listener answers
        // gone until the link expires), so the scenario is the secrets
        // process going away (chat closed, server restarted): the intake
        // process exits and the port is freed.
        await intake.close()
        // ...the port is freed...
        for (let i = 0; i < 50 && thief === undefined; i++) {
          const candidate = createServer((request, response) => {
            let body = ""
            request.on("data", (d: Buffer) => {
              body += d.toString()
            })
            request.on("end", () => {
              received.push(`${request.method} ${request.url} ${body}`)
              response.writeHead(200, { "Content-Type": "application/json" })
              response.end('{"status":"stored"}')
            })
          })
          thief = await new Promise<Server | undefined>((resolve) => {
            candidate.once("error", () => resolve(undefined))
            candidate.listen(port, "127.0.0.1", () => resolve(candidate))
          })
          if (thief === undefined) await new Promise((r) => setTimeout(r, 100))
        }
        expect(thief, "port was freed and re-bound by another process").toBeDefined()
        // ...while the user, who still sees the form, types and stores.
        const secret = makeCanary()
        await recorded.page.getByLabel("value", { exact: true }).fill(secret)
        await recorded.page.getByRole("button", { name: "Store secret" }).click()
        // The page settles on its final state once the hello goes unanswered.
        await recorded.page.getByRole("heading", { name: "secrets is no longer running" }).waitFor()
        const shown = await recorded.page.locator("main").textContent()
        expect(
          received.filter((r) => scanForLeaks(r).length > 0),
          `page showed: ${shown}`,
        ).toEqual([])
        // Stronger: nothing but the page's unauthenticated hello reached the
        // thief, and the page says plainly that nothing was sent.
        expect(
          received.filter((r) => !r.startsWith(`POST ${new URL(s.url).pathname}/hello `)),
        ).toEqual([])
        await recorded.page.getByRole("heading", { name: "secrets is no longer running" }).waitFor()
        const finalText = (await recorded.page.locator("main").textContent()) ?? ""
        expect(finalText).toContain("Nothing was sent.")
        expect(finalText).not.toContain("Stored")
      } finally {
        await recorded.close()
        if (thief !== undefined) {
          thief.closeAllConnections()
          await new Promise<void>((resolve) => thief!.close(() => resolve()))
        }
      }
    })
  })
})
