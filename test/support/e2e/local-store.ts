/**
 * Helpers for the local-store journeys (`test/e2e/local-store.test.ts`): the
 * store's files as the user sees them on disk, what `secrets_list` says, the
 * store commands run against a running server's store, the real form in a
 * real browser (the localhost page and the MCP App through a host that
 * forwards its tool calls to the real server), and a scan of every file a
 * test left for its canaries.
 *
 * Entry file names are computed here independently of
 * `src/provider/local/format.ts`: the lowercase hex of the name's bytes,
 * then `.secret` (T5).
 */
import { lstatSync, readdirSync, readFileSync } from "node:fs"
import { delimiter, dirname, join } from "node:path"
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js"
import type { Frame, Page } from "playwright-core"
import { expect } from "vitest"
import { scanForLeaks } from "../leak-scanner.ts"
import {
  frameSurfaces,
  lifetimeSelect,
  openPage,
  type Recorded,
  storeSelect,
} from "../ui/browser.ts"
import { startMcpHost } from "../ui/mcp-host.ts"
import { type E2EServer, noTranspilerCacheEnv } from "./harness.ts"

// ---------------------------------------------------------------------------
// The store on disk
// ---------------------------------------------------------------------------

/** T5: the entry file of `name` in `storeDir`. */
export const entryPath = (storeDir: string, name: string): string =>
  join(storeDir, `${Buffer.from(name, "utf8").toString("hex")}.secret`)

/** The runtime directory (`XDG_RUNTIME_DIR`) whose `secrets/store` is `server.storeDir`. */
export const runtimeDirOf = (server: E2EServer): string => dirname(dirname(server.storeDir))

/** Permission bits of `path` (not following a symbolic link). */
export const modeOf = (path: string): number => lstatSync(path).mode & 0o777

// ---------------------------------------------------------------------------
// What the agent sees
// ---------------------------------------------------------------------------

/** One secret as `secrets_list` shows it (S7). */
export interface ListedSecret {
  readonly name: string
  readonly provider: string
  readonly fields: ReadonlyArray<{ readonly name: string; readonly sensitive: boolean }>
  readonly expiresAt?: string
  readonly ambiguous?: true
  readonly unusable?: true
}

/** `secrets_list`, which must succeed. */
export const listSecrets = async (server: E2EServer): Promise<ReadonlyArray<ListedSecret>> => {
  const r = await server.callTool("secrets_list")
  expect(r.isError ?? false, JSON.stringify(r.content)).toBe(false)
  return (r.structuredContent as { secrets: ReadonlyArray<ListedSecret> }).secrets
}

// ---------------------------------------------------------------------------
// The store commands against a running server's store
// ---------------------------------------------------------------------------

/**
 * A clean environment for `secrets add|list|remove` that shares `server`'s
 * per-user lock and local store (the same `XDG_RUNTIME_DIR`), as a user's
 * terminal and their MCP client share them. `extra` adds settings (the
 * server's `SECRETS_PROVIDERS`, the fake `op`).
 */
export const cliEnvFor = (
  server: E2EServer,
  extra: Readonly<Record<string, string>> = {},
  pathFirst?: string,
): Record<string, string> => ({
  PATH: [...(pathFirst === undefined ? [] : [pathFirst]), "/usr/bin", "/bin"].join(delimiter),
  HOME: join(server.dir, "home"),
  TMPDIR: server.dir,
  LANG: "C.UTF-8",
  TERM: "xterm",
  XDG_RUNTIME_DIR: runtimeDirOf(server),
  ...noTranspilerCacheEnv(),
  ...extra,
})

// ---------------------------------------------------------------------------
// Leaks on disk (S6, T5)
// ---------------------------------------------------------------------------

/** Every regular file under `root` (symbolic links, FIFOs and devices are not followed or opened). */
export const filesUnder = (root: string): ReadonlyArray<string> => {
  const out: Array<string> = []
  const walk = (dir: string) => {
    for (const name of readdirSync(dir)) {
      const path = join(dir, name)
      const s = lstatSync(path)
      if (s.isDirectory()) walk(path)
      else if (s.isFile()) out.push(path)
    }
  }
  walk(root)
  return out
}

/**
 * S6: the regular files under `roots` that hold `value` in any form the
 * leak scanner knows (raw, JSON-escaped, base64, hex, percent-encoded...).
 */
export const holdersOf = (value: string, roots: ReadonlyArray<string>): ReadonlyArray<string> =>
  roots
    .flatMap(filesUnder)
    .filter((file) => scanForLeaks(readFileSync(file), [value]).length > 0)
    .sort()

/** Every canary finding in a tool result's text and structured content. */
export const resultLeaks = (r: CallToolResult) => scanForLeaks(JSON.stringify(r))

// ---------------------------------------------------------------------------
// The real form in a real browser
// ---------------------------------------------------------------------------

export interface FormChoice {
  /** The store to pick when two are offered; the preselection otherwise. */
  readonly store?: "Local store, on this computer" | "1Password"
  /** The lifetime to pick ("1 hour", "24 hours", "7 days"); the preselection otherwise. */
  readonly lifetime?: string
}

/** What the user saw and what left the browser. */
export interface FormRun {
  /** The text of the stored outcome (`main`). */
  readonly outcome: string
  /** Every response body the page received or message the App sent its host (I12), and the surfaces, as text. */
  readonly seen: string
}

/**
 * Fill the form in `frame` (one field `value`), choose, submit, wait for
 * Stored. A value of several lines is pasted (Ctrl+V from the clipboard,
 * written from the top page), as a user would: typing it into the
 * single-line input would drop its line breaks (I9).
 */
const fillAndStore = async (frame: Frame | Page, value: string, choice: FormChoice) => {
  await frame.getByRole("heading", { level: 1 }).waitFor()
  if (choice.store !== undefined) {
    await storeSelect(frame).selectOption({ label: choice.store })
  }
  if (choice.lifetime !== undefined) {
    await lifetimeSelect(frame).selectOption({ label: choice.lifetime })
  }
  const input = frame.getByLabel("value", { exact: true })
  if (/[\r\n]/.test(value.replace(/[\r\n]+$/, ""))) {
    const page = "mainFrame" in frame ? frame : frame.page()
    await page.context().grantPermissions(["clipboard-read", "clipboard-write"], {
      origin: new URL(page.url()).origin,
    })
    await page.evaluate((text) => navigator.clipboard.writeText(text), value)
    await input.focus()
    await page.keyboard.press("ControlOrMeta+V")
    await frame.locator(".multiline-summary").waitFor()
  } else {
    await input.fill(value)
  }
  await frame.getByRole("button", { name: /^(Store|Replace) secret$/ }).click()
  await frame.getByRole("heading", { name: "Stored" }).waitFor()
  return (await frame.locator("main").textContent()) ?? ""
}

/** I9: our documents used no forbidden API, broke no CSP rule and logged nothing. */
const expectCleanPage = async (recorded: Recorded, frame?: Frame) => {
  expect(await recorded.violations()).toEqual([])
  expect(await recorded.touches(frame)).toEqual([])
  expect(recorded.console.filter((m) => !/Failed to load resource/.test(m))).toEqual([])
}

/**
 * The user opens the localhost link (URL mode), types `value`, makes
 * `choice` and stores. Requests go only to the page's own origin and path.
 */
export const storeThroughLocalPage = async (
  url: string,
  value: string,
  choice: FormChoice = {},
  inspect?: (page: Page) => Promise<void>,
): Promise<FormRun> => {
  const recorded = await openPage()
  const bodies: Array<string> = []
  recorded.page.on("response", (response) => {
    void response.text().then(
      (text) => bodies.push(text),
      () => {},
    )
  })
  try {
    const { page } = recorded
    await page.goto(url)
    await page.getByRole("heading", { level: 1 }).waitFor()
    await inspect?.(page)
    const outcome = await fillAndStore(page, value, choice)
    const surfaces = await frameSurfaces(page)
    expect(surfaces.inputValues.filter((v) => v === value)).toEqual([])
    await expectCleanPage(recorded)
    const allowed = new Set([`GET ${url}`, `POST ${url}`, `POST ${url}/hello`])
    expect(recorded.requests.filter((r) => !allowed.has(r) && !r.endsWith("/favicon.ico"))).toEqual(
      [],
    )
    return { outcome, seen: [JSON.stringify(surfaces), ...bodies].join("\n") }
  } finally {
    await recorded.close()
  }
}

/**
 * The MCP App path: `requested` is the real `secret_request` result (its
 * `_meta` carries the session). A host shows the real server's App document
 * (`ui://secrets/intake`) and forwards the App's `tools/call` to the real
 * server; the user types `value`, makes `choice` and stores.
 */
export const storeThroughApp = async (
  server: E2EServer,
  args: Record<string, unknown>,
  requested: CallToolResult,
  value: string,
  choice: FormChoice = {},
  inspect?: (frame: Frame) => Promise<void>,
): Promise<FormRun & { readonly calls: ReadonlyArray<CallToolResult> }> => {
  const resource = await server.client.readResource({ uri: "ui://secrets/intake" })
  const appHtml = (resource.contents[0] as { text?: string } | undefined)?.text
  expect(appHtml?.startsWith("<!doctype html>")).toBe(true)
  const host = await startMcpHost({
    toolInput: args,
    toolResult: requested as unknown as Record<string, unknown>,
    bridgeToolCalls: true,
    appHtml: appHtml as string,
  })
  const recorded = await openPage()
  const calls: Array<CallToolResult> = []
  try {
    const { page } = recorded
    // Only the host page may forward calls; the App frame is a different origin.
    await page.exposeBinding("__bridgeToolCall", async (source, params: unknown) => {
      if (source.frame !== page.mainFrame()) throw new Error("bridge: not the host frame")
      const p = params as { name: string; arguments?: Record<string, unknown> }
      const result = await server.callTool(p.name, p.arguments ?? {})
      calls.push(result)
      return result
    })
    await page.goto(host.hostUrl)
    const handle = await page.waitForSelector("iframe#app")
    const frame = await handle.contentFrame()
    if (frame === null) throw new Error("no app frame")
    await frame.getByRole("heading", { level: 1 }).waitFor()
    await inspect?.(frame)
    const outcome = await fillAndStore(frame, value, choice)
    const surfaces = await frameSurfaces(frame)
    expect(surfaces.inputValues.filter((v) => v === value)).toEqual([])
    await expectCleanPage(recorded, frame)
    // I12: every message the App sent the host, the submit included.
    const sent = await page.evaluate(() =>
      JSON.stringify((window as unknown as { __log: ReadonlyArray<unknown> }).__log),
    )
    expect(sent).toContain('"secret_submit"')
    return { outcome, calls, seen: [JSON.stringify(surfaces), sent].join("\n") }
  } finally {
    await recorded.close()
    await host.close()
  }
}
