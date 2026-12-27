import { spawnSync } from "node:child_process"
/**
 * The local store end to end, across every package that touches it: the
 * real `secrets mcp` (source, or the compiled binary with SECRETS_BIN), the
 * real form in a real browser (the localhost page and the MCP App), the
 * `secrets add|list|remove` commands, the run prompt, and the files on disk.
 *
 * Each journey asserts what the user and the agent can observe, and scans
 * what it can reach for canaries: the harness scans every MCP frame and all
 * of stderr after every test; these tests also scan the command-line
 * transcripts, the browser frames and the localhost replies, and every file
 * the test left behind (S6: a local value is in its entry file and nowhere
 * else).
 *
 * Every server and command gets a private runtime directory inside its temp
 * directory (`XDG_RUNTIME_DIR`), so the per-user lock and the store are the
 * test's own, never the developer's `/run/user/<uid>`.
 */
import { createHash } from "node:crypto"
import {
  chmodSync,
  copyFileSync,
  existsSync,
  linkSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js"
import { afterAll, describe, expect, it } from "vitest"
import { makeCanary } from "../support/canary.ts"
import { submitForm } from "../support/e2e/app-form.ts"
import { leaksIn, runCli, runPty } from "../support/e2e/cli.ts"
import {
  type E2EServer,
  type ElicitationAnswer,
  noTranspilerCacheEnv,
  privateRuntimeDir,
  REPO_ROOT,
  resultText,
  secretsCommand,
  serverMode,
  startServer,
  waitFor,
} from "../support/e2e/harness.ts"
import {
  cliEnvFor,
  entryPath,
  holdersOf,
  listSecrets,
  modeOf,
  resultLeaks,
  runtimeDirOf,
  storeThroughApp,
  storeThroughLocalPage,
} from "../support/e2e/local-store.ts"
import { parsePrompt, type ShownPrompt, shortParts, shownPrompt } from "../support/e2e/prompt.ts"
import {
  isLinux,
  itemOf,
  js,
  NODE,
  ok,
  output,
  ranCount,
  settle,
  touch,
  writeLocal,
} from "../support/e2e/run-helpers.ts"
import { scanForLeaks } from "../support/leak-scanner.ts"
import { hasPty, ifNoPty } from "../support/python.ts"
import { chosen, closeBrowser, lifetimeSelect, offered } from "../support/ui/browser.ts"

afterAll(closeBrowser)

const DAY = 86_400
const HOUR = 3600
const META_KEY = "secrets/intake"

const sha256 = (value: string) => createHash("sha256").update(value).digest("hex")

/** argv printing `NAME sha256(value)` for each variable: proves what the child got without printing it. */
const digests = (...names: ReadonlyArray<string>) =>
  js(
    `const c = require("crypto"); for (const k of ${JSON.stringify(names)}) ` +
      `console.log(k, c.createHash("sha256").update(process.env[k] ?? "").digest("hex"))`,
  )

/** The scripted user who approves and keeps each prompt. */
const approver = () => {
  const prompts: Array<ShownPrompt> = []
  const answer: ElicitationAnswer = (params) => {
    prompts.push(shownPrompt(params))
    return { action: "accept", content: { approve: true } }
  }
  return { prompts, answer }
}

/** The scripted user who opens the URL-mode link (the test then drives the page). */
const linkOpener = () => {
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

const appToken = (r: CallToolResult): string => {
  const session = (r._meta as Record<string, { token?: string }> | undefined)?.[META_KEY]
  expect(session?.token).toBeDefined()
  return session?.token as string
}

const offerOf = (r: CallToolResult): unknown =>
  ((r._meta as Record<string, { storage?: unknown }> | undefined)?.[META_KEY] ?? {}).storage

/** Ends the title of a test that leaves its part with a pseudo-terminal out. */
const withoutPty = ifNoPty.replace("SKIPPED", "SKIPPED in part")

/** `secrets add NAME` on a pseudo-terminal: "secret? yes", type `value`, Enter. */
const addOnTerminal = (env: Record<string, string>, name: string, value: string) =>
  runPty(["add", name], env, [
    { expect: "secret" },
    { send: "\r" },
    { expect: "typing is not shown" },
    { send: value },
    { send: "\r" },
    { expect: "Stored" },
  ])

/**
 * S6: `value` is held by exactly `expected` among the files under `roots`
 * (an empty list: by none).
 */
const expectHeldOnlyBy = (
  value: string,
  roots: ReadonlyArray<string>,
  expected: ReadonlyArray<string>,
) => expect(holdersOf(value, roots)).toEqual([...expected].sort())

// ===========================================================================
// 1. The default configuration: no store setting, no 1Password anywhere
// ===========================================================================

describe(`the default configuration (${serverMode()})`, { timeout: 90_000 }, () => {
  it("I11 I2 S7 C3 S2 T1 T2 S6: with no store setting the local store is used: the user stores through the real form (localhost and App) choosing the lifetime, stored names the store and storedUntil, secrets_list shows provider and expiresAt, run shows the store, the expiry and the local-store sentence, the child gets the value masked, the entry is 0600 in a 0700 directory, and op is never run", async () => {
    const opener = linkOpener()
    const user = approver()
    // URL mode: the localhost page.
    const urlServer = await startServer({
      providers: "unset",
      elicitation: { modes: ["form", "url"], answers: [opener.answer, user.answer, user.answer] },
    })
    // App mode, the same user (same runtime directory, so the same store).
    const appServer = await startServer({ providers: "unset", apps: true })
    for (const s of [urlServer, appServer]) {
      expect(s.transcript.stderr()).toMatch(/providers: "local"/)
      expect(s.transcript.stderr()).not.toMatch(/vault/)
    }
    expect(appServer.storeDir).toBe(urlServer.storeDir)

    // -- The localhost page: one store, so no store picker; the user picks 1 hour.
    const urlValue = makeCanary("urlvalue")
    const before = Date.now()
    const pending = urlServer.callTool("secret_request", {
      name: "LOCAL_URL",
      reason: "Call the staging API.",
    })
    const page = await storeThroughLocalPage(
      await opener.url,
      urlValue,
      { lifetime: "1 hour" },
      async (p) => {
        expect(await p.getByRole("combobox").count()).toBe(1)
        expect(await offered(lifetimeSelect(p))).toEqual(["1 hour", "24 hours", "7 days"])
        expect(await chosen(lifetimeSelect(p))).toBe("24 hours")
        expect(await p.locator(".store-note").textContent()).toContain(
          "Kept on this computer for up to 24 hours. On Linux the system may delete it earlier, when you log out or restart. Any program running as you can read it",
        )
      },
    )
    expect(page.outcome).toContain("is now in the local store on this computer")
    expect(scanForLeaks(page.seen)).toEqual([])
    const urlResult = ok(await pending)
    const urlStored = urlResult.structuredContent as Record<string, unknown>
    expect(urlStored).toMatchObject({ status: "stored", name: "LOCAL_URL", provider: "local" })
    const urlUntil = Date.parse(String(urlStored.storedUntil))
    expect(urlUntil).toBeGreaterThanOrEqual(before + HOUR * 1000)
    expect(urlUntil).toBeLessThanOrEqual(Date.now() + HOUR * 1000)
    expect(resultText(urlResult)).toContain("in the local store")

    // -- The MCP App: the user picks 7 days.
    const appValue = makeCanary("appvalue")
    const args = { name: "LOCAL_APP", reason: "Deploy the preview." }
    const requested = ok(await appServer.callTool("secret_request", args))
    const app = await storeThroughApp(
      appServer,
      args,
      requested,
      appValue,
      { lifetime: "7 days" },
      async (frame) => {
        expect(await frame.getByRole("combobox").count()).toBe(1)
        expect(await chosen(lifetimeSelect(frame))).toBe("24 hours")
      },
    )
    expect(app.outcome).toContain("is now in the local store on this computer, until")
    expect(scanForLeaks(app.seen)).toEqual([])
    const appStored = app.calls.at(-1)?.structuredContent as Record<string, unknown>
    expect(Object.keys(appStored).sort()).toEqual(["provider", "status", "storedUntil"])
    expect(appStored).toMatchObject({ status: "stored", provider: "local" })
    const appUntil = Date.parse(String(appStored.storedUntil))
    expect(appUntil - Date.now()).toBeGreaterThan((7 * DAY - 60) * 1000)
    expect(appUntil - Date.now()).toBeLessThanOrEqual(7 * DAY * 1000)
    for (const r of app.calls) expect(resultLeaks(r)).toEqual([])

    // -- The agent's view: names, the store and the expiry, never a value.
    const listed = await listSecrets(urlServer)
    expect(listed.map((s) => [s.name, s.provider])).toEqual([
      ["LOCAL_APP", "local"],
      ["LOCAL_URL", "local"],
    ])
    for (const [s, until] of [
      [listed[0], appUntil],
      [listed[1], urlUntil],
    ] as const) {
      expect(s?.fields).toEqual([{ name: "value", sensitive: true }])
      expect(Date.parse(s?.expiresAt ?? "") - until).toBeGreaterThanOrEqual(0)
      expect(Date.parse(s?.expiresAt ?? "") - until).toBeLessThan(5000)
      expect(s?.ambiguous).toBeUndefined()
      expect(s?.unusable).toBeUndefined()
    }

    // -- run: the prompt names the store and the expiry and warns about the whole store.
    const ran = output(
      await urlServer.callTool("run", {
        command: digests("A", "B"),
        env: { A: "LOCAL_URL", B: "LOCAL_APP" },
      }),
    )
    const parsed = parsePrompt(user.prompts[0] as ShownPrompt)
    expect(parsed.localStoreNotice).toBe(true)
    const shown = parsed.bindings
    expect(shown.map((b) => [b.env, b.secret, b.store])).toEqual([
      ["A", "LOCAL_URL", "local store"],
      ["B", "LOCAL_APP", "local store"],
    ])
    // Shown in UTC, rounded down to the minute.
    expect(shown[0]?.expiresAt).toBe(urlUntil - (urlUntil % 60_000))
    expect(shown[1]?.expiresAt).toBe(appUntil - (appUntil % 60_000))
    expect(shown[0]?.timeLeft).toMatch(/^(59 min|1 h 0 min)$/)
    expect(shown[1]?.timeLeft).toMatch(/^(6 d 23 h 59 min|7 d 0 h 0 min)$/)
    // The child got exactly the values; the output carries no value.
    expect(ran.stdout).toBe(`A ${sha256(urlValue)}\nB ${sha256(appValue)}\n`)
    expect(ran.secrets.map((s) => [s.env, s.secret, s.masked])).toEqual([
      ["A", "LOCAL_URL", true],
      ["B", "LOCAL_APP", true],
    ])
    const masked = output(
      await urlServer.callTool("run", {
        command: js("console.log(process.env.A, process.env.B)"),
        env: { A: "LOCAL_URL", B: "LOCAL_APP" },
      }),
    )
    expect(masked.stdout).toBe("[secret:LOCAL_URL] [secret:LOCAL_APP]\n")

    // -- On disk (T1, T2): inside this test's own runtime directory, owner-only.
    const runtime = runtimeDirOf(urlServer)
    expect(runtime.startsWith(`${urlServer.dir}/`)).toBe(true)
    expect(modeOf(runtime)).toBe(0o700)
    expect(modeOf(join(runtime, "secrets"))).toBe(0o700)
    expect(modeOf(urlServer.storeDir)).toBe(0o700)
    expect(lstatSync(urlServer.storeDir).isDirectory()).toBe(true)
    const files = readdirSync(urlServer.storeDir).sort()
    expect(files).toEqual(
      ["LOCAL_APP", "LOCAL_URL"].map((n) => `${Buffer.from(n).toString("hex")}.secret`).sort(),
    )
    for (const f of files) {
      const s = lstatSync(join(urlServer.storeDir, f))
      expect(s.isFile() && s.nlink === 1 && s.uid === process.getuid?.()).toBe(true)
      expect(s.mode & 0o777).toBe(0o600)
    }

    // -- 1Password was never involved.
    expect(urlServer.opLog()).toEqual([])
    expect(appServer.opLog()).toEqual([])

    // -- S6: each value is in its entry file and in no other file either server left.
    const roots = [urlServer.dir, appServer.dir]
    expectHeldOnlyBy(urlValue, roots, [entryPath(urlServer.storeDir, "LOCAL_URL")])
    expectHeldOnlyBy(appValue, roots, [entryPath(urlServer.storeDir, "LOCAL_APP")])
  })
})

// ===========================================================================
// 2. The command line and the server share the store
// ===========================================================================

describe(`the command line and the server share the store (${serverMode()})`, () => {
  it.runIf(hasPty)(
    `T9 I11: a user whose browser cannot open the form's link is told the command that stores the secret, it works as shown, and the agent is told to look with secrets_list${ifNoPty}`,
    { timeout: 90_000 },
    async () => {
      let message = ""
      const server = await startServer({
        providers: "unset",
        elicitation: {
          modes: ["url"],
          answers: [
            (params) => {
              message = String((params as { message?: unknown }).message)
              return { action: "decline" }
            },
          ],
        },
      })
      const r = ok(
        await server.callTool("secret_request", {
          name: "REMOTE",
          fields: ["user", "password"],
          reason: "Log in to the staging database.",
        }),
      )
      expect(r.structuredContent).toMatchObject({ status: "declined" })
      const command = "secrets add REMOTE --field user --field password"
      expect(message).toContain(
        "The link opens only in a browser on the computer where `secrets` runs; otherwise, " +
          `run \`${command}\` in a terminal there.`,
      )
      expect(resultText(r)).toContain(`(with \`${command}\` in a terminal): look with secrets_list`)

      const added = runPty(command.split(" ").slice(1), cliEnvFor(server), [
        { expect: "REMOTE.user secret" },
        { send: "n" },
        { expect: "Value for REMOTE.user" },
        { send: "admin\r" },
        { expect: "REMOTE.password secret" },
        { send: "\r" },
        { expect: "Value for REMOTE.password" },
        { send: `${makeCanary("remote")}\r` },
        { expect: "Stored" },
      ])
      expect(added.status, added.text + added.stderr.toString()).toBe(0)
      expect((await listSecrets(server)).map((s) => s.name)).toEqual(["REMOTE"])
    },
  )

  it.runIf(hasPty)(
    `T9 X6 S7 C1 S1 S6: secrets add stores where the running server lists and runs it; secrets remove makes the server stop listing it and refuse a run binding it; a secret stored through the form is in secrets list${ifNoPty}`,
    { timeout: 90_000 },
    async () => {
      const server = await startServer({ providers: "unset", apps: true })
      const env = cliEnvFor(server)
      const value = makeCanary("clivalue")

      // secrets add, typed at the hidden prompt.
      const added = addOnTerminal(env, "CLI_KEY", value)
      expect(added.status, added.text + added.stderr.toString()).toBe(0)
      expect(leaksIn("terminal", added.output).concat(leaksIn("stderr", added.stderr))).toEqual([])
      expect(existsSync(entryPath(server.storeDir, "CLI_KEY"))).toBe(true)

      // The running server sees it at once and runs it (approved).
      const listed = await listSecrets(server)
      expect(listed.map((s) => [s.name, s.provider])).toEqual([["CLI_KEY", "local"]])
      expect(listed[0]?.expiresAt).toBeDefined()
      const user = approver()
      const runner = await startServer({
        providers: "unset",
        elicitation: { answers: [user.answer] },
      })
      expect(runner.storeDir).toBe(server.storeDir)
      const ran = output(
        await runner.callTool("run", { command: digests("K"), env: { K: "CLI_KEY" } }),
      )
      expect(ran.stdout).toBe(`K ${sha256(value)}\n`)
      expect(parsePrompt(user.prompts[0] as ShownPrompt).bindings[0]?.store).toBe("local store")

      // secrets remove: gone for the server too; a run binding it is refused and nothing runs.
      const removed = runPty(["remove", "CLI_KEY"], env, [
        { expect: "Remove CLI_KEY" },
        { send: "y" },
        { expect: "Removed" },
      ])
      expect(removed.status, removed.text).toBe(0)
      expect(existsSync(entryPath(server.storeDir, "CLI_KEY"))).toBe(false)
      expect(await listSecrets(server)).toEqual([])
      const sentinel = join(server.dir, "sentinel")
      const refused = await server.callTool("run", {
        command: touch(sentinel),
        env: { K: "CLI_KEY" },
      })
      expect(refused.isError).toBe(true)
      expect(resultText(refused)).toContain("CLI_KEY")
      await settle()
      expect(ranCount(sentinel)).toBe(0)

      // The server stores one through the form (the App's submit); secrets list shows it.
      const formValue = makeCanary("formvalue")
      const requested = ok(
        await server.callTool("secret_request", { name: "FORM_KEY", reason: "t" }),
      )
      const stored = ok(
        await submitForm(server, {
          token: appToken(requested),
          fields: { value: { value: formValue, sensitive: true } },
          storage: { provider: "local", ttlSeconds: HOUR },
        }),
      )
      expect(stored.structuredContent).toMatchObject({ status: "stored", provider: "local" })
      const list = runCli(["list"], env)
      expect(list.status, list.stderr).toBe(0)
      expect(list.stdout).toMatch(
        /^Stores: local store\nNAME\s+STORE\s+EXPIRES\s+FIELDS\nFORM_KEY\s+local store\s+\d{4}-\d\d-\d\d \d\d:\d\d UTC \(in (59 min|1 hour)\)\s+value \(secret\)\n$/,
      )
      expect(leaksIn("stdout", list.stdout).concat(leaksIn("stderr", list.stderr))).toEqual([])

      // S6: no value outside its entry file (CLI_KEY's file is gone, so: nowhere).
      const roots = [server.dir, runner.dir]
      expectHeldOnlyBy(value, roots, [])
      expectHeldOnlyBy(formValue, roots, [entryPath(server.storeDir, "FORM_KEY")])
      expect(server.opLog()).toEqual([])
    },
  )
})

// ===========================================================================
// 2b. Values of several lines: the form and secrets add --multiline, then run
// ===========================================================================

/** argv printing sha256 of `$K`, its number of LFs and whether it has a CR: never the value. */
const linesDigest = js(
  `const v = process.env.K ?? ""; console.log(require("crypto").createHash("sha256").update(v).digest("hex"), v.split("\\n").length - 1, v.includes("\\r"))`,
)

describe(`values of several lines end to end (${serverMode()})`, { timeout: 90_000 }, () => {
  it("I9 X2 S2 S6: a value of several lines pasted into the real localhost form is stored canonical; the child gets every line (its digest and line count, from the child); printed raw, with echo, unquoted echo, CRLF line endings, one line alone or JSON-escaped, every line of 16+ bytes is masked; a shorter line printed on its own is not (the documented limit)", async () => {
    const opener = linkOpener()
    const user = approver()
    const server = await startServer({
      providers: ["local"],
      elicitation: {
        modes: ["form", "url"],
        answers: [opener.answer, user.answer, user.answer],
      },
    })
    // One canary per line, then a line too short to be masked on its own.
    const lines = [makeCanary(), makeCanary(), makeCanary()]
    const SHORT = "end"
    const pasted = `${lines.join("\r\n")}\r\n${SHORT}\r\n\r\n`
    const canonical = `${lines.join("\n")}\n${SHORT}\n`

    const pending = server.callTool("secret_request", { name: "PEM", reason: "Deploy key." })
    const page = await storeThroughLocalPage(await opener.url, pasted)
    expect(page.outcome).toContain("is now in the local store on this computer")
    expect(scanForLeaks(page.seen)).toEqual([])
    ok(await pending)
    // secrets_list does not say the value has several lines.
    const listed = await listSecrets(server)
    expect(listed.map((x) => [x.name, x.fields])).toEqual([
      ["PEM", [{ name: "value", sensitive: true }]],
    ])

    const got = output(await server.callTool("run", { command: linesDigest, env: { K: "PEM" } }))
    expect(got.stdout).toBe(`${sha256(canonical)} 4 false\n`)

    const script = [
      `printf '%s' "$K"; printf '\\n--raw--\\n'`,
      `echo "$K"; printf -- '--echo--\\n'`,
      `echo $K; printf -- '--unquoted--\\n'`,
      `printf '%s' "$K" | sed 's/$/\\r/'; printf -- '--crlf--\\n'`,
      `printf '%s' "$K" | sed -n 2p; printf -- '--line2--\\n'`,
      `${JSON.stringify(NODE)} -e 'process.stdout.write(JSON.stringify(process.env.K))'; printf -- '\\n--json--\\n'`,
      `printf '%s' "$K" | sed -n 4p; printf -- '--short--\\n'`,
    ].join("\n")
    const printed = output(
      await server.callTool("run", { command: ["/bin/sh", "-c", script], env: { K: "PEM" } }),
    )
    expect(printed.exitCode).toBe(0)
    for (const line of lines) expect(printed.stdout).not.toContain(line)
    expect(scanForLeaks(printed.stdout)).toEqual([])
    // A mask can take the line break next to a line with it (a window of the value spans it).
    const sections = printed.stdout.split(/\n?--[a-z0-9]+--\n?/)
    expect(sections).toHaveLength(8)
    // Every print but the short line's carries the mask, and no line in the clear.
    for (const section of sections.slice(0, 6)) expect(section).toContain("[secret:PEM]")
    // The documented limit: a line under 16 bytes, printed on its own, is not masked.
    expect(sections[6]).toBe(SHORT)
    expect(printed.secrets).toEqual([{ env: "K", secret: "PEM", masked: true }])

    // S6: the lines are in the entry file and nowhere else on disk.
    for (const line of lines) {
      expectHeldOnlyBy(line, [server.dir], [entryPath(server.storeDir, "PEM")])
    }
  })

  it.runIf(hasPty)(
    `T9 X2 S7: secrets add --multiline stores a pasted value of several lines where the running server runs it: the child gets it canonical; secrets list and secrets_list do not say it has several lines${ifNoPty}`,
    async () => {
      const server = await startServer({ providers: "unset" })
      const env = cliEnvFor(server)
      const lines = [makeCanary(), makeCanary(), makeCanary()]
      const added = runPty(["add", "PEM", "--multiline"], env, [
        { expect: "secret" },
        { send: "\r" },
        { expect: "finish with Ctrl-D" },
        { send: `${lines.join("\r")}\r` },
        { send: "\x04" },
        { expect: "Stored" },
      ])
      expect(added.status, added.text + added.stderr.toString()).toBe(0)
      expect(leaksIn("terminal", added.output).concat(leaksIn("stderr", added.stderr))).toEqual([])

      const listed = await listSecrets(server)
      expect(listed.map((x) => [x.name, x.fields])).toEqual([
        ["PEM", [{ name: "value", sensitive: true }]],
      ])
      const list = runCli(["list"], env)
      expect(list.stdout).toMatch(/\nPEM\s+local store\s+.*\s+value \(secret\)\n$/)

      const user = approver()
      const runner = await startServer({
        providers: "unset",
        elicitation: { answers: [user.answer] },
      })
      const got = output(await runner.callTool("run", { command: linesDigest, env: { K: "PEM" } }))
      expect(got.stdout).toBe(`${sha256(`${lines.join("\n")}\n`)} 3 false\n`)
      // The run prompt names the secret, its store and expiry, as for any value.
      expect(parsePrompt(user.prompts[0] as ShownPrompt).bindings[0]?.store).toBe("local store")
    },
  )
})

// ===========================================================================
// 3. Expiry, with real time
// ===========================================================================

describe(`expiry end to end (${serverMode()})`, () => {
  it("T4 C4: an entry that expires while its run prompt is open is refused after the approval and nothing runs; it then disappears from secrets_list, its file is deleted, and a new run binding it is refused before any prompt (about 4 s of real waiting)", async () => {
    let expiresAt = 0
    const server = await startServer({
      providers: ["local"],
      elicitation: {
        answers: [
          // The user approves only once the entry has expired.
          async () => {
            while (Date.now() < expiresAt + 500) await new Promise((r) => setTimeout(r, 100))
            return { action: "accept", content: { approve: true } }
          },
        ],
      },
    })
    // The minimum lifetime (60 s), backdated so that 3 s of it are left.
    const entry = await writeLocal(server, "SOON", {
      ttlSeconds: 60,
      createdAt: Date.now() - 57_000,
    })
    expiresAt = entry.expiresAt
    const file = entryPath(server.storeDir, "SOON")
    const listed = await listSecrets(server)
    expect(listed.map((s) => s.name)).toEqual(["SOON"])
    expect(Date.parse(listed[0]?.expiresAt ?? "")).toBe(entry.expiresAt)

    const sentinel = join(server.dir, "sentinel")
    const started = Date.now()
    const late = await server.callTool("run", { command: touch(sentinel), env: { K: "SOON" } })
    expect(Date.now()).toBeGreaterThan(entry.expiresAt)
    expect(late.isError).toBe(true)
    expect(resultText(late)).toContain("Secret SOON has expired; ask the user to store it again")
    expect(ranCount(sentinel)).toBe(0)
    // Measured, so the report can say how long this takes.
    expect(Date.now() - started).toBeLessThan(10_000)

    // Gone for the agent, and from disk once seen.
    expect(await listSecrets(server)).toEqual([])
    expect(existsSync(file)).toBe(false)
    const again = await server.callTool("run", { command: touch(sentinel), env: { K: "SOON" } })
    expect(again.isError).toBe(true)
    expect(server.elicitations).toHaveLength(1)
    await settle()
    expect(ranCount(sentinel)).toBe(0)
    expectHeldOnlyBy(entry.values.value as string, [server.dir], [])
  })

  it("T4 T3: the sweep at start deletes an expired entry and a temporary file left by a crash, without any listing; a live entry stays", async () => {
    // A first server only to give this test its runtime directory and store.
    const first = await startServer({ providers: ["local"] })
    const live = await writeLocal(first, "LIVE")
    const expired = await writeLocal(first, "EXPIRED", {
      ttlSeconds: 60,
      createdAt: Date.now() - 120_000,
    })
    const leftover = join(first.storeDir, `.tmp-${"ab".repeat(16)}`)
    writeFileSync(leftover, `half a write ${makeCanary("partial")}`, { mode: 0o600 })
    await first.close()
    expect(existsSync(entryPath(first.storeDir, "EXPIRED"))).toBe(true)

    const second = await startServer({ providers: ["local"] })
    expect(second.storeDir).toBe(first.storeDir)
    expect(
      await waitFor(
        () => !existsSync(entryPath(second.storeDir, "EXPIRED")) && !existsSync(leftover),
        10_000,
      ),
    ).toBe(true)
    expect(existsSync(entryPath(second.storeDir, "LIVE"))).toBe(true)
    expect((await listSecrets(second)).map((s) => s.name)).toEqual(["LIVE"])
    expectHeldOnlyBy(expired.values.value as string, [first.dir], [])
    expectHeldOnlyBy(live.values.value as string, [first.dir], [entryPath(first.storeDir, "LIVE")])
  })
})

// ===========================================================================
// 4. Both stores enabled
// ===========================================================================

describe(`both stores enabled (${serverMode()})`, () => {
  const BOTH = ["local", "onepassword"] as const

  it(
    `I11 I2 C3 P5 I6 L1 S6: the form offers both with the local store preselected and links only for 1Password; each choice lands in that store only; one run binds one secret from each and the prompt names both; a name one store holds cannot be created in the other through the form or secrets add, and its overwrite offers only the holding store${withoutPty}`,
    { timeout: 90_000 },
    async () => {
      const user = approver()
      const server = await startServer({
        apps: true,
        providers: [...BOTH],
        linkVaults: ["Shared"],
        seed: { vaults: { Agents: [], Shared: [] } },
        elicitation: { answers: Array.from({ length: 6 }, () => user.answer), allowUnused: true },
      })
      const creates = () =>
        server
          .opLog()
          .filter((r) => r.argv[0] === "item" && (r.argv[1] === "create" || r.argv[1] === "edit"))

      // The offer: both stores, local preselected, links only for 1Password.
      const first = ok(await server.callTool("secret_request", { name: "TO_OP", reason: "t" }))
      expect(offerOf(first)).toEqual({
        providers: [
          {
            id: "local",
            label: "local store",
            expiry: { defaultSeconds: DAY, minSeconds: 60, maxSeconds: 604_800 },
            links: false,
          },
          { id: "onepassword", label: "1Password", location: "Agents", links: true },
        ],
        defaultProvider: "local",
      })
      expect((first._meta?.[META_KEY] as { link?: unknown } | undefined)?.link).toBeDefined()

      // To 1Password: an item in the vault, nothing in the local store.
      const opValue = makeCanary("tooponly")
      const toOp = ok(
        await submitForm(server, {
          token: appToken(first),
          fields: { value: { value: opValue, sensitive: true } },
          storage: { provider: "onepassword" },
        }),
      )
      expect(toOp.structuredContent).toEqual({ status: "stored", provider: "onepassword" })
      expect(itemOf(server, "TO_OP")).toBeDefined()
      expect(existsSync(entryPath(server.storeDir, "TO_OP"))).toBe(false)

      // To the local store: an entry file, nothing in 1Password.
      const second = ok(await server.callTool("secret_request", { name: "TO_LOCAL", reason: "t" }))
      const localValue = makeCanary("tolocalonly")
      const toLocal = ok(
        await submitForm(server, {
          token: appToken(second),
          fields: { value: { value: localValue, sensitive: true } },
          storage: { provider: "local", ttlSeconds: HOUR },
        }),
      )
      expect(toLocal.structuredContent).toMatchObject({ status: "stored", provider: "local" })
      expect(existsSync(entryPath(server.storeDir, "TO_LOCAL"))).toBe(true)
      expect(itemOf(server, "TO_LOCAL")).toBeUndefined()
      expect(creates()).toHaveLength(1)

      // One run, one secret from each store; the prompt names both sources.
      const ran = output(
        await server.callTool("run", {
          command: digests("A", "B"),
          env: { A: "TO_OP", B: "TO_LOCAL" },
        }),
      )
      expect(ran.stdout).toBe(`A ${sha256(opValue)}\nB ${sha256(localValue)}\n`)
      const parsed = parsePrompt(user.prompts.at(-1) as ShownPrompt)
      expect(parsed.localStoreNotice).toBe(true)
      const shown = parsed.bindings
      expect(shown[0]).toEqual({
        env: "A",
        secret: "TO_OP",
        store: "1Password",
        location: "Agents",
      })
      expect(shown[1]).toMatchObject({ env: "B", secret: "TO_LOCAL", store: "local store" })
      expect(shown[1]?.expiresAt).toBeDefined()

      // P5 through the form: each name, in either letter case, is pinned to the store holding it.
      for (const [name, holder, other] of [
        ["TO_OP", "onepassword", { provider: "local", ttlSeconds: HOUR }],
        ["to_op", "onepassword", { provider: "local", ttlSeconds: HOUR }],
        ["TO_LOCAL", "local", { provider: "onepassword" }],
        ["To_Local", "local", { provider: "onepassword" }],
      ] as const) {
        const asked = user.prompts.length
        const r = await server.callTool("secret_request", { name, reason: "Rotate." })
        if (r.isError === true) {
          // Refused outright (a name another store holds, in another case): nothing to submit.
          expect(resultText(r), name).toMatch(/already|exists/)
          continue
        }
        if (user.prompts.length === asked) {
          // Another letter case: a new secret for the agent, so both stores are offered,
          // but the other store refuses a name that differs only by case (P5).
          const r2 = await submitForm(server, {
            token: appToken(r),
            fields: { value: { value: makeCanary("clash"), sensitive: true } },
            storage: other,
          })
          expect(r2.structuredContent, name).toEqual({ error: "exists" })
          expect(resultText(r2), name).toBe("The secret already exists. Nothing was stored.")
          continue
        }
        // An overwrite: the approval names the holding store first.
        expect(shortParts(user.prompts.at(-1)?.message ?? "")?.[0], name).toMatch(
          holder === "local"
            ? /^REPLACE `\w+` in local store \(.+ left\)$/
            : /^REPLACE `\w+` in 1Password `"Agents"`$/,
        )
        expect(
          (offerOf(r) as { providers: ReadonlyArray<{ id: string }> }).providers,
          name,
        ).toEqual([expect.objectContaining({ id: holder })])
        const moved = ok(
          await submitForm(server, {
            token: appToken(r),
            fields: { value: { value: makeCanary("moved"), sensitive: true } },
            storage: other,
          }),
        )
        expect(moved.structuredContent, name).toEqual({ error: "invalid", fields: {} })
        ok(await server.callTool("secret_submit", { token: appToken(r), cancel: true }))
      }
      expect(creates()).toHaveLength(1)
      expect(readdirSync(server.storeDir)).toEqual([
        `${Buffer.from("TO_LOCAL").toString("hex")}.secret`,
      ])

      // P5 through secrets add: a name 1Password holds, in any case, is refused before any value is asked.
      if (hasPty) {
        const env = cliEnvFor(
          server,
          { ...server.fakeOp.env, SECRETS_PROVIDERS: "local,onepassword" },
          server.fakeOp.binDir,
        )
        for (const name of ["TO_OP", "to_op"]) {
          // The refusal goes to stderr, before any prompt: nothing to wait for on the terminal.
          const r = runPty(["add", name], env, [])
          expect(r.status, name).toBe(1)
          expect(r.stderr.toString(), name).toBe(
            "secrets: TO_OP is already in 1Password; a name can be in only one store (compared ignoring case). Nothing was stored\n",
          )
          expect(r.text).not.toContain("typing is not shown")
        }
        expect(readdirSync(server.storeDir)).toHaveLength(1)
      }

      // S6: each value is in its own store only.
      const fakeOpDir = join(server.fakeOp.binDir, "..")
      const local = holdersOf(localValue, [server.dir])
      expect(local).toEqual([entryPath(server.storeDir, "TO_LOCAL")])
      const op = holdersOf(opValue, [server.dir])
      expect(op.length).toBeGreaterThan(0)
      expect(op.filter((f) => !f.startsWith(`${fakeOpDir}/`))).toEqual([])
    },
  )

  it("P5 C1: a name planted in both stores (any letter case) is listed in both as ambiguous and every run binding it is refused before any prompt; other secrets still run", async () => {
    const opDup = makeCanary("opdup")
    const opDup2 = makeCanary("opdup2")
    const server = await startServer({
      providers: [...BOTH],
      seed: {
        vaults: {
          Agents: [
            { title: "DUP", fields: { value: opDup } },
            { title: "dup2", fields: { value: opDup2 } },
          ],
        },
      },
      elicitation: { answers: [approver().answer] },
    })
    await writeLocal(server, "DUP")
    await writeLocal(server, "DUP2")
    const clean = await writeLocal(server, "CLEAN")
    const listed = await listSecrets(server)
    expect(listed.map((s) => `${s.name} ${s.provider} ${s.ambiguous ?? false}`).sort()).toEqual([
      "CLEAN local false",
      "DUP local true",
      "DUP onepassword true",
      "DUP2 local true",
      "dup2 onepassword true",
    ])
    const sentinel = join(server.dir, "sentinel")
    for (const name of ["DUP", "DUP2", "dup2"]) {
      const r = await server.callTool("run", { command: touch(sentinel), env: { K: name } })
      expect(r.isError, name).toBe(true)
      expect(resultText(r), name).toContain("is ambiguous")
      expect(resultText(r), name).toContain("Nothing was run.")
    }
    expect(server.elicitations).toEqual([])
    // Nothing value-returning was asked of 1Password.
    expect(server.opLog().filter((r) => r.argv[1] === "get")).toEqual([])
    await settle()
    expect(ranCount(sentinel)).toBe(0)
    expect(
      output(await server.callTool("run", { command: digests("K"), env: { K: "CLEAN" } })).stdout,
    ).toBe(`K ${sha256(clean.values.value as string)}\n`)
  })
})

describe(`one name twice in 1Password (${serverMode()})`, () => {
  it("P5 C1 I6: it is listed as ambiguous for the agent and in the terminal, and a run or a form for it is refused before anyone is asked", async () => {
    const server = await startServer({
      apps: true,
      seed: {
        vaults: {
          Agents: [
            { title: "DUP", fields: { value: makeCanary() } },
            { title: "DUP", fields: { value: makeCanary() } },
            { title: "ONCE", fields: { value: makeCanary() } },
          ],
        },
      },
      elicitation: { answers: [] },
    })
    const listed = await listSecrets(server)
    expect(listed.map((s) => [s.name, s.ambiguous])).toEqual([
      ["DUP", true],
      ["ONCE", undefined],
    ])
    const why =
      "Secret DUP is ambiguous: 1Password holds more than one secret of that name, so none is " +
      "used; ask the user to remove or rename all but one."
    const ran = await server.callTool("run", { command: ["true"], env: { K: "DUP" } })
    expect(ran.isError).toBe(true)
    expect(resultText(ran)).toBe(`${why} Nothing was run.`)
    const asked = await server.callTool("secret_request", { name: "DUP", reason: "t" })
    expect(asked.isError).toBe(true)
    expect(asked._meta?.[META_KEY]).toBeUndefined()
    expect(resultText(asked)).toBe(`${why} Nothing was stored.`)
    expect(server.elicitations).toEqual([])
    expect(server.opLog().filter((r) => r.argv[1] === "get")).toEqual([])
    const env = cliEnvFor(
      server,
      { ...server.fakeOp.env, SECRETS_PROVIDERS: "onepassword" },
      server.fakeOp.binDir,
    )
    const cli = runCli(["list"], env)
    expect(cli.stdout).toMatch(/\nDUP .*\[more than one secret has this name: every run/)
    expect(cli.stderr).toBe("")
  })
})

describe(`both stores enabled, one of them unreadable (${serverMode()})`, () => {
  const BOTH = ["local", "onepassword"] as const

  /** `secrets_list`, which must succeed: its secrets by name, and the stores it could not read. */
  const partly = async (server: E2EServer) => {
    const r = ok(await server.callTool("secrets_list"))
    // First, for a client that cuts off a long result.
    const order = ["unavailable", "secrets"].filter((k) => k in (r.structuredContent as object))
    expect(Object.keys(r.structuredContent as object)).toEqual(order)
    expect(resultText(r).startsWith(`{"${order[0]}":`)).toBe(true)
    const body = r.structuredContent as {
      secrets: ReadonlyArray<{ name: string }>
      unavailable?: ReadonlyArray<{ provider: string; message: string }>
    }
    return { names: body.secrets.map((s) => s.name), unavailable: body.unavailable }
  }

  it(`P5 S7 S6 C1: with 1Password locked, secrets_list and secrets list still show the local secrets and name 1Password, secrets remove works, and every run binding a secret and every save is refused, saying why; all of it works again once it is unlocked${withoutPty}`, async () => {
    const server = await startServer({
      apps: true,
      providers: [...BOTH],
      seed: { vaults: { Agents: [{ title: "THERE", fields: { value: makeCanary() } }] } },
      elicitation: { answers: [approver().answer] },
    })
    const here = await writeLocal(server, "HERE")
    await writeLocal(server, "OLD")
    expect(await partly(server)).toEqual({
      names: ["HERE", "OLD", "THERE"],
      unavailable: undefined,
    })
    // A form that is open when 1Password locks.
    const form = ok(await server.callTool("secret_request", { name: "NEW", reason: "t" }))
    const submit = () =>
      submitForm(server, {
        token: appToken(form),
        fields: { value: { value: makeCanary(), sensitive: true } },
        storage: { provider: "local", ttlSeconds: HOUR },
      })

    server.fakeOp.setFailMode("not-signed-in")
    const listed = await partly(server)
    expect(listed.names).toEqual(["HERE", "OLD"])
    expect(listed.unavailable).toEqual([
      { provider: "onepassword", message: expect.stringContaining("not signed in") },
    ])
    const why =
      "1Password could not be read: the 1Password CLI (op) has no account or is not signed in;"
    const remedy = "leave onepassword out of SECRETS_PROVIDERS and restart the server"
    const sentinel = join(server.dir, "sentinel")
    const refused = await server.callTool("run", {
      command: touch(sentinel),
      env: { K: "HERE" },
    })
    expect(refused.isError).toBe(true)
    expect(resultText(refused)).toContain(why)
    expect(resultText(refused)).toContain(`${remedy}. Nothing was run.`)
    const asked = await server.callTool("secret_request", { name: "OTHER", reason: "t" })
    expect(asked.isError).toBe(true)
    expect(asked._meta?.[META_KEY]).toBeUndefined()
    expect(resultText(asked)).toContain(why)
    expect(resultText(asked)).toContain(`${remedy}. Nothing was stored.`)
    expect(ok(await submit()).structuredContent).toEqual({ error: "unavailable" })
    expect(existsSync(entryPath(server.storeDir, "NEW"))).toBe(false)
    expect(server.elicitations).toEqual([])

    // The user's terminal, with the same settings.
    const env = cliEnvFor(
      server,
      { ...server.fakeOp.env, SECRETS_PROVIDERS: "local,onepassword" },
      server.fakeOp.binDir,
    )
    const cli = runCli(["list"], env)
    expect(cli.status).toBe(1)
    expect(cli.stdout.split("\n")[0]).toBe("Stores: local store")
    expect(cli.stdout).toMatch(/\nHERE\s.*\nOLD\s/)
    expect(cli.stderr).toBe(`secrets: ${listed.unavailable?.[0]?.message}\n`)
    if (hasPty) {
      const added = runPty(["add", "OTHER"], env, [])
      expect(added.status).toBe(1)
      expect(added.stderr.toString()).toContain(`secrets: ${why}`)
      expect(added.stderr.toString()).toContain(`${remedy}. Nothing was stored\n`)
      expect(added.text).not.toContain("typing is not shown")
      const removed = runPty(["remove", "OLD"], env, [
        { expect: "Remove OLD" },
        { send: "y" },
        { expect: "Removed OLD" },
      ])
      expect(removed.status, removed.stderr.toString()).toBe(0)
      expect((await partly(server)).names).toEqual(["HERE"])
    }

    server.fakeOp.setFailMode(undefined)
    expect((await partly(server)).unavailable).toBeUndefined()
    expect(ok(await submit()).structuredContent).toMatchObject({ status: "stored" })
    await settle()
    expect(ranCount(sentinel)).toBe(0)
    const ran = await server.callTool("run", { command: digests("K"), env: { K: "HERE" } })
    expect(output(ran).stdout).toBe(`K ${sha256(here.values.value as string)}\n`)
  })

  it("P5 T1: with the local store unreadable, secrets_list still shows the 1Password secrets, and a run binding one is refused; an error only when neither store answers", async () => {
    const server = await startServer({
      providers: [...BOTH],
      seed: { vaults: { Agents: [{ title: "THERE", fields: { value: makeCanary() } }] } },
    })
    await writeLocal(server, "HERE")
    chmodSync(server.storeDir, 0o755)
    const localText = "the local store's directory is missing or not private to you"
    expect(await partly(server)).toEqual({
      names: ["THERE"],
      unavailable: [{ provider: "local", message: expect.stringContaining(localText) }],
    })
    const refused = await server.callTool("run", { command: ["true"], env: { K: "THERE" } })
    expect(refused.isError).toBe(true)
    expect(resultText(refused)).toContain(`The local store could not be read: ${localText}. Until`)
    expect(resultText(refused)).toContain(
      "leave local out of SECRETS_PROVIDERS and restart the server. Nothing was run.",
    )
    expect(server.elicitations).toEqual([])
    expect(server.opLog().filter((r) => r.argv[1] === "get")).toEqual([])

    server.fakeOp.setFailMode("stderr-leak")
    const none = await server.callTool("secrets_list")
    expect(none.isError).toBe(true)
    expect(resultText(none)).toContain(localText)
    expect(resultText(none)).toContain("1Password unavailable")
  })
})

// ===========================================================================
// 5. Start-up: settings and the store directory
// ===========================================================================

describe(`start-up (${serverMode()})`, { timeout: 120_000 }, () => {
  const INIT = JSON.stringify({
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: {
      protocolVersion: "2025-06-18",
      capabilities: {},
      clientInfo: { name: "e2e", version: "0" },
    },
  })

  const dirs: Array<string> = []
  afterAll(() => {
    for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true })
  })

  /**
   * Start `secrets <args>` with exactly `env` (plus PATH, HOME and a private
   * runtime directory), an `initialize` request on stdin, then stdin closed.
   * `prepare` may plant things in the runtime directory first.
   */
  const start = (
    env: Readonly<Record<string, string>>,
    prepare: (runtime: string, dir: string) => void = () => {},
    args: ReadonlyArray<string> = ["mcp"],
  ) => {
    const dir = mkdtempSync(join(tmpdir(), "secrets-e2e-start-"))
    dirs.push(dir)
    const runtime = privateRuntimeDir(dir)
    mkdirSync(join(dir, "home"))
    prepare(runtime, dir)
    const [cmd, ...rest] = secretsCommand()
    const r = spawnSync(cmd as string, [...rest.slice(0, -1), ...args], {
      encoding: "utf8",
      input: `${INIT}\n`,
      timeout: 20_000,
      cwd: dir,
      env: {
        PATH: "/usr/bin:/bin",
        HOME: join(dir, "home"),
        XDG_RUNTIME_DIR: runtime,
        ...noTranspilerCacheEnv(),
        ...env,
      },
    })
    return { status: r.status, stdout: r.stdout, stderr: r.stderr, runtime, dir }
  }

  const MIGRATION =
    "secrets keeps secrets in a local store by default, and this environment is set up " +
    "for 1Password; set SECRETS_PROVIDERS to choose: onepassword, local, or local,onepassword"
  const STORES = "(use a comma-separated list of local and onepassword)"
  const BOTH = { SECRETS_PROVIDERS: "local,onepassword" }
  const CONNECT =
    "1Password Connect is not supported: a Connect server cannot list or store items; unset " +
    "OP_CONNECT_HOST and OP_CONNECT_TOKEN and use a service account or the desktop app"

  it.each<[string, Record<string, string>]>([
    ["SECRETS_VAULT", { SECRETS_VAULT: "Agents" }],
    ["SECRETS_LINK_VAULTS", { SECRETS_LINK_VAULTS: "Shared" }],
    ["OP_SERVICE_ACCOUNT_TOKEN", { OP_SERVICE_ACCOUNT_TOKEN: "" }],
    ["OP_SESSION", { OP_SESSION: "" }],
    ["OP_SESSION_myaccount", { OP_SESSION_myaccount: "" }],
    ["OP_CONNECT_TOKEN", { OP_CONNECT_TOKEN: "" }],
    [
      "SECRETS_VAULT with SECRETS_PROVIDERS empty",
      { SECRETS_VAULT: "Agents", SECRETS_PROVIDERS: "" },
    ],
  ])(
    "P6: %s set without SECRETS_PROVIDERS refuses to start with the migration text (exit 78); no store is created and no credential is printed",
    (_, given) => {
      // Credentials are canaries; an empty one would not count as set.
      const env = Object.fromEntries(
        Object.entries(given).map(([k, v]) => [k, k.startsWith("OP_") ? makeCanary("cred") : v]),
      )
      const r = start(env)
      expect(r.status, r.stderr).toBe(78)
      expect(r.stdout).toBe("")
      expect(r.stderr).toBe(`secrets: ${MIGRATION}\n`)
      expect(leaksIn("stderr", r.stderr)).toEqual([])
      expect(existsSync(join(r.runtime, "secrets"))).toBe(false)
    },
  )

  it("P6: a Connect server's variables change nothing while only the local store is enabled, or while they are empty", () => {
    const connect = { OP_CONNECT_HOST: "http://127.0.0.1:1", OP_CONNECT_TOKEN: makeCanary() }
    for (const [env, stores] of [
      [{ SECRETS_PROVIDERS: "local", ...connect }, "local"],
      [{ ...BOTH, OP_CONNECT_HOST: "", OP_CONNECT_TOKEN: "" }, "local,onepassword"],
    ] as const) {
      const r = start(env)
      expect(r.stderr).toContain(`providers: "${stores}"`)
      expect(r.stdout).toMatch(/^\{"/)
    }
  })

  it("P6: an empty 1Password credential variable is not a 1Password setting: the server starts on the local store", () => {
    const r = start({ OP_SERVICE_ACCOUNT_TOKEN: "", OP_SESSION_x: "" })
    expect(r.stderr).toMatch(/providers: "local"/)
    expect(r.stdout).toMatch(/^\{"/)
    expect(modeOf(join(r.runtime, "secrets", "store"))).toBe(0o700)
  })

  it.each<[string, Record<string, string>, string]>([
    ["an unknown store", { SECRETS_PROVIDERS: "local,memory" }, `entry 2 is not a store ${STORES}`],
    [
      "a store in the wrong case",
      { SECRETS_PROVIDERS: "Local" },
      `entry 1 is not a store ${STORES}`,
    ],
    ["an empty entry", { SECRETS_PROVIDERS: "local,,onepassword" }, `entry 2 is empty ${STORES}`],
    ["only blanks", { SECRETS_PROVIDERS: " " }, `entry 1 is empty ${STORES}`],
    ["a repeat", { SECRETS_PROVIDERS: "local, local" }, "entry 2 repeats an earlier entry"],
    [
      "a default store that is not enabled",
      { SECRETS_PROVIDERS: "local", SECRETS_DEFAULT_PROVIDER: "onepassword" },
      "SECRETS_DEFAULT_PROVIDER must name one of the stores enabled in SECRETS_PROVIDERS",
    ],
    [
      "a default store with SECRETS_PROVIDERS unset",
      { SECRETS_DEFAULT_PROVIDER: "onepassword" },
      "SECRETS_DEFAULT_PROVIDER must name one of the stores enabled in SECRETS_PROVIDERS",
    ],
    [
      "an unknown default store",
      { SECRETS_PROVIDERS: "local,onepassword", SECRETS_DEFAULT_PROVIDER: "memory" },
      "SECRETS_DEFAULT_PROVIDER must name one of the stores enabled in SECRETS_PROVIDERS",
    ],
    [
      "SECRETS_VAULT with 1Password off",
      { SECRETS_PROVIDERS: "local", SECRETS_VAULT: "Agents" },
      "SECRETS_VAULT is set but 1Password is not enabled; add onepassword to SECRETS_PROVIDERS or unset SECRETS_VAULT",
    ],
    [
      "SECRETS_LINK_VAULTS with 1Password off",
      { SECRETS_PROVIDERS: "local", SECRETS_LINK_VAULTS: "Shared" },
      "SECRETS_LINK_VAULTS is set but 1Password is not enabled; add onepassword to SECRETS_PROVIDERS or unset SECRETS_LINK_VAULTS",
    ],
    ["OP_CONNECT_HOST with 1Password", { ...BOTH, OP_CONNECT_HOST: "http://127.0.0.1:1" }, CONNECT],
    ["OP_CONNECT_TOKEN with 1Password", { ...BOTH, OP_CONNECT_TOKEN: "x" }, CONNECT],
  ])("P4 P6: %s refuses to start (exit 78, fixed text); no store is created", (_, env, text) => {
    const r = start(env)
    expect(r.status, r.stderr).toBe(78)
    expect(r.stdout).toBe("")
    expect(r.stderr).toBe(
      `secrets: ${text.startsWith("entry") ? `SECRETS_PROVIDERS: ${text}` : text}\n`,
    )
    expect(existsSync(join(r.runtime, "secrets"))).toBe(false)
  })

  /**
   * What the user sees when the store directory is not private: the server
   * does not start (it does not start and report the store unavailable
   * later). Exit 78, like every refusal to start for an unsafe environment;
   * stderr is the one line `secrets list` prints for the same directory,
   * never the directory's path.
   */
  const UNAVAILABLE =
    "secrets: Local store unavailable (store-unavailable): the local store's directory is missing or not private to you\n"

  it.each<[string, (runtime: string, dir: string) => void]>([
    [
      "a store directory with group and other permissions",
      (runtime) => {
        mkdirSync(join(runtime, "secrets"), { mode: 0o700 })
        mkdirSync(join(runtime, "secrets", "store"))
        chmodSync(join(runtime, "secrets", "store"), 0o755)
      },
    ],
    [
      "a store directory open to the group only",
      (runtime) => {
        mkdirSync(join(runtime, "secrets"), { mode: 0o700 })
        mkdirSync(join(runtime, "secrets", "store"))
        chmodSync(join(runtime, "secrets", "store"), 0o710)
      },
    ],
    [
      "a store directory that is a symbolic link to a private directory",
      (runtime, dir) => {
        const elsewhere = join(dir, "elsewhere")
        mkdirSync(elsewhere, { mode: 0o700 })
        chmodSync(elsewhere, 0o700)
        mkdirSync(join(runtime, "secrets"), { mode: 0o700 })
        symlinkSync(elsewhere, join(runtime, "secrets", "store"))
      },
    ],
    [
      "a loose parent (secrets/) with no store yet",
      (runtime) => {
        mkdirSync(join(runtime, "secrets"))
        chmodSync(join(runtime, "secrets"), 0o755)
      },
    ],
  ])(
    "T1: %s: the server refuses to start (exit 78, one line of fixed text), repairs nothing and creates nothing; with 1Password enabled too it still refuses",
    (_, prepare) => {
      for (const providers of [undefined, "local,onepassword"]) {
        const r = start(providers === undefined ? {} : { SECRETS_PROVIDERS: providers }, prepare)
        const store = join(r.runtime, "secrets", "store")
        const before = existsSync(store) ? lstatSync(store) : undefined
        expect(r.status, r.stderr).toBe(78)
        expect(r.stdout).toBe("")
        expect(r.stderr).toBe(UNAVAILABLE)
        expect(r.stderr).not.toContain(r.runtime)
        // Nothing was repaired or created, and nothing was written through the link.
        const after = existsSync(store) ? lstatSync(store) : undefined
        expect(after?.mode).toBe(before?.mode)
        expect(modeOf(join(r.runtime, "secrets"))).toBe(
          lstatSync(join(r.runtime, "secrets")).mode & 0o777,
        )
        if (existsSync(join(r.dir, "elsewhere")))
          expect(readdirSync(join(r.dir, "elsewhere"))).toEqual([])
        if (before === undefined) expect(existsSync(store)).toBe(false)
      }
    },
  )

  it("T1 T9: secrets list on a store directory that is not private refuses with fixed text and lists nothing", () => {
    const r = start(
      {},
      (runtime) => {
        mkdirSync(join(runtime, "secrets"), { mode: 0o700 })
        mkdirSync(join(runtime, "secrets", "store"))
        chmodSync(join(runtime, "secrets", "store"), 0o755)
      },
      ["list"],
    )
    expect(r.status).toBe(1)
    expect(r.stdout).toBe("")
    expect(r.stderr).toBe(
      "secrets: Local store unavailable (store-unavailable): the local store's directory is missing or not private to you\n",
    )
    expect(modeOf(join(r.runtime, "secrets", "store"))).toBe(0o755)
  })

  it.runIf(process.getuid?.() !== 0)(
    "T1: a private directory in which the store cannot be created stops the server with a text of its own",
    () => {
      const r = start({}, (runtime) => {
        mkdirSync(join(runtime, "secrets"), { mode: 0o700 })
        chmodSync(join(runtime, "secrets"), 0o500)
      })
      expect(r.status, r.stderr).toBe(78)
      expect(r.stdout).toBe("")
      expect(r.stderr).toBe(
        "secrets: Local store unavailable (store-unavailable): the local store could not open or create its directory or a file in it; the secrets in it are left as they are\n",
      )
      expect(modeOf(join(r.runtime, "secrets"))).toBe(0o500)
    },
  )

  const looseStore = (runtime: string) => {
    mkdirSync(join(runtime, "secrets"), { mode: 0o700 })
    mkdirSync(join(runtime, "secrets", "store"))
    chmodSync(join(runtime, "secrets", "store"), 0o755)
  }

  it.each<[string, Record<string, string>, ReadonlyArray<string>, ((runtime: string) => void)?]>([
    ["mcp: the migration refusal", { SECRETS_VAULT: "Agents" }, ["mcp"]],
    ["mcp: an OP_ variable without SECRETS_PROVIDERS", { OP_ACCOUNT: "my" }, ["mcp"]],
    ["mcp: an unknown store", { SECRETS_PROVIDERS: "memory" }, ["mcp"]],
    [
      "mcp: a lifetime that is not a whole number",
      { SECRETS_PROVIDERS: "local", SECRETS_LOCAL_TTL_SECONDS: "1.5" },
      ["mcp"],
    ],
    [
      "mcp: a timeout that is not a number",
      { SECRETS_PROVIDERS: "local", SECRETS_APPROVAL_TIMEOUT_SECONDS: "abc" },
      ["mcp"],
    ],
    [
      "mcp: an invalid SECRETS_PASS_ENV",
      { SECRETS_PROVIDERS: "local", SECRETS_PASS_ENV: "1A" },
      ["mcp"],
    ],
    [
      "mcp: the configured vault as a link vault",
      { SECRETS_PROVIDERS: "onepassword", SECRETS_LINK_VAULTS: "Agents" },
      ["mcp"],
    ],
    ["mcp: a refused Bun runtime variable", { NODE_PATH: "/nonexistent" }, ["mcp"]],
    ["mcp: a flag that would use stdin and stdout", {}, ["mcp", "--wizard"]],
    ["mcp: a store directory that is not private", {}, ["mcp"], looseStore],
    [
      "mcp: a store directory that is not private, with 1Password too",
      { SECRETS_PROVIDERS: "local,onepassword" },
      ["mcp"],
      looseStore,
    ],
    ["list: an unknown store", { SECRETS_PROVIDERS: "memory" }, ["list"]],
    ["list: a lifetime that is not a whole number", { SECRETS_LOCAL_TTL_SECONDS: "x" }, ["list"]],
    ["list: a store directory that is not private", {}, ["list"], looseStore],
    ["remove: the local store not enabled", { SECRETS_PROVIDERS: "onepassword" }, ["remove", "A"]],
  ])(
    "S1 P6 T1: %s: the refusal to start is one line of fixed text, without a stack trace or a source path",
    (_, env, args, prepare) => {
      const r = start(env, prepare, args)
      expect(r.status, r.stderr).not.toBe(0)
      expect(r.status, r.stderr).not.toBe(null)
      expect(r.stdout).toBe("")
      expect(r.stderr, r.stderr).toMatch(/^secrets: [^\n]+\n$/)
      for (const sign of ["    at ", REPO_ROOT, "$bunfs", "node_modules", r.dir]) {
        expect(r.stderr, sign).not.toContain(sign)
      }
      expect(r.stderr).not.toMatch(/\.(ts|js):\d/)
    },
  )
})

// ===========================================================================
// 6. A hostile store directory while the server runs
// ===========================================================================

describe(`a hostile store directory at run time (${serverMode()})`, () => {
  it.runIf(isLinux)(
    "T1 T2 T6 T7 S1 S6: a symbolic link, a FIFO, a loose-mode file, a hard link, an oversized file and another secret's entry under this name are listed unusable without hanging and never read; every run binding one is refused before any prompt; nothing of theirs reaches a frame or log; they are not repaired; good entries keep working",
    { timeout: 60_000 },
    async () => {
      const user = approver()
      const server = await startServer({
        providers: ["local"],
        logLevel: "all",
        elicitation: { answers: [user.answer] },
      })
      const good = await writeLocal(server, "GOOD")
      const victim = await writeLocal(server, "VICTIM")
      const loose = await writeLocal(server, "LOOSE")
      const hard = await writeLocal(server, "HARD")
      const dir = server.storeDir
      const at = (name: string) => entryPath(dir, name)

      // A file outside the store holding a canary, reached through a link.
      const outside = join(server.dir, "outside.txt")
      const outsideCanary = makeCanary("outside")
      writeFileSync(outside, outsideCanary, { mode: 0o600 })
      symlinkSync(outside, at("LINKED"))
      // A FIFO: opening it without O_NONBLOCK would hang the server.
      expect(spawnSync("mkfifo", ["-m", "600", at("PIPE")]).status).toBe(0)
      // A real entry made readable to others.
      chmodSync(at("LOOSE"), 0o644)
      // A second name for a real entry (link count 2): both are unusable.
      linkSync(at("HARD"), at("HARD2"))
      // Over 1 MiB, full of canaries.
      const bigCanary = makeCanary("big")
      writeFileSync(at("BIG"), `${bigCanary}\n`.repeat(Math.ceil((1024 * 1024 + 1) / 40)), {
        mode: 0o600,
      })
      // VICTIM's whole entry under another name (T7: the header names VICTIM).
      copyFileSync(at("VICTIM"), at("SWAPPED"))
      chmodSync(at("SWAPPED"), 0o600)
      const planted = ["LINKED", "PIPE", "LOOSE", "HARD", "HARD2", "BIG", "SWAPPED"]
      const modes = Object.fromEntries(planted.map((n) => [n, lstatSync(at(n)).mode]))

      const started = Date.now()
      const listed = await listSecrets(server)
      expect(Date.now() - started).toBeLessThan(5000)
      expect(
        listed.map((s) => `${s.name}${s.unusable === true ? " unusable" : ""}`).sort(),
      ).toEqual([
        "BIG unusable",
        "GOOD",
        "HARD unusable",
        "HARD2 unusable",
        "LINKED unusable",
        "LOOSE unusable",
        "PIPE unusable",
        "SWAPPED unusable",
        "VICTIM",
      ])
      for (const entry of listed.filter((s) => s.unusable === true)) {
        expect(entry.fields, entry.name).toEqual([])
        expect(entry.expiresAt, entry.name).toBeUndefined()
      }

      const sentinel = join(server.dir, "sentinel")
      for (const name of planted) {
        const r = await server.callTool("run", { command: touch(sentinel), env: { K: name } })
        expect(r.isError, name).toBe(true)
        expect(resultText(r), name).toContain(`Secret ${name}`)
        expect(resultText(r), name).toContain("Nothing was run.")
      }
      expect(server.elicitations).toEqual([])
      await settle()
      expect(ranCount(sentinel)).toBe(0)

      // Never repaired, never removed.
      for (const name of planted) expect(lstatSync(at(name)).mode, name).toBe(modes[name])

      // The good entries still work, and the run reads only what it binds.
      const ran = output(
        await server.callTool("run", {
          command: digests("G", "V"),
          env: { G: "GOOD", V: "VICTIM" },
        }),
      )
      expect(ran.stdout).toBe(
        `G ${sha256(good.values.value as string)}\nV ${sha256(victim.values.value as string)}\n`,
      )
      expect(parsePrompt(user.prompts[0] as ShownPrompt).bindings.map((b) => b.secret)).toEqual([
        "GOOD",
        "VICTIM",
      ])

      // Nothing of a planted file in any frame or log (the harness scans them too, after the test).
      await server.close()
      for (const canary of [
        outsideCanary,
        bigCanary,
        loose.values.value as string,
        hard.values.value as string,
        victim.values.value as string,
      ]) {
        expect(scanForLeaks(server.transcript.bytes("stdout"), [canary])).toEqual([])
        expect(scanForLeaks(server.transcript.bytes("stderr"), [canary])).toEqual([])
      }
    },
  )

  it("T1: the store directory replaced by a symbolic link while the server runs makes the store unavailable at once, with fixed text; nothing is read through the link and nothing runs", async () => {
    const server = await startServer({ providers: ["local"] })
    const kept = await writeLocal(server, "KEPT")
    expect((await listSecrets(server)).map((s) => s.name)).toEqual(["KEPT"])
    // The real directory moves away; a link to a copy of it takes its place.
    const moved = join(runtimeDirOf(server), "secrets", "moved")
    renameSync(server.storeDir, moved)
    symlinkSync(moved, server.storeDir)
    const list = await server.callTool("secrets_list")
    expect(list.isError).toBe(true)
    expect(resultText(list)).toContain(
      "the local store's directory is missing or not private to you",
    )
    const sentinel = join(server.dir, "sentinel")
    const r = await server.callTool("run", { command: touch(sentinel), env: { K: "KEPT" } })
    expect(r.isError).toBe(true)
    expect(server.elicitations).toEqual([])
    await settle()
    expect(ranCount(sentinel)).toBe(0)
    expect(readdirSync(moved)).toEqual([`${Buffer.from("KEPT").toString("hex")}.secret`])
    expect(resultLeaks(list)).toEqual([])
    expectHeldOnlyBy(
      kept.values.value as string,
      [server.dir],
      [join(moved, readdirSync(moved)[0] as string)],
    )
  })
})
