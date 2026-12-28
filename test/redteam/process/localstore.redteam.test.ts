import { spawnSync } from "node:child_process"
/**
 * Red team: the local store from the process side (C3, T9, P6, P4, X3, X6)
 * through the real `secrets` (source entrypoint, or the compiled binary with
 * SECRETS_BIN): what an approved command can do to the store, what the
 * store commands print on a terminal and on a bad command line, and how the
 * store choice is configured at start-up. Written by an independent
 * reviewer attacking the code; since then the code's author has turned the
 * tests that expected a failure (`it.fails`) into plain tests as the code was
 * fixed, rewriting some assertions to match (`git log` of this file).
 *
 * Every test gets its own runtime directory (`XDG_RUNTIME_DIR`), so neither
 * the per-user lock nor the store is ever the developer's. Every value is a
 * canary; every byte a command wrote is scanned for it.
 */
import { createHash } from "node:crypto"
import { readdirSync, readFileSync, symlinkSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { afterEach, describe, expect, it } from "vitest"
import { makeCanary } from "../../support/canary.ts"
import {
  type CliHome,
  cliCommand,
  leaksIn,
  listStore,
  makeCliHome,
  type PtyStep,
  runCli,
  runPty,
} from "../../support/e2e/cli.ts"
import { REPO_ROOT, startServer } from "../../support/e2e/harness.ts"
import { parsePrompt, shownPrompt } from "../../support/e2e/prompt.ts"
import { APPROVE, js, output, writeLocal } from "../../support/e2e/run-helpers.ts"
import { setupFakeOp } from "../../support/fake-op/index.ts"
import { hasPty, ifNoPty } from "../../support/python.ts"

const homes: Array<CliHome> = []
const home = (options?: Parameters<typeof makeCliHome>[0]) => {
  const h = makeCliHome(options)
  homes.push(h)
  return h
}
afterEach(() => {
  for (const h of homes.splice(0)) h.cleanup()
})

const sha = (b: Buffer | string) => createHash("sha256").update(b).digest("hex")

const typeValue = (value: string): ReadonlyArray<PtyStep> => [
  { expect: "secret" },
  { send: "\r" },
  { expect: "typing is not shown" },
  { send: value },
  { send: "\r" },
]

/** `secrets mcp` with `env`, stdin closed at once: its exit code and stderr (78 = refused). */
const startMcp = (env: Record<string, string>) => {
  const [cmd, ...rest] = cliCommand()
  const r = spawnSync(cmd as string, [...rest, "mcp"], {
    env,
    cwd: REPO_ROOT,
    input: "",
    encoding: "utf8",
    timeout: 30_000,
  })
  return { status: r.status, stderr: r.stderr, stdout: r.stdout }
}

describe("C3: an approved command and the local store", () => {
  it("C3: an approved command that binds no secret can read every local entry (documented), and its prompt said so", async () => {
    const server = await startServer({ providers: ["local"], elicitation: { answers: [APPROVE] } })
    await writeLocal(server, "NPM_TOKEN")
    await writeLocal(server, "DEPLOY_KEY", { fields: ["user", "password"] })
    const run = await server.callTool("run", {
      command: js(
        `const fs=require("fs"),c=require("crypto"),d=process.argv[1];` +
          `for(const f of fs.readdirSync(d).sort())console.log(f+" "+c.createHash("sha256").update(fs.readFileSync(d+"/"+f)).digest("hex"))`,
      ).concat([server.storeDir]),
    })
    // Among the server's own sentences, not in what the agent wrote.
    expect(parsePrompt(shownPrompt(server.elicitations[0]))).toMatchObject({
      env: ["none"],
      localStoreNotice: true,
    })
    const expected = readdirSync(server.storeDir)
      .sort()
      .map((f) => `${f} ${sha(readFileSync(join(server.storeDir, f)))}`)
      .join("\n")
    expect(output(run).stdout.trim()).toBe(expected)
    expect(expected.split("\n")).toHaveLength(2)
  })
})

describe("T9: the command line never prints a value", () => {
  // `usage.ts` describes every wrong invocation by kind only: at the root
  // (`secrets <value>`, a mistyped subcommand), after `secrets mcp`, and as a
  // global flag's value, as for the store commands.
  it("T9: no invocation of `secrets` echoes an argument it refuses", () => {
    const h = home()
    const value = makeCanary()
    const leaks: Array<string> = []
    for (const args of [
      [value],
      ["mcp", value],
      ["--completions", value],
      [`--${value}`],
      ["--log-level", value, "list"],
      ["add", "NPM", value],
      ["remove", value],
    ]) {
      const r = runCli(args, h.env())
      leaks.push(
        ...leaksIn(`${args.join(" ")}: stdout`, r.stdout),
        ...leaksIn(`${args.join(" ")}: stderr`, r.stderr),
      )
    }
    expect(leaks).toEqual([])
  })

  it("T9: the store commands never echo a refused argument, whichever argument carries the value", () => {
    const h = home()
    const value = makeCanary()
    for (const args of [
      ["add", "NPM", value],
      ["add", "NPM", "--field", value],
      ["add", "NPM", "--ttl", value],
      ["add", "NPM", `--ttl=${value}`],
      ["add", "NPM", `--${value}`],
      ["add", value],
      ["add", "--", "NPM", value],
      ["list", value],
      ["remove", value],
      ["remove", "NPM", value],
      ["--log-level", value, "add", "NPM"],
      [`--log-level=${value}`, "list"],
    ]) {
      const r = runCli(args, h.env())
      expect(r.status, args.join(" ")).not.toBe(0)
      expect(
        leaksIn("stdout", r.stdout).concat(leaksIn("stderr", r.stderr)),
        args.join(" "),
      ).toEqual([])
    }
  })

  // Input typed before the first prompt is drawn (Bun and the module graph
  // take a moment to start) is not echoed once `startup.ts` has put the
  // terminal in raw mode, and none of it answers the first prompt: `add`
  // discards it just before. What the kernel echoed before the process
  // turned echo off (`ahead`, typed the instant the process exists) is
  // already on the screen: the documented window. `typed` arrives after
  // echo is off and before the prompt.
  it.runIf(hasPty)(
    `T9: input typed ahead of the first prompt is neither echoed (once the process has started) nor taken as an answer${ifNoPty}`,
    async () => {
      const h = home()
      const ahead = makeCanary("ahead")
      const typed = makeCanary("typed")
      const r = runPty(["add", "NPM"], h.env(), [
        { send: ahead },
        { untilNoEcho: 20 },
        { send: `n${typed}\r` },
        { expect: "secret" },
        { sleep: 0.5 },
        { send: "\x03" },
      ])
      expect(r.failedStep).toBe(null)
      expect(r.text).not.toContain(typed)
      expect(leaksIn("stderr", r.stderr)).toEqual([])
      // Nothing after the prompt appeared shows either value.
      const prompt = r.output.indexOf("secret")
      expect(prompt).toBeGreaterThanOrEqual(0)
      expect(leaksIn("terminal after the prompt", r.output.subarray(prompt))).toEqual([])
      // The first prompt was never answered: no "no", and the value prompt never came.
      expect(r.text).not.toMatch(/ no\r\n/)
      expect(r.text).not.toContain("Value for NPM")
      expect(r.status).toBe(130)
      expect(r.echo).toBe(true)
      expect(r.icanon).toBe(true)
      expect(await listStore(h.storeDir)).toEqual([])
    },
  )

  it.runIf(hasPty)(
    `T9: a value pasted at the yes/no prompt is not echoed and not stored (only its first key answers)${ifNoPty}`,
    async () => {
      const h = home()
      const value = makeCanary("paste")
      const r = runPty(["add", "NPM"], h.env(), [
        { expect: "secret" },
        { send: `y${value}\r` },
        { expect: "typing is not shown" },
        { sleep: 0.5 },
        { send: "\x03" },
      ])
      expect(leaksIn("terminal", r.output).concat(leaksIn("stderr", r.stderr))).toEqual([])
      expect(r.echo).toBe(true)
      expect(await listStore(h.storeDir)).toEqual([])
    },
  )

  it.runIf(hasPty)(
    `T9: escape sequences, arrow keys and tabs in a typed value are refused, never stored or echoed${ifNoPty}`,
    async () => {
      const h = home()
      const value = makeCanary("ctl")
      for (const hostile of [`${value}\x1b[2J`, `${value}\t`, `${value}\x1b[A`]) {
        const r = runPty(["add", "NPM"], h.env(), [
          ...typeValue(hostile),
          { expect: "control character" },
          { send: "\x03" },
        ])
        expect(r.status, JSON.stringify(hostile)).toBe(130)
        expect(leaksIn("terminal", r.output).concat(leaksIn("stderr", r.stderr))).toEqual([])
        expect(r.echo).toBe(true)
        expect(r.icanon).toBe(true)
      }
      expect(await listStore(h.storeDir)).toEqual([])
    },
  )

  // Every piece of an escape sequence (`ESC ]` arrives as a key with no
  // text), any Ctrl key but U, and any Meta key mark the value invalid:
  // what is stored is exactly what was typed, or nothing.
  it.runIf(hasPty)(
    `T9: a typed value with any control character in it is refused, never stored altered${ifNoPty}`,
    async () => {
      const h = home()
      const value = makeCanary("ctl")
      for (const hostile of [
        `${value.slice(0, 10)}\x02${value.slice(10)}`,
        `${value}\x07`,
        `\x1b]0;${value}\x07`,
      ]) {
        runPty(["add", "NPM"], h.env(), [
          ...typeValue(hostile),
          { expect: "control character|Stored", timeout: 10 },
          { send: "\x03" },
        ])
        expect(await listStore(h.storeDir), JSON.stringify(hostile)).toEqual([])
      }
    },
  )

  it.runIf(hasPty)(
    `T9: SIGHUP, SIGTERM and SIGINT in the middle of a typed value restore the terminal and store nothing${ifNoPty}`,
    async () => {
      const h = home()
      for (const signal of ["SIGHUP", "SIGTERM", "SIGINT"]) {
        const value = makeCanary("sig")
        const r = runPty(["add", "NPM"], h.env(), [
          { expect: "secret" },
          { send: "\r" },
          { expect: "typing is not shown" },
          { send: value.slice(0, 20) },
          { sleep: 0.3 },
          { signal },
          { sleep: 1 },
        ])
        expect(leaksIn("terminal", r.output).concat(leaksIn("stderr", r.stderr)), signal).toEqual(
          [],
        )
        expect(r.output.toString("latin1"), signal).not.toContain(value.slice(0, 20))
        expect(r.echo, signal).toBe(true)
        expect(r.icanon, signal).toBe(true)
      }
      expect(await listStore(h.storeDir)).toEqual([])
    },
  )

  it("T9 S7: `secrets list` shows planted names and 1Password titles only when they are valid names: no terminal escapes reach the screen", () => {
    const op = setupFakeOp(
      {
        vaults: {
          Agents: [
            { title: "\u001b[2JCLEAR", fields: { value: makeCanary() } },
            { title: "OK_ONE", fields: { value: makeCanary() } },
            { title: `BAD${String.fromCodePoint(0x202e)}NAME`, fields: { value: makeCanary() } },
          ],
        },
      },
      join(home().dir),
    )
    const h = home({ pathFirst: op.binDir })
    const env = h.env({
      ...op.env,
      SECRETS_PROVIDERS: "local,onepassword",
      SECRETS_VAULT: "Agents",
    })
    // Create the store, then plant files whose names decode to escapes.
    expect(runCli(["list"], env).status).toBe(0)
    for (const n of ["\u001b[31mRED", "A\u0007B", "A\nB"]) {
      writeFileSync(join(h.storeDir, `${Buffer.from(n, "latin1").toString("hex")}.secret`), "x", {
        mode: 0o600,
      })
    }
    writeFileSync(join(h.storeDir, `${Buffer.from("PLANTED").toString("hex")}.secret`), "x", {
      mode: 0o600,
    })
    const r = runCli(["list"], env)
    expect(r.status, r.stderr).toBe(0)
    // No C0 or C1 control (but LF), no DEL, no bidi override on the screen.
    const bad = [...r.stdout].filter((c) => {
      const cp = c.codePointAt(0) ?? 0
      return (cp < 0x20 && cp !== 0x0a) || (cp >= 0x7f && cp <= 0x9f) || cp === 0x202e
    })
    expect(bad).toEqual([])
    expect(r.stdout).toMatch(
      /PLANTED\s+local store\s+-\s+unusable: remove it with `secrets remove PLANTED`/,
    )
    expect(r.stdout).toContain("OK_ONE")
    expect(leaksIn("stdout", r.stdout).concat(leaksIn("stderr", r.stderr))).toEqual([])
  })

  it.runIf(hasPty)(
    `T9 T8: \`secrets remove\` never touches 1Password and removes a planted symbolic link, not its target${ifNoPty}`,
    () => {
      const dir = home().dir
      const op = setupFakeOp(
        { vaults: { Agents: [{ title: "DEPLOY", fields: { value: makeCanary() } }] } },
        dir,
      )
      const h = home({ pathFirst: op.binDir })
      const env = h.env({
        ...op.env,
        SECRETS_PROVIDERS: "local,onepassword",
        SECRETS_VAULT: "Agents",
      })
      expect(runCli(["list"], env).status).toBe(0)
      const before = op.log().length
      const gone = runPty(["remove", "DEPLOY"], env, [{ sleep: 2 }])
      expect(gone.status).toBe(1)
      expect(op.log().length).toBe(before)
      const victim = join(h.dir, "victim")
      writeFileSync(victim, "keep", { mode: 0o600 })
      symlinkSync(victim, join(h.storeDir, `${Buffer.from("LINKED").toString("hex")}.secret`))
      const r = runPty(["remove", "LINKED"], env, [
        { expect: "Remove LINKED" },
        { send: "y" },
        { expect: "Removed" },
      ])
      expect(r.status, r.text).toBe(0)
      expect(readFileSync(victim, "utf8")).toBe("keep")
      expect(readdirSync(h.storeDir)).toEqual([])
      expect(op.log().length).toBe(before)
    },
  )
})

describe("P6 P4 X3: the store choice is configuration, checked at start-up", () => {
  it("P6: the migration refusal holds for every 1Password credential, also when SECRETS_PROVIDERS is set empty; no `op` runs", () => {
    const op = setupFakeOp({ vaults: { Agents: [] } }, home().dir)
    const h = home({ pathFirst: op.binDir })
    for (const extra of [
      { OP_SERVICE_ACCOUNT_TOKEN: makeCanary() },
      { OP_SESSION_myaccount: makeCanary() },
      { OP_CONNECT_TOKEN: makeCanary(), OP_CONNECT_HOST: "http://127.0.0.1:1" },
      { SECRETS_VAULT: "Agents" },
      { SECRETS_LINK_VAULTS: "Shared" },
      { SECRETS_PROVIDERS: "", OP_SERVICE_ACCOUNT_TOKEN: makeCanary() },
    ]) {
      const r = startMcp(h.env({ ...op.env, ...extra }))
      expect(r.status, JSON.stringify(Object.keys(extra))).toBe(78)
      expect(r.stderr).toContain("SECRETS_PROVIDERS")
      expect(leaksIn("stderr", r.stderr)).toEqual([])
    }
    expect(op.log()).toEqual([])
  })

  // The migration refusal counts any non-empty `OP_*` (the prefix X3
  // reserves), not only the credentials: a desktop-app user who set
  // `OP_ACCOUNT` is visibly a 1Password user.
  it("P6: an environment that shows 1Password use (OP_ACCOUNT) is never switched to the local store unasked", () => {
    const h = home()
    const r = startMcp(h.env({ OP_ACCOUNT: "my.1password.com" }))
    expect(r.status).toBe(78)
  })

  it("P4 P6: an invalid store choice refuses to start with fixed text that never quotes it; no `op` runs and no store is created", () => {
    const op = setupFakeOp({ vaults: { Agents: [] } }, home().dir)
    const h = home({ pathFirst: op.binDir })
    const canary = makeCanary()
    for (const extra of [
      { SECRETS_PROVIDERS: "memory" },
      { SECRETS_PROVIDERS: "Local" },
      { SECRETS_PROVIDERS: "local,local" },
      { SECRETS_PROVIDERS: "local," },
      { SECRETS_PROVIDERS: "local;onepassword" },
      { SECRETS_PROVIDERS: canary },
      { SECRETS_PROVIDERS: "local", SECRETS_DEFAULT_PROVIDER: "onepassword" },
      { SECRETS_PROVIDERS: "local", SECRETS_DEFAULT_PROVIDER: canary },
      { SECRETS_PROVIDERS: "local", SECRETS_VAULT: "Agents" },
      { SECRETS_PROVIDERS: "local", SECRETS_LINK_VAULTS: "Shared" },
      { SECRETS_PROVIDERS: "onepassword", OP_CONNECT_TOKEN: canary },
    ]) {
      const r = startMcp(h.env({ ...op.env, ...extra }))
      expect(r.status, JSON.stringify(extra)).toBe(78)
      expect(r.stderr).not.toContain(canary)
      expect(r.stdout).toBe("")
    }
    expect(op.log()).toEqual([])
    expect(readdirSync(h.runtimeDir)).toEqual([])
  })

  // A value that is not an integer cannot be clamped: `secrets mcp` refuses
  // it with fixed text and exit 78, as the store commands do.
  it("P6: a SECRETS_LOCAL_TTL_SECONDS that is not a whole number refuses to start with exit 78", () => {
    const h = home()
    for (const v of ["1.5", "abc", "1e3x"]) {
      const r = startMcp(h.env({ SECRETS_PROVIDERS: "local", SECRETS_LOCAL_TTL_SECONDS: v }))
      expect(r.status, v).toBe(78)
    }
  })

  it("P6: an out-of-range SECRETS_LOCAL_TTL_SECONDS is clamped, never refused; a non-integer never starts a server", () => {
    const h = home()
    const canary = makeCanary()
    for (const v of ["1.5", canary]) {
      const r = startMcp(h.env({ SECRETS_PROVIDERS: "local", SECRETS_LOCAL_TTL_SECONDS: v }))
      expect(r.status, v).not.toBe(0)
      expect(r.stderr).not.toContain(canary)
      expect(r.stdout).toBe("")
    }
    for (const v of ["-5", "0", "99999999999"]) {
      expect(
        startMcp(h.env({ SECRETS_PROVIDERS: "local", SECRETS_LOCAL_TTL_SECONDS: v })).status,
        v,
      ).toBe(0)
    }
  })

  it.runIf(hasPty)(
    `P6 X6: the store follows the lock directory exactly: one runtime directory spelled two ways shares it; another private directory does not (the documented gap)${ifNoPty}`,
    () => {
      const h = home()
      const value = makeCanary()
      const r = runPty(["add", "NPM"], h.env(), [...typeValue(value), { expect: "Stored" }])
      expect(r.status, r.text).toBe(0)
      const listWith = (runtime: string) => runCli(["list"], h.env({ XDG_RUNTIME_DIR: runtime }))
      expect(listWith(`${h.runtimeDir}/`).stdout).toContain("NPM")
      expect(listWith(`${h.runtimeDir}/./`).stdout).toContain("NPM")
      const other = join(h.dir, "other-runtime")
      spawnSync("mkdir", ["-m", "700", other])
      const elsewhere = listWith(other)
      expect(elsewhere.status).toBe(0)
      expect(elsewhere.stdout).not.toContain("NPM")
      expect(leaksIn("stdout", elsewhere.stdout)).toEqual([])
    },
  )
})
