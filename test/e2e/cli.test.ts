/**
 * The store commands of the real `secrets` (source entrypoint, or the
 * compiled binary with SECRETS_BIN): `secrets add`, `list` and `remove`
 * (T9), with the same settings, hardening and per-user lock as the server
 * (X6).
 *
 * Values are typed on a pseudo-terminal (`test/support/e2e/cli.ts`); every
 * value is a canary, and every byte a command wrote (the terminal, stdout,
 * stderr) is scanned for it. What was stored is read back with the real
 * local store code from the test's own store directory.
 */
import { spawn } from "node:child_process"
import { existsSync, readdirSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { afterEach, describe, expect, it } from "vitest"
import { WAITING_TEXT } from "../../src/cli/commands/waiting.ts"
import { makeCanary } from "../support/canary.ts"
import {
  type CliHome,
  leaksIn,
  listStore,
  makeCliHome,
  type PtyRun,
  type PtyStep,
  readStored,
  runCli,
  runCliAsync,
  runPty,
} from "../support/e2e/cli.ts"
import { serverMode } from "../support/e2e/harness.ts"
import { isMetadataOnlyOpCall, setupFakeOp } from "../support/fake-op/index.ts"
import { hasPty, ifNoPty } from "../support/python.ts"

const homes: Array<CliHome> = []
const home = (options?: Parameters<typeof makeCliHome>[0]) => {
  const h = makeCliHome(options)
  homes.push(h)
  return h
}
afterEach(() => {
  for (const h of homes.splice(0)) h.cleanup()
})

/** Answer "secret? yes", type `value`, press Enter. */
const typeValue = (value: string): ReadonlyArray<PtyStep> => [
  { expect: "secret" },
  { send: "\r" },
  { expect: "typing is not shown" },
  { probe: true },
  { send: value },
  { send: "\r" },
]

const noLeaks = (r: PtyRun) =>
  expect(leaksIn("terminal", r.output).concat(leaksIn("stderr", r.stderr))).toEqual([])

/** Store `value` as `name` in `h`'s local store through the real command. */
const add = (h: CliHome, name: string, value: string, extra: ReadonlyArray<string> = []) => {
  const r = runPty(["add", name, ...extra], h.env(), [...typeValue(value), { expect: "Stored" }])
  expect(r.status, r.text + r.stderr.toString()).toBe(0)
  noLeaks(r)
  return r
}

describe(`secrets add (${serverMode()})`, () => {
  it.runIf(hasPty)(
    `T9 S1: a value typed at the hidden prompt is stored in the local store and appears nowhere else: not on the terminal, stdout or stderr; echo is off while typing and back on after${ifNoPty}`,
    async () => {
      const h = home()
      const value = makeCanary()
      const r = add(h, "NPM_TOKEN", value)
      expect(r.probes).toEqual([{ echo: false, icanon: false }])
      expect({ echo: r.echo, icanon: r.icanon }).toEqual({ echo: true, icanon: true })
      const stored =
        /Stored NPM_TOKEN \(field value\) in the local store until \d{4}-\d\d-\d\d \d\d:\d\d UTC \(in (1 day|23 hours 59 min)\)\. The system may delete it earlier, when you log out or restart\./
      expect(r.text).toMatch(stored)
      // Nor is the value's length. Not looked for in that line, whose time can hold any number.
      const rest = r.text.replace(stored, "") + r.stderr.toString()
      expect(rest).not.toContain(String(value.length))
      expect(await readStored(h.storeDir, "NPM_TOKEN")).toBe(value)
      const [entry] = await listStore(h.storeDir)
      expect(entry?.fields.map((f) => [f.name, f.sensitive])).toEqual([["value", true]])
    },
  )

  it.runIf(hasPty)(
    `T9: several fields, each asked for in turn; one may be marked not secret${ifNoPty}`,
    async () => {
      const h = home()
      const password = makeCanary()
      const r = runPty(["add", "DB", "--field", "user", "--field", "password"], h.env(), [
        { expect: "DB.user secret" },
        { send: "n" },
        { expect: "Value for DB.user" },
        { send: "admin\r" },
        { expect: "DB.password secret" },
        { send: "\r" },
        { expect: "Value for DB.password" },
        { send: `${password}\r` },
        { expect: "Stored" },
      ])
      expect(r.status, r.text).toBe(0)
      noLeaks(r)
      expect(r.text).toContain("Stored DB (fields user, password)")
      expect(await readStored(h.storeDir, "DB", "password")).toBe(password)
      expect(await readStored(h.storeDir, "DB", "user")).toBe("admin")
      const [entry] = await listStore(h.storeDir)
      expect(entry?.fields.map((f) => [f.name, f.sensitive])).toEqual([
        ["password", true],
        ["user", false],
      ])
    },
  )

  it("T9: a piped stdin is refused (64) before anything is asked; the piped value is not printed and nothing is stored", () => {
    const h = home()
    const value = makeCanary()
    const r = runCli(["add", "NPM_TOKEN"], h.env(), `${value}\n`)
    expect(r.status).toBe(64)
    expect(r.stdout).toBe("")
    expect(r.stderr).toContain("stdin and stdout must both be a terminal")
    expect(leaksIn("stdout", r.stdout).concat(leaksIn("stderr", r.stderr))).toEqual([])
    expect(existsSync(h.storeDir) ? readdirSync(h.storeDir) : []).toEqual([])
  })

  it.runIf(hasPty)(
    `T9: a terminal on stdin with stdout redirected is refused (64) as well; so is a pipe on stdin with stdout on the terminal${ifNoPty}`,
    () => {
      const h = home()
      const value = makeCanary()
      const toFile = runPty(["add", "NPM_TOKEN"], h.env(), [], { stdout: "pipe" })
      expect(toFile.status).toBe(64)
      expect(toFile.stderr.toString()).toContain("stdin and stdout must both be a terminal")
      const piped = runPty(["add", "NPM_TOKEN"], h.env(), [], {
        stdin: "pipe",
        input: `${value}\n`,
      })
      expect(piped.status).toBe(64)
      expect(piped.text).not.toContain("secret?")
      noLeaks(piped)
      expect(existsSync(h.storeDir) ? readdirSync(h.storeDir) : []).toEqual([])
    },
  )

  it("T9: a value given as an argument is refused (64) and never printed back", () => {
    const h = home()
    const value = makeCanary()
    for (const args of [
      ["add", "NPM_TOKEN", value],
      ["add", "NPM_TOKEN", `--value=${value}`],
      ["add", value],
    ]) {
      const r = runCli(args, h.env())
      expect(r.status, args.join(" ")).toBe(64)
      expect(leaksIn("stdout", r.stdout).concat(leaksIn("stderr", r.stderr))).toEqual([])
    }
  })

  it("T9 T4: --ttl outside 1 minute..7 days, or not in the grammar, is refused (64) before anything is asked", () => {
    const h = home()
    for (const ttl of ["8d", "169h", "30s", "0m", "1.5h", "forever"]) {
      const r = runCli(["add", "NPM_TOKEN", "--ttl", ttl], h.env())
      expect(r.status, ttl).toBe(64)
      expect(r.stderr).toMatch(/^secrets: --ttl must be/)
    }
  })

  it.runIf(hasPty)(
    `T9 T4: --ttl sets the lifetime; without it, the configured default (SECRETS_LOCAL_TTL_SECONDS)${ifNoPty}`,
    async () => {
      const h = home()
      const before = Date.now()
      add(h, "SHORT", makeCanary(), ["--ttl", "30m"])
      const r = runPty(["add", "DEFAULT"], h.env({ SECRETS_LOCAL_TTL_SECONDS: "7200" }), [
        ...typeValue(makeCanary()),
        { expect: "Stored" },
      ])
      expect(r.status).toBe(0)
      expect(r.text).toContain("(in 2 hours)")
      const after = Date.now()
      const listed = await listStore(h.storeDir)
      const expires = (name: string) =>
        Date.parse(listed.find((m) => m.name === name)?.expiresAt ?? "")
      expect(expires("SHORT")).toBeGreaterThanOrEqual(before + 1800_000)
      expect(expires("SHORT")).toBeLessThanOrEqual(after + 1800_000)
      expect(expires("DEFAULT")).toBeGreaterThanOrEqual(before + 7200_000)
      expect(expires("DEFAULT")).toBeLessThanOrEqual(after + 7200_000)
    },
  )

  it.runIf(hasPty)(
    `I6 T9: replacing a local secret needs a confirmation whose default is No${ifNoPty}`,
    async () => {
      const h = home()
      const first = makeCanary()
      add(h, "NPM_TOKEN", first)
      const declined = runPty(["add", "NPM_TOKEN"], h.env(), [
        { expect: "Replace" },
        { send: "\r" },
      ])
      expect(declined.status).toBe(1)
      expect(declined.stderr.toString()).toContain("secrets: nothing was changed")
      expect(await readStored(h.storeDir, "NPM_TOKEN")).toBe(first)
      const second = makeCanary()
      const replaced = runPty(["add", "NPM_TOKEN"], h.env(), [
        { expect: "Replace" },
        { send: "y" },
        ...typeValue(second),
        { expect: "Stored" },
      ])
      expect(replaced.status, replaced.text).toBe(0)
      noLeaks(replaced)
      expect(await readStored(h.storeDir, "NPM_TOKEN")).toBe(second)
    },
  )

  it.runIf(hasPty)(
    `P5 T9: a name 1Password holds, in any case, is refused (1) before any value is asked for${ifNoPty}`,
    async () => {
      const op = setupFakeOp({
        vaults: { Agents: [{ title: "npm_token", fields: { value: makeCanary() } }] },
      })
      const h = home({ pathFirst: op.binDir })
      try {
        const r = runPty(
          ["add", "NPM_TOKEN"],
          h.env({ ...op.env, SECRETS_PROVIDERS: "local,onepassword" }),
          [{ expect: "secrets: ", stream: "stderr" }],
        )
        expect(r.failedStep).toBe(null)
        expect(r.status).toBe(1)
        expect(r.stderr.toString()).toContain("npm_token is already in 1Password")
        expect(r.text).not.toContain("typing is not shown")
        noLeaks(r)
        expect(await listStore(h.storeDir)).toEqual([])
      } finally {
        op.cleanup()
      }
    },
  )

  it.runIf(hasPty)(
    `T9: Ctrl-C at the value prompt stores nothing (130), prints nothing of what was typed, and the terminal echoes again${ifNoPty}`,
    async () => {
      const h = home()
      const value = makeCanary()
      const r = runPty(["add", "NPM_TOKEN"], h.env(), [
        { expect: "secret" },
        { send: "\r" },
        { expect: "typing is not shown" },
        { send: value.slice(0, 12) },
        { probe: true },
        { send: "\x03" },
      ])
      expect(r.status).toBe(130)
      expect(r.stderr.toString()).toBe("secrets: cancelled at the prompt; nothing was stored\n")
      expect(r.probes).toEqual([{ echo: false, icanon: false }])
      expect({ echo: r.echo, icanon: r.icanon }).toEqual({ echo: true, icanon: true })
      expect(r.text).not.toContain(value.slice(0, 12))
      expect(await listStore(h.storeDir)).toEqual([])
    },
  )

  it.runIf(hasPty).each([
    ["SIGTERM", 130],
    ["SIGINT", 130],
    ["SIGHUP", 129],
    ["SIGUSR1", 138],
  ])(
    `T9: %s at the value prompt stores nothing, exits %i and leaves the terminal echoing${ifNoPty}`,
    async (signal, code) => {
      const h = home()
      const value = makeCanary()
      const r = runPty(["add", "NPM_TOKEN"], h.env(), [
        { expect: "secret" },
        { send: "\r" },
        { expect: "typing is not shown" },
        { send: value.slice(0, 12) },
        { probe: true },
        { signal },
      ])
      expect(r.status).toBe(code)
      expect(r.probes).toEqual([{ echo: false, icanon: false }])
      expect({ echo: r.echo, icanon: r.icanon }).toEqual({ echo: true, icanon: true })
      expect(r.text + r.stderr.toString()).not.toContain(value.slice(0, 12))
      expect(await listStore(h.storeDir)).toEqual([])
    },
  )
})

describe(`secrets add: a pasted value of more than one line (${serverMode()})`, () => {
  const REFUSED =
    "secrets: the value had more than one line, so nothing was stored; to store a value of several lines use: secrets add NAME --multiline\n"

  /**
   * Three canary lines. Each later line starts with `y`, so a line that
   * reached a later prompt would answer its question with yes.
   */
  const lines = () => [makeCanary(), `y${makeCanary()}`, `y${makeCanary()}`]

  /** Entry files in the store directory (none when it was never created). */
  const entries = (h: CliHome) =>
    existsSync(h.storeDir) ? readdirSync(h.storeDir).filter((f) => f.endsWith(".secret")) : []

  /** No line anywhere: terminal, stderr, and the input left for the shell. */
  const nowhere = (r: PtyRun, pasted: ReadonlyArray<string>) => {
    const seen = [r.text, r.stderr.toString(), r.pending.toString()]
    for (const line of pasted) for (const where of seen) expect(where).not.toContain(line)
    expect(
      leaksIn("terminal", r.output).concat(
        leaksIn("stderr", r.stderr),
        leaksIn("pending input", r.pending),
      ),
    ).toEqual([])
  }

  it.runIf(hasPty).each([
    ["CR", "\r"],
    ["LF", "\n"],
    ["CR LF", "\r\n"],
  ])(
    `T9: a pasted value of three lines (%s) is refused (1) with fixed text; nothing is stored, and no line reaches the terminal, stderr or the shell${ifNoPty}`,
    (_, eol) => {
      const h = home()
      const pasted = lines()
      const r = runPty(
        ["add", "PEM"],
        h.env(),
        [
          { expect: "secret" },
          { send: "\r" },
          { expect: "typing is not shown" },
          { send: pasted.join(eol) + eol },
          { expect: "secrets: ", stream: "stderr" },
        ],
        { pending: 0.3 },
      )
      expect(r.failedStep).toBe(null)
      expect(r.status).toBe(1)
      expect(r.stderr.toString()).toBe(REFUSED)
      expect(r.text).not.toContain("Stored")
      expect(entries(h)).toEqual([])
      nowhere(r, pasted)
      expect(r.pending.length).toBe(0)
    },
  )

  it.runIf(hasPty)(
    `T9: a paste whose later lines arrive a moment after the first line break is refused just the same${ifNoPty}`,
    () => {
      const h = home()
      const pasted = lines()
      const r = runPty(
        ["add", "PEM"],
        h.env(),
        [
          { expect: "secret" },
          { send: "\r" },
          { expect: "typing is not shown" },
          { send: `${pasted[0]}\r` },
          { sleep: 0.05 },
          { send: `${pasted.slice(1).join("\r")}\r` },
          { expect: "secrets: ", stream: "stderr" },
        ],
        { pending: 0.3 },
      )
      expect(r.failedStep).toBe(null)
      expect(r.status).toBe(1)
      expect(r.stderr.toString()).toBe(REFUSED)
      expect(entries(h)).toEqual([])
      nowhere(r, pasted)
    },
  )

  it.runIf(hasPty)(
    `T9: with --field a --field b, the second line never becomes field b or answers its question; nothing is stored${ifNoPty}`,
    () => {
      const h = home()
      const pasted = lines()
      const r = runPty(
        ["add", "DB", "--field", "a", "--field", "b"],
        h.env(),
        [
          { expect: "DB.a secret" },
          { send: "\r" },
          { expect: "Value for DB.a" },
          { send: `${pasted.join("\r")}\r` },
          { expect: "secrets: ", stream: "stderr" },
        ],
        { pending: 0.3 },
      )
      expect(r.failedStep).toBe(null)
      expect(r.status).toBe(1)
      expect(r.stderr.toString()).toBe(REFUSED)
      expect(r.text).not.toContain("DB.b")
      expect(entries(h)).toEqual([])
      nowhere(r, pasted)
    },
  )

  it.runIf(hasPty)(
    `I6 T9: replacing an existing secret with a pasted value of more than one line is refused; the old entry is untouched${ifNoPty}`,
    async () => {
      const h = home()
      const old = makeCanary()
      add(h, "NPM_TOKEN", old)
      const [before] = await listStore(h.storeDir)
      const pasted = lines()
      const r = runPty(
        ["add", "NPM_TOKEN"],
        h.env(),
        [
          { expect: "Replace" },
          { send: "y" },
          ...typeValue(`${pasted.join("\r")}`),
          { expect: "secrets: ", stream: "stderr" },
        ],
        { pending: 0.3 },
      )
      expect(r.failedStep).toBe(null)
      expect(r.status).toBe(1)
      expect(r.stderr.toString()).toBe(REFUSED)
      nowhere(r, pasted)
      const [after] = await listStore(h.storeDir)
      expect(after?.revision).toBe(before?.revision)
      expect(await readStored(h.storeDir, "NPM_TOKEN")).toBe(old)
    },
  )

  it.runIf(hasPty).each([
    ["CR", "\r"],
    ["LF", "\n"],
    ["CR LF", "\r\n"],
  ])(
    `T9: a single-line value pasted with one trailing line break (%s) is stored as it is${ifNoPty}`,
    async (_, eol) => {
      const h = home()
      const value = makeCanary()
      const r = runPty(
        ["add", "NPM_TOKEN"],
        h.env(),
        [
          { expect: "secret" },
          { send: "\r" },
          { expect: "typing is not shown" },
          { send: value + eol },
          { expect: "Stored" },
        ],
        { pending: 0.3 },
      )
      expect(r.status, r.text + r.stderr.toString()).toBe(0)
      noLeaks(r)
      expect(r.pending.length).toBe(0)
      expect(await readStored(h.storeDir, "NPM_TOKEN")).toBe(value)
    },
  )

  it.runIf(hasPty)(
    `T9: input left unread when add or remove ends (declined, cancelled) is discarded, never left for the shell${ifNoPty}`,
    async () => {
      const h = home()
      add(h, "NPM_TOKEN", makeCanary())
      const left = [makeCanary(), makeCanary(), makeCanary()]
      const declined = runPty(
        ["add", "NPM_TOKEN"],
        h.env(),
        [{ expect: "Replace" }, { send: `\r${left[0]}\r` }],
        { pending: 0.3 },
      )
      expect(declined.status).toBe(1)
      const cancelled = runPty(
        ["add", "OTHER"],
        h.env(),
        [
          { expect: "secret" },
          { send: "\r" },
          { expect: "typing is not shown" },
          { send: `abc\x03${left[1]}\r` },
        ],
        { pending: 0.3 },
      )
      expect(cancelled.status).toBe(130)
      const removeDeclined = runPty(
        ["remove", "NPM_TOKEN"],
        h.env(),
        [{ expect: "Remove NPM_TOKEN" }, { send: `\r${left[2]}\r` }],
        { pending: 0.3 },
      )
      expect(removeDeclined.status).toBe(1)
      for (const [r, line] of [
        [declined, left[0]],
        [cancelled, left[1]],
        [removeDeclined, left[2]],
      ] as const) {
        expect(r.pending.toString()).not.toContain(line)
        expect(r.text).not.toContain(line)
        expect(leaksIn("pending input", r.pending)).toEqual([])
      }
      expect((await listStore(h.storeDir)).map((m) => m.name)).toEqual(["NPM_TOKEN"])
    },
  )

  /**
   * A process that takes the per-user lock once `go` exists and keeps it
   * for `seconds`: the command's store call after its last prompt waits.
   */
  const lockWhenTold = (h: CliHome, go: string, seconds: number) => {
    const holder = spawn(
      "python3",
      [
        "-I",
        "-c",
        "import fcntl, os, sys, time\n" +
          `while not os.path.exists(${JSON.stringify(go)}): time.sleep(0.01)\n` +
          `fd = os.open(${JSON.stringify(h.runtimeDir)}, os.O_RDONLY)\n` +
          `fcntl.flock(fd, fcntl.LOCK_EX)\ntime.sleep(${seconds})\n`,
      ],
      { stdio: ["ignore", "ignore", "inherit"] },
    )
    return holder
  }

  it.runIf(hasPty)(
    `T9 X6: what is typed while add waits for the lock after its last prompt is not echoed, answers nothing and never reaches the shell; the value is stored${ifNoPty}`,
    async () => {
      const h = home()
      expect(runCli(["list"], h.env()).status).toBe(0)
      const go = join(h.dir, "go")
      const holder = lockWhenTold(h, go, 2)
      try {
        const value = makeCanary()
        const typedLater = makeCanary()
        const r = runPty(
          ["add", "NPM_TOKEN"],
          h.env(),
          [
            { expect: "secret" },
            { send: "\r" },
            { expect: "typing is not shown" },
            { touch: go },
            { sleep: 0.3 },
            { send: `${value}\r` },
            { sleep: 0.6 },
            { send: `${typedLater}\r` },
            { expect: "Stored", timeout: 10 },
          ],
          { pending: 0.3 },
        )
        expect(r.failedStep).toBe(null)
        expect(r.status, r.text + r.stderr.toString()).toBe(0)
        noLeaks(r)
        expect(r.text).not.toContain(typedLater)
        expect(r.pending.toString()).not.toContain(typedLater)
        expect(leaksIn("pending input", r.pending)).toEqual([])
        expect({ echo: r.echo, icanon: r.icanon }).toEqual({ echo: true, icanon: true })
        expect(await readStored(h.storeDir, "NPM_TOKEN")).toBe(value)
      } finally {
        holder.kill()
      }
    },
  )

  it.runIf(hasPty)(
    `T9 X6: Ctrl-C while add waits for the lock after its last prompt is a signal: nothing is stored and the terminal echoes again${ifNoPty}`,
    async () => {
      const h = home()
      expect(runCli(["list"], h.env()).status).toBe(0)
      const go = join(h.dir, "go")
      const holder = lockWhenTold(h, go, 4)
      try {
        const r = runPty(["add", "NPM_TOKEN"], h.env(), [
          { expect: "secret" },
          { send: "\r" },
          { expect: "typing is not shown" },
          { touch: go },
          { sleep: 0.3 },
          { send: `${makeCanary()}\r` },
          { sleep: 0.6 },
          { send: "\x03" },
          { sleep: 1 },
        ])
        expect(r.failedStep).toBe(null)
        expect(r.status === 130 || r.signal === 2, `${r.status} ${r.signal}`).toBe(true)
        expect(r.text).not.toContain("Stored")
        noLeaks(r)
        expect({ echo: r.echo, icanon: r.icanon }).toEqual({ echo: true, icanon: true })
        expect(await listStore(h.storeDir)).toEqual([])
      } finally {
        holder.kill()
      }
    },
  )

  it.runIf(hasPty)(
    `T9 X6: a line typed while remove waits for the lock after its confirmation, which nothing reads, is discarded at exit, never left for the shell${ifNoPty}`,
    async () => {
      const h = home()
      add(h, "NPM_TOKEN", makeCanary())
      const go = join(h.dir, "go")
      const holder = lockWhenTold(h, go, 2)
      try {
        const left = makeCanary()
        const r = runPty(
          ["remove", "NPM_TOKEN"],
          h.env(),
          [
            { expect: "Remove NPM_TOKEN" },
            { touch: go },
            { sleep: 0.3 },
            { send: "y" },
            { sleep: 0.5 },
            { send: `${left}\r` },
            { expect: "Removed", timeout: 10 },
          ],
          { pending: 0.3 },
        )
        expect(r.failedStep).toBe(null)
        expect(r.status, r.stderr.toString()).toBe(0)
        expect(r.pending.toString()).not.toContain(left)
        expect(leaksIn("pending input", r.pending)).toEqual([])
        expect(await listStore(h.storeDir)).toEqual([])
      } finally {
        holder.kill()
      }
    },
  )
})

describe(`secrets add --multiline (${serverMode()})`, () => {
  const PROMPT = "? Value for PEM (several lines; typing is not shown; finish with Ctrl-D) > "
  /** One canary per line. */
  const lines = (n = 3) => Array.from({ length: n }, () => makeCanary())

  /** "secret? yes", wait for the multi-line prompt, paste `text`, Ctrl-D. */
  const pasteSteps = (text: string): ReadonlyArray<PtyStep> => [
    { expect: "secret" },
    { send: "\r" },
    { expect: "finish with Ctrl-D" },
    { probe: true },
    { send: text },
    { send: "\x04" },
  ]

  /** Nothing of `pasted` anywhere the command wrote, or in the input it left for the shell. */
  const nowhere = (r: PtyRun, pasted: ReadonlyArray<string>) => {
    for (const where of [r.text, r.stderr.toString(), r.pending.toString()]) {
      for (const line of pasted) expect(where).not.toContain(line)
    }
    expect(
      leaksIn("terminal", r.output).concat(
        leaksIn("stderr", r.stderr),
        leaksIn("pending input", r.pending),
      ),
    ).toEqual([])
  }

  it.runIf(hasPty).each([
    ["CR", "\r"],
    ["LF", "\n"],
    ["CR LF", "\r\n"],
  ])(
    `T9: a pasted value of several lines (%s), ended with Ctrl-D, is stored in canonical form (LF, one final LF); no line reaches the terminal, stderr or the shell; echo is off while typing and back on after${ifNoPty}`,
    async (_, eol) => {
      const h = home()
      const pasted = lines()
      const r = runPty(
        ["add", "PEM", "--multiline"],
        h.env(),
        [...pasteSteps(`${pasted.join(eol)}${eol}${eol}`), { expect: "Stored" }],
        { pending: 0.3 },
      )
      expect(r.failedStep, r.text + r.stderr.toString()).toBe(null)
      expect(r.status, r.text + r.stderr.toString()).toBe(0)
      expect(r.probes).toEqual([{ echo: false, icanon: false }])
      expect({ echo: r.echo, icanon: r.icanon }).toEqual({ echo: true, icanon: true })
      expect(r.text).toContain(PROMPT)
      expect(r.text).toMatch(/Stored PEM \(field value\) in the local store until /)
      expect(r.stderr.toString()).toBe("")
      nowhere(r, pasted)
      expect(r.pending.length).toBe(0)
      expect(await readStored(h.storeDir, "PEM")).toBe(`${pasted.join("\n")}\n`)
    },
  )

  it.runIf(hasPty)(
    `T9: a pasted value the size of a 4096-bit private key (over 3 KB, 120 lines) is stored whole, byte for byte, and no line of it reaches the terminal, stderr or the shell${ifNoPty}`,
    async () => {
      const h = home()
      const pasted = lines(120)
      const text = `${pasted.join("\n")}\n`
      expect(text.length).toBeGreaterThan(3300)
      const r = runPty(
        ["add", "PEM", "--multiline"],
        h.env(),
        [...pasteSteps(text), { expect: "Stored" }],
        { pending: 0.3 },
      )
      expect(r.failedStep, r.text + r.stderr.toString()).toBe(null)
      expect(r.status, r.text + r.stderr.toString()).toBe(0)
      expect(r.stderr.toString()).toBe("")
      nowhere(r, pasted)
      expect(r.pending.length).toBe(0)
      expect(await readStored(h.storeDir, "PEM")).toBe(text)
    },
  )

  it.runIf(hasPty)(
    `T9: what the multi-line prompt writes does not depend on the value: a value of 2 lines and one of 8 lines give the same bytes up to the success line${ifNoPty}`,
    () => {
      const h = home()
      const run = (name: string, pasted: ReadonlyArray<string>) => {
        const r = runPty(["add", name, "--multiline"], h.env(), [
          ...pasteSteps(pasted.join("\r")),
          { expect: "Stored" },
        ])
        expect(r.status, r.text).toBe(0)
        nowhere(r, pasted)
        return r.text.slice(0, r.text.indexOf("Stored")).replaceAll(name, "NAME")
      }
      const short = lines(2)
      const long = lines(8)
      expect(run("PEM", short)).toBe(run("KEY", long))
    },
  )

  it.runIf(hasPty)(
    `T9: a control key in a multi-line value makes Ctrl-D show fixed text and ask again; the value typed then is stored, the first one nowhere${ifNoPty}`,
    async () => {
      const h = home()
      const first = lines(2)
      const second = lines(2)
      const r = runPty(
        ["add", "PEM", "--multiline"],
        h.env(),
        [
          ...pasteSteps(`${first[0]}\r\x1b[A${first[1]}\r`),
          { expect: "control character" },
          { send: `${second.join("\r")}\x04` },
          { expect: "Stored" },
        ],
        { pending: 0.3 },
      )
      expect(r.failedStep).toBe(null)
      expect(r.status, r.text).toBe(0)
      expect(r.text.split(PROMPT)).toHaveLength(3)
      nowhere(r, [...first, ...second])
      expect(await readStored(h.storeDir, "PEM")).toBe(`${second.join("\n")}\n`)
    },
  )

  it.runIf(hasPty).each([
    ["Ctrl-C", "\x03"],
    ["Esc", "\x1b"],
  ])(
    `T9: %s at a multi-line prompt cancels (130): nothing is stored and no line reaches the terminal or the shell${ifNoPty}`,
    async (_, quit) => {
      const h = home()
      const pasted = lines()
      const r = runPty(
        ["add", "PEM", "--multiline"],
        h.env(),
        [
          { expect: "secret" },
          { send: "\r" },
          { expect: "finish with Ctrl-D" },
          { send: `${pasted.join("\r")}\r` },
          { sleep: 0.2 },
          { send: quit },
          { expect: "secrets: ", stream: "stderr" },
        ],
        { pending: 0.3 },
      )
      expect(r.failedStep).toBe(null)
      expect(r.status).toBe(130)
      expect(r.stderr.toString()).toBe("secrets: cancelled at the prompt; nothing was stored\n")
      nowhere(r, pasted)
      expect(await listStore(h.storeDir)).toEqual([])
    },
  )

  it("T9: --multiline given twice, or with a value, is refused (64) before anything is asked, never quoting the value", () => {
    const h = home()
    const value = makeCanary()
    for (const args of [
      ["add", "PEM", "--multiline", "--multiline"],
      ["add", "PEM", `--multiline=${value}`],
      ["add", "PEM", "--multiline=false"],
      ["add", "PEM", "--multiline", value],
    ]) {
      const r = runCli(args, h.env())
      expect(r.status, args.join(" ")).toBe(64)
      expect(r.stdout + r.stderr).not.toContain(value)
      expect(leaksIn("stdout", r.stdout).concat(leaksIn("stderr", r.stderr))).toEqual([])
      expect(r.stderr).not.toContain("Value for")
    }
    expect(runCli(["add", "PEM", "--multiline=false"], h.env()).stderr).toBe(
      "secrets: --multiline takes no value\n",
    )
    expect(existsSync(h.storeDir) ? readdirSync(h.storeDir) : []).toEqual([])
  })

  it("T9: secrets add --help names --multiline", () => {
    const r = runCli(["add", "--help"], home().env())
    expect(r.status).toBe(0)
    expect(r.stdout).toMatch(/--multiline\s+Ask for values of several lines/)
  })
})

describe(`secrets list and remove (${serverMode()})`, () => {
  it.runIf(hasPty)(
    `T9 S7: list shows names, stores, fields and expiry, never a value, on stdout without a terminal${ifNoPty}`,
    () => {
      const h = home()
      const value = makeCanary()
      add(h, "NPM_TOKEN", value)
      const r = runCli(["list"], h.env())
      expect(r.status, r.stderr).toBe(0)
      expect(r.stderr).toBe("")
      const lines = r.stdout.trimEnd().split("\n")
      expect(lines[0]).toBe("Stores: local store")
      expect(lines[1]).toMatch(/^NAME\s+STORE\s+EXPIRES\s+FIELDS$/)
      expect(lines[2]).toMatch(
        /^NPM_TOKEN\s+local store\s+\d{4}-\d\d-\d\d \d\d:\d\d UTC \(in .+\)\s+value \(secret\)$/,
      )
      expect(lines).toHaveLength(3)
      expect(leaksIn("stdout", r.stdout)).toEqual([])
    },
  )

  it("T9: list of an empty store, and with 1Password enabled it lists both stores", () => {
    const op = setupFakeOp({
      vaults: { Agents: [{ title: "GH", fields: { token: makeCanary() } }] },
    })
    const h = home({ pathFirst: op.binDir })
    try {
      expect(runCli(["list"], h.env()).stdout).toBe("Stores: local store\nNo secrets.\n")
      const r = runCli(["list"], h.env({ ...op.env, SECRETS_PROVIDERS: "local,onepassword" }))
      expect(r.status, r.stderr).toBe(0)
      expect(r.stdout).toContain('Stores: local store, 1Password (vault "Agents")')
      expect(r.stdout).toMatch(
        /\nNAME\s+STORE\s+EXPIRES\s+FIELDS\nGH\s+1Password\s+never\s+\w+ \(secret\)\n$/,
      )
      expect(leaksIn("stdout", r.stdout).concat(leaksIn("stderr", r.stderr))).toEqual([])
    } finally {
      op.cleanup()
    }
  })

  it("P5 T9 S6: with 1Password failing, list prints the local store, then one line of fixed text on stderr, and exits 1; with 1Password alone it prints no list at all", () => {
    const op = setupFakeOp({
      vaults: { Agents: [{ title: "GH", fields: { token: makeCanary() } }] },
    })
    const h = home({ pathFirst: op.binDir })
    const list = (providers: string) =>
      runCli(["list"], h.env({ ...op.env, SECRETS_PROVIDERS: providers }))
    try {
      for (const mode of ["not-signed-in", "stderr-leak"] as const) {
        op.setFailMode(mode)
        const both = list("local,onepassword")
        expect(both.status, mode).toBe(1)
        // Of the store that was read, and it is empty.
        expect(both.stdout, mode).toBe("Stores: local store\nNo secrets.\n")
        expect(both.stderr, mode).toMatch(/^secrets: 1Password unavailable \([^\n]+\n$/)
        const alone = list("onepassword")
        expect(alone, mode).toEqual({ ...both, stdout: "" })
        expect(leaksIn("stderr", both.stderr), mode).toEqual([])
      }
      for (const call of op.log()) expect(isMetadataOnlyOpCall(call.argv)).toBe(true)
    } finally {
      op.cleanup()
    }
  })

  it("T9 S7 S8: with 1Password alone, list works and shows names and fields, never a value; no item title or field label prints an escape sequence", () => {
    const hostile = [`\x1b]0;${makeCanary()}\x07`, `EVIL\x1b[2J`, `BAD\u202Ename`, `ok\rCRLF`]
    const op = setupFakeOp({
      vaults: {
        Agents: [
          { title: "GH", fields: { token: makeCanary(), "\x1b[31mred": makeCanary() } },
          { title: "DB", fields: [{ label: "user", value: "builder", type: "STRING" }] },
          ...hostile.map((title) => ({ title, fields: { value: makeCanary() } })),
        ],
      },
    })
    const h = home({ pathFirst: op.binDir })
    try {
      const r = runCli(["list"], h.env({ ...op.env, SECRETS_PROVIDERS: "onepassword" }))
      expect(r.status, r.stderr).toBe(0)
      expect(r.stdout.split("\n")[0]).toBe('Stores: 1Password (vault "Agents")')
      // One row per valid title (the metadata-only listing), the hostile ones left out.
      const rows = r.stdout.trimEnd().split("\n").slice(2)
      expect(rows.map((row) => row.split(/\s+/)[0])).toEqual(["DB", "GH"])
      for (const row of rows) expect(row).toMatch(/^\w+\s+1Password\s+never\s+\w+ \(secret\)$/)
      // Printable ASCII and newlines only: no escape sequence, no control character.
      expect(r.stdout).toMatch(/^[\x20-\x7e\n]*$/)
      expect(r.stderr).toMatch(/^[\x20-\x7e\n]*$/)
      expect(r.stdout).not.toContain("EVIL")
      expect(leaksIn("stdout", r.stdout).concat(leaksIn("stderr", r.stderr))).toEqual([])
      // Metadata only: no value-returning call, and the local store was never created.
      for (const call of op.log())
        expect(isMetadataOnlyOpCall(call.argv), call.argv.join(" ")).toBe(true)
      expect(existsSync(h.storeDir)).toBe(false)
    } finally {
      op.cleanup()
    }
  })

  it("T3 T4: list sweeps the local store once: a temporary file a crash left is removed", () => {
    const h = home()
    expect(runCli(["list"], h.env()).status).toBe(0)
    const leftover = join(h.storeDir, `.tmp-${"ab".repeat(16)}`)
    const other = join(h.storeDir, "notes.txt")
    writeFileSync(leftover, "half-written", { mode: 0o600 })
    writeFileSync(other, "keep", { mode: 0o600 })
    const r = runCli(["list"], h.env())
    expect(r.status, r.stderr).toBe(0)
    expect(r.stdout).toBe("Stores: local store\nNo secrets.\n")
    expect(existsSync(leftover)).toBe(false)
    expect(existsSync(other)).toBe(true)
  })

  it.runIf(hasPty)(
    `T9: remove deletes a local secret after a confirmation whose default is No; a missing name exits 1${ifNoPty}`,
    async () => {
      const h = home()
      add(h, "NPM_TOKEN", makeCanary())
      const declined = runPty(["remove", "NPM_TOKEN"], h.env(), [
        { expect: "Remove NPM_TOKEN" },
        { send: "\r" },
      ])
      expect(declined.status).toBe(1)
      expect((await listStore(h.storeDir)).map((m) => m.name)).toEqual(["NPM_TOKEN"])
      const removed = runPty(["remove", "NPM_TOKEN"], h.env(), [
        { expect: "Remove NPM_TOKEN" },
        { send: "y" },
        { expect: "Removed" },
      ])
      expect(removed.status).toBe(0)
      expect(removed.text).toContain("Removed NPM_TOKEN from the local store.")
      expect(await listStore(h.storeDir)).toEqual([])
      const missing = runPty(["remove", "NPM_TOKEN"], h.env(), [])
      expect(missing.status).toBe(1)
      expect(missing.stderr.toString()).toContain("NPM_TOKEN is not in the local store")
    },
  )

  it.runIf(hasPty)(
    `T9: remove works on the local store only: a 1Password item is never touched and op is never run${ifNoPty}`,
    () => {
      const op = setupFakeOp({
        vaults: { Agents: [{ title: "GH", fields: { token: makeCanary() } }] },
      })
      const h = home({ pathFirst: op.binDir })
      try {
        const r = runPty(
          ["remove", "GH"],
          h.env({ ...op.env, SECRETS_PROVIDERS: "local,onepassword" }),
          [],
        )
        expect(r.status).toBe(1)
        expect(r.stderr.toString()).toContain(
          "GH is not in the local store (secrets remove works on the local store only)",
        )
        expect(op.log()).toEqual([])
        expect(
          op
            .state()
            .vaults.find((v) => v.name === "Agents")
            ?.items.map((i) => i.title),
        ).toEqual(["GH"])
      } finally {
        op.cleanup()
      }
    },
  )

  it("T9: remove needs a terminal for its confirmation (64)", () => {
    const r = runCli(["remove", "NPM_TOKEN"], home().env())
    expect(r.status).toBe(64)
    expect(r.stderr).toContain("stdin and stdout must both be a terminal")
  })
})

describe(`settings, lock and hardening of the commands (${serverMode()})`, () => {
  it.each([[["--wizard"]], [["list", "--wizard"]], [["add", "--wizard"]], [["mcp", "--wizard"]]])(
    "T9: %j is an unknown option like any other: it starts nothing, and neither the help nor the completions offer it",
    (args) => {
      const h = home()
      const r = runCli(args, h.env())
      expect(r.status).not.toBe(0)
      expect(r.stderr).toContain("secrets: unknown option; see the usage above\n")
      expect(existsSync(h.storeDir)).toBe(false)
      const command = args.slice(0, -1)
      const help = runCli([...command, "--help"], h.env())
      expect(help.stdout + help.stderr).toContain("--log-level")
      expect(help.stdout + help.stderr).not.toContain("wizard")
      const completions = runCli(["--completions", "bash"], h.env())
      expect(completions.stdout).toContain("--log-level")
      expect(completions.stdout).not.toContain("wizard")
    },
  )

  it.each([
    ["add", "NPM_TOKEN"],
    ["remove", "NPM_TOKEN"],
  ])("P4 T9: `secrets %s` refuses (78) when the local store is not enabled", (...args) => {
    const off = runCli(args, home().env({ SECRETS_PROVIDERS: "onepassword" }))
    expect(off.status).toBe(78)
    expect(off.stderr).toBe(
      "secrets: the local store is not enabled (SECRETS_PROVIDERS does not include local); secrets add and remove work only while it is\n",
    )
  })

  it.each([["list"], ["add", "NPM_TOKEN"], ["remove", "NPM_TOKEN"]])(
    "P4 T9: `secrets %s` refuses (78) with the server's own texts for bad settings",
    (...args) => {
      const h = home()
      const bad = runCli(args, h.env({ SECRETS_PROVIDERS: "local,vault" }))
      expect(bad.status).toBe(78)
      expect(bad.stderr).toContain("SECRETS_PROVIDERS: entry 2 is not a store")
      const migration = runCli(args, h.env({ SECRETS_VAULT: "Agents", SECRETS_PROVIDERS: "" }))
      expect(migration.status).toBe(78)
      expect(migration.stderr).toContain(
        "this environment is set up for 1Password; set SECRETS_PROVIDERS to choose",
      )
      const connect = { SECRETS_PROVIDERS: "local,onepassword", OP_CONNECT_HOST: "http://x" }
      const refused = runCli(args, h.env(connect))
      expect(refused.status).toBe(78)
      expect(refused.stderr).toBe(
        "secrets: 1Password Connect is not supported: a Connect server cannot list or store items; unset OP_CONNECT_HOST and OP_CONNECT_TOKEN and use a service account or the desktop app\n",
      )
    },
  )

  it("X8 T9: the commands refuse unsafe Bun runtime variables like the server (78)", () => {
    const r = runCli(["list"], home().env({ NODE_PATH: "/nonexistent" }))
    expect(r.status).toBe(78)
    expect(r.stdout).toBe("")
  })

  it.runIf(hasPty)(
    `X6 T9: a command waits for the per-user lock while another process holds it, and says so in one line of fixed text${ifNoPty}`,
    async () => {
      const h = home()
      add(h, "NPM_TOKEN", makeCanary())
      const holder = spawn(
        "python3",
        [
          "-I",
          "-c",
          "import fcntl, os, sys\n" +
            `fd = os.open(${JSON.stringify(h.runtimeDir)}, os.O_RDONLY)\n` +
            "fcntl.flock(fd, fcntl.LOCK_EX)\nprint('locked', flush=True)\nsys.stdin.read()\n",
        ],
        { stdio: ["pipe", "pipe", "inherit"] },
      )
      await new Promise<void>((resolve) => holder.stdout.once("data", () => resolve()))
      try {
        // The holder lets go only once the command has said that it waits.
        const r = await runCliAsync(["list"], h.env(), () => holder.stdin.end())
        expect(r.stderr).toBe(`secrets: ${WAITING_TEXT}\n`)
        expect(r.status).toBe(0)
        expect(r.stdout).toContain("NPM_TOKEN")
      } finally {
        holder.kill()
      }
    },
  )

  it.runIf(hasPty)(
    `T9 X6: Ctrl-C typed before the first prompt (echo already off, the lock held elsewhere) is a signal that ends secrets add, not input; the terminal echoes again${ifNoPty}`,
    async () => {
      const h = home()
      expect(runCli(["list"], h.env()).status).toBe(0)
      const holder = spawn(
        "python3",
        [
          "-I",
          "-c",
          "import fcntl, os, sys\n" +
            `fd = os.open(${JSON.stringify(h.runtimeDir)}, os.O_RDONLY)\n` +
            "fcntl.flock(fd, fcntl.LOCK_EX)\nprint('locked', flush=True)\nsys.stdin.read()\n",
        ],
        { stdio: ["pipe", "pipe", "inherit"] },
      )
      await new Promise<void>((resolve) => holder.stdout.once("data", () => resolve()))
      try {
        const r = runPty(["add", "NPM_TOKEN"], h.env(), [
          { untilNoEcho: 20 },
          { sleep: 0.5 },
          { probe: true },
          { send: "\x03" },
          { sleep: 4 },
        ])
        expect(r.failedStep).toBe(null)
        expect(r.probes).toEqual([{ echo: false, icanon: false }])
        // SIGINT ends the wait itself (the lock is never let go here): no prompt is shown.
        expect(r.status === 130 || r.signal === 2, `${r.status} ${r.signal}`).toBe(true)
        expect(r.text).not.toContain("secret")
        expect({ echo: r.echo, icanon: r.icanon }).toEqual({ echo: true, icanon: true })
        expect(await listStore(h.storeDir)).toEqual([])
      } finally {
        holder.kill()
      }
    },
  )
})
