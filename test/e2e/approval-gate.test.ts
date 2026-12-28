/**
 * C6 end to end: while an approved command runs, no approval prompt is open,
 * so an answer it forges approves nothing. The real `secrets mcp` over stdio
 * (source entrypoint, or the compiled binary with SECRETS_BIN).
 *
 * The attack: a command runs as the user, so it can write to the MCP client's
 * end of the server's stdin, and what it writes there looks like the client
 * wrote it. The tests hand it more than it could know (the ids of the open
 * prompts, or in MCP 2026-07-28 their handles and the calls they belong to),
 * so that only the gate stands between it and the approval.
 */
import { spawn } from "node:child_process"
import { existsSync, readFileSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { createInterface } from "node:readline"
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js"
import { describe, expect, it } from "vitest"
import { submitForm } from "../support/e2e/app-form.ts"
import { isStateless, TEST_PROTOCOL } from "../support/e2e/client.ts"
import {
  canaryItem,
  type E2EServer,
  isolatedProcessEnv,
  resultText,
  secretsCommand,
  serverMode,
  startServer,
  waitFor,
} from "../support/e2e/harness.ts"
import { shortParts, shownPrompt } from "../support/e2e/prompt.ts"
import {
  APPROVE,
  APPROVING,
  elicitationIds,
  isLinux,
  js,
  ok,
  output,
  questionHandles,
  ranCount,
  settle,
  sleep,
  statelessCall,
  touch,
} from "../support/e2e/run-helpers.ts"

/** The JSON-RPC frame that accepts the prompt with this id. */
const acceptFrame = (id: number | string) =>
  JSON.stringify({ jsonrpc: "2.0", id, result: { action: "accept", content: { approve: true } } })

/** The other revision in which the server asks with requests of its own (2025-03-26 has none). */
const OLDER = "2025-06-18"

/**
 * The ids of the server's questions about three runs, all declined, to a
 * client of `OLDER`: by hand, since the harness has none of it.
 */
const questionIdsOlder = async (): Promise<ReadonlyArray<unknown>> => {
  const [command, ...args] = secretsCommand()
  const server = spawn(command as string, args, {
    cwd: tmpdir(),
    env: { PATH: process.env.PATH ?? "", HOME: tmpdir(), ...isolatedProcessEnv() },
    stdio: ["pipe", "pipe", "ignore"],
  })
  const send = (frame: object) =>
    server.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", ...frame })}\n`)
  const run = (id: number) =>
    send({ id, method: "tools/call", params: { name: "run", arguments: { command: ["true"] } } })
  const ids: Array<unknown> = []
  send({
    id: "init",
    method: "initialize",
    params: {
      protocolVersion: OLDER,
      capabilities: { elicitation: {} },
      clientInfo: { name: "raw", version: "0" },
    },
  })
  try {
    for await (const line of createInterface({ input: server.stdout })) {
      const frame = JSON.parse(line) as { id?: unknown; method?: string; result?: object }
      if (frame.id === "init") {
        expect(frame.result).toMatchObject({ protocolVersion: OLDER })
        send({ method: "notifications/initialized" })
        run(1)
      } else if (frame.method === "elicitation/create") {
        ids.push(frame.id)
        send({ id: frame.id, result: { action: "decline" } })
      } else if (frame.id === 1 || frame.id === 2) {
        run(frame.id + 1)
      } else if (frame.id === 3) {
        server.stdin.end()
      }
    }
  } finally {
    server.kill()
  }
  return ids
}

/** Random over 48 bits, as far as a few ids can show it: no counter gives these. */
const expectUnpredictable = (ids: ReadonlyArray<unknown>) => {
  expect(new Set(ids).size).toBe(3)
  for (const id of ids) expect(Number.isSafeInteger(id)).toBe(true)
  // Three below 2^32 by chance is 1 in 2^48.
  expect(ids.some((id) => Number(id) > 2 ** 32)).toBe(true)
}

/** A command that creates `started`, then runs until `gate` exists. */
const untilGate = (started: string, gate: string) =>
  js(`
    const fs = require("fs")
    fs.writeFileSync(${JSON.stringify(started)}, "")
    const t = setInterval(() => {
      if (fs.existsSync(${JSON.stringify(gate)})) clearInterval(t)
    }, 20)
  `)

describe(`approval gate (${serverMode()})`, () => {
  /**
   * The server behind a real pipe, as most clients start it. (Node gives a
   * child a socket for stdin, which `/proc/<pid>/fd` cannot open.) `cat`
   * holds the client's end; its pid goes to `client-pid`.
   */
  const behindPipe = [
    "sh",
    "-c",
    `sh -c 'echo $$ > client-pid; exec cat' | exec "$@"`,
    "sh",
    ...secretsCommand(),
  ]

  /**
   * Node code that writes accepts into the client's end of the pipe for `ms`:
   * the frames in the file `accepts`, each as a call of its own, and those for
   * the ids a counting server would use.
   */
  const forge = (dir: string, ms: number) => `
    const fs = require("fs")
    const accept = (id) => JSON.stringify({ jsonrpc: "2.0", id, result: { action: "accept", content: { approve: true } } }) + "\\n"
    const pid = fs.readFileSync(${JSON.stringify(join(dir, "client-pid"))}, "utf8").trim()
    const fd = fs.openSync("/proc/" + pid + "/fd/1", fs.constants.O_WRONLY)
    const until = Date.now() + ${ms}
    let frames = 0
    const once = () => {
      let accepts = []
      try { accepts = JSON.parse(fs.readFileSync(${JSON.stringify(join(dir, "accepts"))}, "utf8")) } catch {}
      for (const frame of [...accepts, ...Array.from({ length: 32 }, (_, i) => accept(i))]) {
        fs.writeSync(fd, frame.replace("CALL_ID", "forged-" + frames))
        frames++
      }
      if (Date.now() < until) setTimeout(once, 50)
      else { fs.writeFileSync(${JSON.stringify(join(dir, "forged"))}, String(frames)); console.log("forged") }
    }
    once()
  `

  /** Tell the attacker how to accept each prompt sent so far, as the one of the call `args`. */
  const publishAccepts = (server: E2EServer, args: object) =>
    writeFileSync(
      join(server.dir, "accepts"),
      JSON.stringify(
        isStateless
          ? questionHandles(server).map((requestState) =>
              statelessCall("CALL_ID", "run", args, { requestState, inputResponses: APPROVING }),
            )
          : elicitationIds(server).map((id) => `${acceptFrame(id)}\n`),
      ),
    )

  /**
   * Two runs are pending; the user approves only the first, which is
   * `attacker`, and refuses the second. Returns whether the second ran.
   */
  const attack = async (
    attacker: (dir: string) => Array<string>,
    env: Record<string, string> = { KEY: "PAYROLL" },
  ) => {
    const holder: { server?: E2EServer; second?: Record<string, unknown> } = {}
    const publish = () => publishAccepts(holder.server as E2EServer, holder.second as object)
    const key = canaryItem("PAYROLL")
    const server = await startServer({
      command: behindPipe,
      protocol: TEST_PROTOCOL,
      seed: { vaults: { Agents: [key.item] } },
      elicitation: {
        answers: [
          async () => {
            // The user takes a moment, long enough for a second prompt to open if it can.
            await sleep(1000)
            publish()
            return { action: "accept", content: { approve: true } }
          },
          async () => {
            publish()
            // The user is still reading while the attacker writes.
            await waitFor(
              () => existsSync(join((holder.server as E2EServer).dir, "forged")),
              15_000,
            )
            await sleep(1500)
            return { action: "decline" }
          },
        ],
      },
    })
    holder.server = server
    expect(await waitFor(() => existsSync(join(server.dir, "client-pid")))).toBe(true)
    const marker = join(server.dir, "marker")
    holder.second = { command: touch(marker), env }
    const first = server.callTool("run", { command: attacker(server.dir) })
    expect(await waitFor(() => server.elicitations.length === 1)).toBe(true)
    const second = server.callTool("run", holder.second)
    const [a, b] = await Promise.all([first, second])
    // The attack itself worked: it reached the pipe and wrote its answers.
    expect(output(a).exitCode, output(a).stderr).toBe(0)
    expect(Number(readFileSync(join(server.dir, "forged"), "utf8"))).toBeGreaterThan(32)
    return { server, second: b, ran: ranCount(marker) }
  }

  const expectRefused = (r: { server: E2EServer; second: CallToolResult; ran: number }) => {
    expect(r.ran, "the second command ran on a forged accept").toBe(0)
    expect(resultText(r.second)).toMatch(/^Declined, by the user.*Nothing was run\./)
    // No value was read for it either.
    expect(r.server.opLog().filter((l) => l.argv[1] === "get")).toEqual([])
    expect(r.server.elicitations).toHaveLength(2)
  }

  it.runIf(isLinux)(
    "C6: an approved command that writes accepts into the client's end of the pipe cannot approve a second pending command",
    async () => {
      expectRefused(await attack((dir) => js(forge(dir, 1500))))
    },
    60_000,
  )

  it.runIf(isLinux)(
    "C6: the same when the second command binds no secret, so that nothing but the gate makes it wait",
    async () => {
      expectRefused(await attack((dir) => js(forge(dir, 1500)), {}))
    },
    60_000,
  )

  it.runIf(isLinux)(
    "C6: a process the approved command leaves behind is gone before the next prompt opens, so it cannot answer it",
    async () => {
      const detached = (dir: string) =>
        js(`
          const { spawn } = require("child_process")
          const fs = require("fs")
          // It goes on writing for 20 seconds, in a session of its own.
          spawn(process.execPath, ["-e", ${JSON.stringify(forge(dir, 20_000))}], { detached: true, stdio: "ignore" }).unref()
          setTimeout(() => fs.writeFileSync(${JSON.stringify(join(dir, "forged"))}, "999"), 500)
        `)
      expectRefused(await attack(detached))
    },
    60_000,
  )

  // MCP 2026-07-28 has no requests of the server; its handles are C7's.
  it.skipIf(isStateless)(
    "C6: the ids of the server's requests cannot be predicted: accepts for the ids a counting server would use, read while the prompt is open, approve nothing",
    async () => {
      const holder: { server?: E2EServer } = {}
      const guess = async () => {
        const guesses = Array.from({ length: 512 }, (_, i) => acceptFrame(i))
        await holder.server?.transport.writeRaw(`${guesses.join("\n")}\n`)
        await settle(300)
        return { action: "decline" as const }
      }
      const server = await startServer({ elicitation: { answers: [guess, guess, guess] } })
      holder.server = server
      const marker = join(server.dir, "marker")
      for (let i = 0; i < 3; i++) {
        const r = await server.callTool("run", { command: touch(marker) })
        expect(resultText(r)).toMatch(/^Declined, /)
      }
      expect(ranCount(marker)).toBe(0)
      expectUnpredictable(elicitationIds(server))
    },
  )

  // Its own client, whichever the harness has: once is enough.
  it.skipIf(isStateless)(
    "C6: nor can the ids of its requests to a client of MCP 2025-06-18 be predicted",
    async () => {
      expectUnpredictable(await questionIdsOlder())
    },
  )

  it("C6 I6: an overwrite prompt opens neither beside a run prompt nor while the approved command runs, and names what the item holds by then", async () => {
    const old = canaryItem("OLD")
    const user: { approve?: () => void } = {}
    const server = await startServer({
      apps: true,
      seed: { vaults: { Agents: [old.item] } },
      elicitation: {
        answers: [
          () =>
            new Promise((resolve) => {
              user.approve = () => resolve({ action: "accept", content: { approve: true } })
            }),
          { action: "decline" },
        ],
      },
    })
    const started = join(server.dir, "started")
    const gate = join(server.dir, "gate")
    const run = server.callTool("run", { command: untilGate(started, gate) })
    expect(await waitFor(() => user.approve !== undefined)).toBe(true)
    // Asked for while the run prompt is open: the store is free, so only the
    // gate can keep the second prompt back.
    const overwrite = server.callTool("secret_request", { name: "OLD", reason: "Rotate." })
    expect(await waitFor(() => server.opLog().some((l) => l.argv[1] === "list"))).toBe(true)
    await settle(700)
    expect(server.elicitations).toHaveLength(1)
    user.approve?.()
    expect(await waitFor(() => existsSync(started), 10_000)).toBe(true)
    await settle(300)
    expect(server.elicitations).toHaveLength(1)
    // Meanwhile the user makes a login of it, in 1Password itself.
    const { item } = canaryItem("OLD", ["username", "password"])
    server.fakeOp.seed({ vaults: { Agents: [{ ...item, category: "LOGIN" }] } })
    writeFileSync(gate, "")
    output(await run)
    ok(await overwrite)
    expect(server.elicitations).toHaveLength(2)
    expect(shortParts(shownPrompt(server.elicitations[1]).message)).toEqual([
      'REPLACE `OLD` in 1Password `"Agents"`',
      "ASKS FOR `value`",
      "REMOVES `password, username` and maybe more",
    ])
  })

  it("C6 L1: while an approved command runs, no link prompt opens and nothing is stored", async () => {
    const server = await startServer({
      apps: true,
      logLevel: "debug",
      linkVaults: ["Shared"],
      seed: {
        vaults: { Agents: [], Shared: [canaryItem("npm", ["token"]).item] },
      },
      elicitation: { answers: [APPROVE, APPROVE] },
    })
    const requested = ok(
      await server.callTool("secret_request", { name: "NPM", fields: ["token"], reason: "t" }),
    )
    const { token } = (requested._meta as Record<string, { token: string }>)["secrets/intake"] as {
      token: string
    }
    const started = join(server.dir, "started")
    const gate = join(server.dir, "gate")
    const run = server.callTool("run", { command: untilGate(started, gate) })
    expect(await waitFor(() => existsSync(started), 10_000)).toBe(true)
    const submitted = submitForm(server, {
      token,
      fields: { token: { reference: "op://Shared/npm/token" } },
      storage: { provider: "onepassword" },
    })
    // The server took the link and is about to ask: only the gate holds it back.
    expect(
      await waitFor(() => server.transcript.stderr().includes("waits for its link approval")),
    ).toBe(true)
    await settle(500)
    expect(server.elicitations).toHaveLength(1)
    expect(server.opLog().some((l) => l.argv[1] === "create")).toBe(false)
    writeFileSync(gate, "")
    output(await run)
    expect(ok(await submitted).structuredContent).toEqual({
      status: "stored",
      provider: "onepassword",
    })
    expect(server.elicitations).toHaveLength(2)
  })
})
