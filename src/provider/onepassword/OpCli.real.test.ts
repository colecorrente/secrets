/**
 * What only a real `op` can show, without an account (opt-in):
 *
 *   SECRETS_REAL_OP=/path/to/op bunx vitest run src/provider/onepassword/OpCli.real.test.ts
 *
 * `op` talks to a stand-in for a 1Password Connect server on the loopback
 * interface, which can give an item but not list or store one. It gets a home
 * and a configuration of its own and none of the caller's `OP_*` variables,
 * so that it finds no account, and the desktop app stays switched off.
 */
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs"
import { createServer, type Server } from "node:http"
import type { AddressInfo } from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { NodeServices } from "@effect/platform-node"
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "@effect/vitest"
import { Effect, Redacted, Result, Schema } from "effect"
import { makeCanary } from "../../../test/support/canary.ts"
import { isSupportedVersion, makeOpCli, type OpRunOptions } from "./OpCli.ts"
import { fieldsLabelled, OpItem, revisionOf, sectionNames } from "./schema.ts"

const REAL_OP = process.env.SECRETS_REAL_OP

const VAULT = "vaultaaaaaaaaaaaaaaaaaaaaa"
const ITEM = "itemaaaaaaaaaaaaaaaaaaaaaa"
const [password, lines, first, second] = ["a", "b", "c", "d"].map(makeCanary) as [
  string,
  string,
  string,
  string,
]
const item = {
  id: ITEM,
  title: "STRIPE",
  version: 3,
  category: "API_CREDENTIAL",
  tags: ["secrets/field/value/concealed"],
  vault: { id: VAULT, name: "Agents" },
  createdAt: "2026-01-01T00:00:00Z",
  updatedAt: "2026-01-02T00:00:00Z",
  sections: [{ id: "s1", label: "Extra" }],
  fields: [
    { id: "credential", type: "CONCEALED", label: "credential", value: password },
    { id: "f1", type: "CONCEALED", label: "key", value: `${lines}\n${lines}\n` },
    { id: "f2", type: "CONCEALED", label: "twice", value: first },
    { id: "f3", type: "CONCEALED", label: "twice", value: second, section: { id: "s1" } },
    { id: "f4", type: "STRING", label: "empty" },
  ],
}

/** The three requests `op item get --vault Agents -- <id>` makes of a Connect server. */
const connect = (): Server =>
  createServer((request, response) => {
    const { pathname } = new URL(request.url ?? "/", "http://127.0.0.1")
    const vault = { id: VAULT, name: "Agents", type: "USER_CREATED" }
    const answers: Readonly<Record<string, unknown>> = {
      "/v1/vaults": [vault],
      [`/v1/vaults/${VAULT}`]: vault,
      [`/v1/vaults/${VAULT}/items/${ITEM}`]: item,
    }
    const answer = answers[pathname]
    response.writeHead(answer === undefined ? 404 : 200, {
      "content-type": "application/json",
      "1Password-Connect-Version": "1.8.1",
    })
    response.end(JSON.stringify(answer ?? { status: 404, message: "not found" }))
  })

/** A Connect token's shape, which `op` checks. It opens nothing. */
const token = () =>
  [
    { alg: "ES256", typ: "JWT", kid: "x" },
    {
      "1password.com/auuid": "AAAA",
      aud: ["com.1password.connect"],
      iat: 1_700_000_000,
      iss: "com.1password.b5",
      jti: "j",
      sub: "SSSS",
    },
  ]
    .map((part) => Buffer.from(JSON.stringify(part)).toString("base64url"))
    .concat("c2ln")
    .join(".")

describe.skipIf(REAL_OP === undefined)("a real op", { timeout: 60_000 }, () => {
  const server = connect()
  const before = { ...process.env }
  let dir = ""
  beforeAll(async () => {
    await new Promise<void>((done) => server.listen(0, "127.0.0.1", done))
  })
  afterAll(() => {
    server.close()
  })

  const daemonSocket = () => join(dir, "run", "op-daemon.sock")
  /** Kills the `op daemon` a call left, which may still be starting, and says if there was one. */
  const endDaemon = async () => {
    const pidFile = join(dir, "run", "op-daemon.pid")
    for (let i = 0; i < 20 && existsSync(pidFile); i++) {
      const pid = Number(readFileSync(pidFile, "utf8"))
      if (pid > 1 && existsSync(daemonSocket())) {
        process.kill(pid, "SIGKILL")
        return true
      }
      await new Promise((done) => setTimeout(done, 50))
    }
    return false
  }

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "secrets-real-op-"))
    for (const name of ["home", "config", "run"]) mkdirSync(join(dir, name), { mode: 0o700 })
    for (const name of Object.keys(process.env)) {
      if (name.startsWith("OP_")) delete process.env[name]
    }
    Object.assign(process.env, {
      HOME: join(dir, "home"),
      XDG_CONFIG_HOME: join(dir, "config"),
      XDG_RUNTIME_DIR: join(dir, "run"),
      OP_CONFIG_DIR: join(dir, "config"),
      OP_BIOMETRIC_UNLOCK_ENABLED: "false",
    })
  })
  afterEach(async () => {
    await endDaemon().catch(() => {})
    for (const name of Object.keys(process.env)) delete process.env[name]
    Object.assign(process.env, before)
    rmSync(dir, { recursive: true, force: true })
  })

  const withConnect = () => {
    process.env.OP_CONNECT_HOST = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    process.env.OP_CONNECT_TOKEN = token()
  }
  const run = (args: string, options?: OpRunOptions) =>
    Effect.gen(function* () {
      const op = yield* makeOpCli(REAL_OP as string)
      return yield* Effect.result(op.run(args.split(" "), options))
    }).pipe(Effect.provide(NodeServices.layer))
  const getItem = run(`item get --vault Agents --format json --reveal -- ${ITEM}`)
  const listing = Effect.map(run("item list --vault Agents --format json"), (r) =>
    Result.isFailure(r) ? [r.failure.kind, r.failure.exitCode] : ["listed", 0],
  )

  it.live("prints a version we can read", () =>
    Effect.gen(function* () {
      const printed = Result.getOrThrow(yield* run("--version"))
      expect(printed).toMatch(/^2\.\d+\.\d+\n$/)
      expect(isSupportedVersion(printed)).toBe(Number(printed.split(".")[1]) >= 33)
    }),
  )

  it.live("S6: gets the whole input we pipe to it", () =>
    Effect.gen(function* () {
      withConnect()
      const input = `${makeCanary()}\n`.repeat(20_000)
      const got = yield* run("inject", { stdin: Redacted.make(input) })
      expect(Result.getOrThrow(got) === input).toBe(true)
    }),
  )

  it.live("C4 P5 L4: prints an item that we read as it is", () =>
    Effect.gen(function* () {
      withConnect()
      const printed = Result.getOrThrow(yield* getItem)
      const read = Schema.decodeUnknownSync(OpItem)(JSON.parse(printed))
      const values = (label: string) =>
        fieldsLabelled(read, label).map((f) => Redacted.value(f.value))
      expect(revisionOf(read)).toBe(`${ITEM}.3`)
      expect([read.title, read.category, read.vault.id]).toEqual(["STRIPE", item.category, VAULT])
      expect(read.tags).toEqual(item.tags)
      expect(values("credential")).toEqual([password])
      expect(values("key")).toEqual([`${lines}\n${lines}\n`])
      expect(values("twice")).toEqual([first, second])
      expect(values("empty")).toEqual([])
      expect(fieldsLabelled(read, "twice").map((f) => sectionNames(read, f))).toEqual([
        [],
        ["s1", "Extra"],
      ])
    }),
  )

  it.live("S6: fails in the ways we tell apart", () =>
    Effect.gen(function* () {
      expect(yield* listing).toEqual(["not-signed-in", 1])
      process.env.OP_SERVICE_ACCOUNT_TOKEN = "ops_none"
      expect((yield* listing)[0]).toBe("invalid-token")
      delete process.env.OP_SERVICE_ACCOUNT_TOKEN
      // `op` itself takes these for a Connect server.
      Object.assign(process.env, { OP_CONNECT_HOST: "", OP_CONNECT_TOKEN: "" })
      expect(yield* listing).toEqual(["not-signed-in", 1])
      // The server does not start with these (P6).
      withConnect()
      expect(yield* listing).toEqual(["failed", 1])
    }),
  )

  it.live.runIf(process.platform === "linux")(
    "X6: works beside the socket file of a daemon that was killed",
    () =>
      Effect.gen(function* () {
        yield* listing
        expect(yield* Effect.promise(endDaemon), "op left no daemon").toBe(true)
        expect(existsSync(daemonSocket())).toBe(true)
        expect(yield* listing).toEqual(["not-signed-in", 1])
        withConnect()
        expect(Result.isSuccess(yield* getItem)).toBe(true)
      }),
  )
})
