/**
 * Red team: the localhost intake server over real sockets (I1-I7, S9),
 * written by an independent reviewer attacking the code. The real intake
 * services run under Node and under Bun (the shipped code path), hosted by
 * test/support/intake/launcher.ts.
 */
import { spawn } from "node:child_process"
import { connect, type Socket } from "node:net"
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest"
import { bunExecutable } from "../../support/bun.ts"
import { makeCanary } from "../../support/canary.ts"
import { refCanary, TEST_LINK_VAULT } from "../../support/intake/fakes.ts"
import {
  type CreatedSession,
  challenge,
  type IntakeTarget,
  type Runtime,
  type SessionSpec,
  startTarget,
  submitBody,
} from "../../support/intake/harness.ts"
import {
  buildRequest,
  isListening,
  parseResponse,
  type RawRequest,
  type RawResponse,
  rawRequest,
  sendRaw,
} from "../../support/intake/raw-http.ts"
import { scanForLeaks } from "../../support/leak-scanner.ts"

const ONE: SessionSpec = {
  name: "RT_KEY",
  fields: [{ name: "value", sensitive: true }],
  reason: "red team",
}
const LOGIN: SessionSpec = {
  name: "RT_LOGIN",
  fields: [
    { name: "username", sensitive: false },
    { name: "password", sensitive: true },
  ],
  reason: "red team",
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms))

/**
 * A deliberate wait for something no event reports: bytes reaching the
 * server, or proving that nothing happens (no log line, no store) meanwhile.
 */
const quietPeriod = (ms: number) => sleep(ms)

/** Poll `cond` every 50 ms until it holds; false after `ms`. */
const waitUntil = async (cond: () => Promise<boolean>, ms: number) => {
  const end = Date.now() + ms
  while (Date.now() < end) {
    if (await cond()) return true
    await sleep(50)
  }
  return cond()
}

describe.each(["node", "bun"] as const)("red team: intake HTTP on %s", (runtime: Runtime) => {
  let t: IntakeTarget
  const responses: Array<RawResponse> = []
  const tokens: Array<string> = []
  let counter = 0

  const create = async (spec: SessionSpec = ONE): Promise<CreatedSession> => {
    const s = await t.create({ ...spec, name: `${spec.name}_${++counter}` })
    tokens.push(s.token)
    return s
  }
  const host = (s: CreatedSession) => `127.0.0.1:${s.port}`
  const origin = (s: CreatedSession) => `http://127.0.0.1:${s.port}`
  const send = async (port: number, req: RawRequest, timeoutMs?: number) => {
    const r = await rawRequest(port, req, timeoutMs)
    responses.push(r)
    return r
  }
  const postBody = (s: CreatedSession, body: string | Buffer, extra: RawRequest["headers"] = []) =>
    send(s.port, {
      method: "POST",
      target: s.path,
      headers: [
        ["Host", host(s)],
        ["Origin", origin(s)],
        ["Content-Type", "application/json"],
        ...(extra ?? []),
      ],
      body,
    })
  // A submit carries a fresh challenge and, per field, `{ value, sensitive }`
  // (the user's choice); `submitBody` builds that.
  const post = (s: CreatedSession, fields: Record<string, unknown>) =>
    postBody(s, submitBody(s, fields))

  beforeAll(async () => {
    t = await startTarget(runtime)
  })

  afterAll(async () => {
    await t?.close()
    const stderr = t.stderr()
    expect(scanForLeaks(stderr), "stderr leak").toEqual([])
    for (const token of tokens) expect(stderr.includes(token), "token in stderr").toBe(false)
    for (const r of responses) {
      expect(scanForLeaks(r.raw)).toEqual([])
      for (const token of tokens) expect(r.raw.includes(token), "token in a response").toBe(false)
      expect(r.headers.filter(([k]) => k.startsWith("access-control-"))).toEqual([])
    }
  })

  // ---------------------------------------------------------------------------
  // L1: a submit that carries a link (confirming)

  const LINKED: SessionSpec = {
    name: "RT_LINKED",
    fields: [{ name: "token" }],
    reason: "red team",
    link: true,
  }

  it("L1 I1: confirming over HTTP: a replayed or second submit cannot store or replace the link; only the approval stores", async () => {
    await t.sink({ linking: true })
    const s = await create(LINKED)
    const item = refCanary()
    const body = submitBody(s, { token: { reference: `op://${TEST_LINK_VAULT}/${item}/token` } })
    const first = await postBody(s, body)
    expect(first.status).toBe(202)
    expect(first.raw.includes(item)).toBe(false)
    const before = (await t.stored()).calls
    // Replay the very same bytes, then race several different submits at it.
    const replay = await postBody(s, body)
    const others = await Promise.all([
      post(s, { token: makeCanary() }),
      post(s, { token: { reference: `op://${TEST_LINK_VAULT}/other/token` } }),
      postBody(s, body),
    ])
    for (const r of [replay, ...others]) {
      expect(r.status).toBe(404)
      expect(r.text).toBe('{"error":"gone"}')
    }
    await quietPeriod(100)
    expect((await t.stored()).calls).toBe(before)
    expect(await t.settle(s.session, true)).toBe("stored")
    const stored = (await t.stored()).stored.at(-1)
    expect(stored?.links).toEqual([
      { name: "token", reference: `op://${TEST_LINK_VAULT}/${item}/token` },
    ])
    expect(stored?.fields).toEqual([])
  })

  it("L1 I3: a cross-origin page cannot submit a link (Origin, fetch metadata, content type); the session stays open", async () => {
    await t.sink({ linking: true })
    const s = await create(LINKED)
    const body = submitBody(s, { token: { reference: `op://${TEST_LINK_VAULT}/x/token` } })
    const refused = [
      await postBody(s, body, [["Sec-Fetch-Site", "cross-site"]]),
      await send(s.port, {
        method: "POST",
        target: s.path,
        headers: [
          ["Host", host(s)],
          ["Origin", "http://127.0.0.1:1"],
          ["Content-Type", "application/json"],
        ],
        body,
      }),
      await send(s.port, {
        method: "POST",
        target: s.path,
        headers: [
          ["Host", host(s)],
          ["Origin", "null"],
          ["Content-Type", "application/json"],
        ],
        body,
      }),
      await send(s.port, {
        method: "POST",
        target: s.path,
        headers: [
          ["Host", host(s)],
          ["Origin", origin(s)],
          ["Content-Type", "text/plain"],
        ],
        body,
      }),
    ]
    for (const r of refused) expect([403, 415]).toContain(r.status)
    // Nothing moved to confirming: the session is still open and settles nothing.
    await expect(t.settle(s.session, true)).rejects.toThrow(/NotConfirming/)
    expect(
      (await post(s, { token: { reference: `op://${TEST_LINK_VAULT}/x/token` } })).status,
    ).toBe(202)
    expect(await t.settle(s.session, false)).toBe("declined")
  })

  // ---------------------------------------------------------------------------
  // Validation on the path to the sink

  it("S9: a value containing a NUL byte is refused at intake (sensitive and not)", async () => {
    const s = await create(LOGIN)
    const before = (await t.stored()).calls
    const c = makeCanary()
    const r = await post(s, { username: "me\u0000x", password: `${c}\u0000tail` })
    expect(r.status).toBe(400)
    expect((await t.stored()).calls).toBe(before)
    await t.cancel(s.session)
  })

  it("S9: a value containing a lone surrogate is refused at intake", async () => {
    const s = await create()
    const before = (await t.stored()).calls
    // JSON escapes reach JSON.parse even though the body is valid UTF-8.
    const body = `{"challenge":"${challenge()}","fields":{"value":{"value":"${makeCanary()}\\ud800","sensitive":true}},"storage":{"provider":"onepassword"}}`
    const r = await postBody(s, body)
    expect(r.status).toBe(400)
    expect((await t.stored()).calls).toBe(before)
    await t.cancel(s.session)
  })

  it("I2 P2: prototype keys, duplicate keys, non-strings and deep nesting are refused without echo", async () => {
    const s = await create()
    const c = makeCanary()
    const ch = challenge()
    const f = (v: string) => `{"value":"${v}","sensitive":true}`
    // I11: every body carries a valid storage choice, so each is refused for its own shape.
    const S = `,"storage":{"provider":"onepassword"}`
    const bodies = [
      `{"challenge":"${ch}","fields":{"__proto__":${f(c)},"value":${f(makeCanary())}}${S}}`,
      `{"challenge":"${ch}","fields":{"constructor":${f(c)},"value":${f(makeCanary())}}${S}}`,
      `{"challenge":"${ch}","fields":{"value":${f(c)}},"__proto__":{"x":1}${S}}`,
      `{"challenge":"${ch}","fields":{"value":{"toString":"${c}"}}${S}}`,
      `{"challenge":"${ch}","fields":{"value":{"value":"${c}","sensitive":true,"__proto__":{"sensitive":false}}}${S}}`,
      `{"challenge":"${ch}","fields":{"value":["${c}"]}${S}}`,
      `{"challenge":"${ch}","fields":${"[".repeat(200_000)}${"]".repeat(200_000)}${S}}`,
      `{"challenge":"${ch}","fields":{"value":${"[".repeat(400_000)}}${S}}`,
      // I11: hostile storage shapes are refused without echo too.
      `{"challenge":"${ch}","fields":{"value":${f(makeCanary())}},"storage":{"provider":"${c}"}}`,
      `{"challenge":"${ch}","fields":{"value":${f(makeCanary())}},"storage":{"provider":"onepassword","__proto__":{"ttlSeconds":1}}}`,
      `{"challenge":"${ch}","fields":{"value":${f(makeCanary())}},"storage":{"__proto__":{"provider":"onepassword"}}}`,
    ]
    for (const body of bodies) {
      const r = await postBody(s, body)
      expect(r.status).toBe(400)
      expect(r.text.includes(c)).toBe(false)
      expect(r.text).not.toContain("proto")
    }
    // A duplicate key: last one wins in JSON.parse; it is a value either way, not a crash.
    const dup = await postBody(
      s,
      `{"challenge":"${challenge()}","fields":{"value":${f("short")},"value":${f(makeCanary())}}${S}}`,
    )
    expect(dup.status).toBe(200)
    expect(await t.outcome(s.session)).toBe("stored")
  })

  // ---------------------------------------------------------------------------
  // Host and request-target shapes (DNS rebinding, absolute-form, smuggling)

  it("I3: Host look-alikes are all refused (127.1, [::1], trailing dot, userinfo, leading-zero port, X-Forwarded-Host)", async () => {
    const s = await create()
    const p = s.port
    const hosts = [
      `127.1:${p}`,
      `[::1]:${p}`,
      `[::ffff:127.0.0.1]:${p}`,
      `127.0.0.1.:${p}`,
      `0x7f.0.0.1:${p}`,
      `2130706433:${p}`,
      `127.0.0.1:0${p}`,
      `127.0.0.1:${p}.`,
      `x@127.0.0.1:${p}`,
      `127.0.0.1:${p}@evil.example`,
      `127.0.0.1`,
      `127.0.0.1:${p}, 127.0.0.1:${p}`,
      `127.0.0.1:${p}/`,
      `127.0.0.1:${p}#`,
      `127.0.0.1:${p}?`,
      `127.0.0.1:${p}\\`,
      `LOCALHOST:${p}`,
    ]
    for (const h of hosts) {
      const r = await send(p, { target: s.path, headers: [["Host", h]] })
      expect(r.status, h).not.toBe(200)
      expect(r.text).not.toContain("<form")
    }
    // X-Forwarded-Host / Forwarded are ignored, not trusted.
    const fwd = await send(p, {
      target: s.path,
      headers: [
        ["Host", "evil.example"],
        ["X-Forwarded-Host", host(s)],
        ["Forwarded", `host=${host(s)}`],
      ],
    })
    expect(fwd.status).toBe(403)
    // A protocol-relative or backslash target does not reach the page.
    for (const target of [
      `//${host(s)}${s.path}`,
      `\\s\\${s.token}`,
      `${s.path}\\`,
      `${s.path}%00`,
    ]) {
      const r = await send(p, { target, headers: [["Host", host(s)]] })
      expect(r.status, target).not.toBe(200)
    }
    await t.cancel(s.session)
  })

  it("I3: conflicting Content-Length/Transfer-Encoding and pipelined requests cannot smuggle a submit", async () => {
    const s = await create()
    const before = (await t.stored()).calls
    const inner = buildRequest({
      method: "POST",
      target: s.path,
      headers: [
        ["Host", "evil.example"],
        ["Origin", "http://evil.example"],
        ["Content-Type", "application/json"],
      ],
      body: submitBody(s, { value: makeCanary() }),
    }).toString("latin1")
    const shapes: Array<Buffer> = [
      // CL.TE
      Buffer.from(
        `POST ${s.path} HTTP/1.1\r\nHost: ${host(s)}\r\nOrigin: ${origin(s)}\r\nContent-Type: application/json\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n${inner}`,
        "latin1",
      ),
      // TE with obfuscation
      Buffer.from(
        `POST ${s.path} HTTP/1.1\r\nHost: ${host(s)}\r\nOrigin: ${origin(s)}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\nContent-Length: 3\r\n\r\n0\r\n\r\n`,
        "latin1",
      ),
      // obs-fold continuation of Host
      Buffer.from(`GET ${s.path} HTTP/1.1\r\nHost: evil.example\r\n ${host(s)}\r\n\r\n`, "latin1"),
      // pipelining: a valid GET followed by a cross-origin POST on one connection
      Buffer.concat([
        buildRequest({ target: s.path, headers: [["Host", host(s)]], close: false }),
        Buffer.from(inner, "latin1"),
      ]),
    ]
    for (const bytes of shapes) {
      const r = await sendRaw(s.port, bytes, { timeoutMs: 1500 })
      responses.push(r)
    }
    expect((await t.stored()).calls).toBe(before)
    expect(await t.pending()).toBeGreaterThan(0)
    await t.cancel(s.session)
  })

  it("I3: text/plain, form and look-alike JSON content types are refused (415)", async () => {
    const s = await create()
    for (const type of [
      "text/plain",
      "text/plain; charset=utf-8; x=application/json",
      "application/x-www-form-urlencoded",
      "multipart/form-data; boundary=x",
      "application/json-patch+json",
      "application/jsonx",
      "application/ json",
      "application/vnd.api+json",
      "text/json",
      "application/json, text/plain",
      "",
    ]) {
      const r = await send(s.port, {
        method: "POST",
        target: s.path,
        headers: [
          ["Host", host(s)],
          ["Origin", origin(s)],
          ["Content-Type", type],
        ],
        body: submitBody(s, { value: makeCanary() }),
      })
      expect(r.status, type).toBe(415)
    }
    // Method override headers are not honoured.
    const r = await send(s.port, {
      method: "GET",
      target: s.path,
      headers: [
        ["Host", host(s)],
        ["X-HTTP-Method-Override", "POST"],
        ["Origin", origin(s)],
        ["Content-Type", "application/json"],
      ],
      body: submitBody(s, { value: makeCanary() }),
    })
    expect(r.status).not.toBe(400)
    expect(await t.pending()).toBeGreaterThan(0)
    await t.cancel(s.session)
  })

  it("I3 I4: a 64 KiB header is refused by the platform without reflecting request data", async () => {
    const s = await create()
    const marker = `RTMARK${"z".repeat(64 * 1024)}`
    const r = await send(s.port, {
      target: s.path,
      headers: [
        ["Host", host(s)],
        ["X-Big", marker],
      ],
    })
    expect(r.status).not.toBe(200)
    expect(r.raw.includes("RTMARK")).toBe(false)
    expect(await isListening(s.port)).toBe(true)
    await t.cancel(s.session)
  })

  // ---------------------------------------------------------------------------
  // Logging of the token / URL on abnormal connections

  it("I5 S1: an aborted upload, a reset and a slow client do not make the server log the token or URL", async () => {
    const s = await create()
    const c = makeCanary()
    const head = `POST ${s.path} HTTP/1.1\r\nHost: ${host(s)}\r\nOrigin: ${origin(s)}\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{"fields":{"value":"${c}`
    await new Promise<void>((resolve) => {
      const socket = connect({ host: "127.0.0.1", port: s.port }, () => {
        socket.write(head)
        setTimeout(() => {
          socket.destroy()
          resolve()
        }, 300)
      })
      socket.on("error", () => resolve())
    })
    await new Promise<void>((resolve) => {
      const socket = connect({ host: "127.0.0.1", port: s.port }, () => {
        socket.write(head)
        setTimeout(() => {
          socket.resetAndDestroy()
          resolve()
        }, 300)
      })
      socket.on("error", () => resolve())
    })
    // Give the server time to log anything about the dropped connections.
    await quietPeriod(500)
    const stderr = t.stderr()
    expect(stderr.includes(s.token)).toBe(false)
    expect(scanForLeaks(stderr)).toEqual([])
    expect(await t.pending()).toBeGreaterThan(0)
    expect((await post(s, { value: makeCanary() })).status).toBe(200)
  })

  // ---------------------------------------------------------------------------
  // Port ownership

  // Linux refuses every second bind of the port. macOS (BSD sockets) lets a
  // wildcard socket (0.0.0.0, ::) share a port with our 127.0.0.1 one when it
  // sets SO_REUSEPORT; what must hold there is that connections to 127.0.0.1
  // still reach only our listener, so each bind that succeeds is probed.
  it("I3: no other process receives connections to the intake port while it is open (SO_REUSEPORT)", async () => {
    const s = await create()
    const script = `
      const net = require("node:net");
      const port = Number(process.argv[1]);
      const out = [];
      const probe = () => new Promise((resolve) => {
        let data = "";
        const sock = net.connect({ host: "127.0.0.1", port }, () => sock.write("GET / HTTP/1.1\\r\\nHost: 127.0.0.1:" + port + "\\r\\nConnection: close\\r\\n\\r\\n"));
        sock.on("data", (d) => { data += d.toString(); });
        sock.on("close", () => resolve(data.includes("thief")));
        sock.on("error", () => resolve(false));
        sock.setTimeout(2000, () => sock.destroy());
      });
      const verdict = async () => {
        for (let i = 0; i < 8; i++) if (await probe()) return "stolen";
        return "bound, never reached";
      };
      for (const [hostname, reusePort] of [["127.0.0.1", false], ["127.0.0.1", true], ["0.0.0.0", true], ["::", true]]) {
        let srv;
        try { srv = Bun.serve({ hostname, port, reusePort, fetch: () => new Response("thief") }); }
        catch { out.push("refused"); continue; }
        out.push(await verdict());
        srv.stop(true);
      }
      await new Promise((resolve) => {
        const srv = net.createServer((c) => c.end("HTTP/1.1 200 OK\\r\\nContent-Length: 5\\r\\n\\r\\nthief"));
        srv.on("error", () => { out.push("refused"); resolve(); });
        srv.listen({ host: "127.0.0.1", port, exclusive: false }, async () => { out.push(await verdict()); srv.close(); resolve(); });
      });
      console.log(JSON.stringify(out));
    `
    const out = await new Promise<string>((resolve) => {
      const child = spawn(bunExecutable(), ["-e", script, String(s.port)], { stdio: "pipe" })
      let data = ""
      child.stdout.on("data", (d: Buffer) => {
        data += d.toString()
      })
      child.on("exit", () => resolve(data))
    })
    const [loopback, loopbackShared, anyV4, anyV6, loopbackNode] = JSON.parse(out) as string[]
    expect([loopback, loopbackShared, loopbackNode]).toEqual(["refused", "refused", "refused"])
    const wildcard =
      process.platform === "linux" ? ["refused"] : ["refused", "bound, never reached"]
    expect(wildcard).toContain(anyV4)
    expect(wildcard).toContain(anyV6)
    await t.cancel(s.session)
  })
})

describe.each(["node", "bun"] as const)("red team: intake lifecycle on %s", (runtime: Runtime) => {
  let t: IntakeTarget
  let counter = 0
  const create = (spec: SessionSpec = ONE) =>
    t.create({ ...spec, name: `${spec.name}_${++counter}` })
  const host = (s: CreatedSession) => `127.0.0.1:${s.port}`
  const origin = (s: CreatedSession) => `http://127.0.0.1:${s.port}`
  const post = (s: CreatedSession, fields: Record<string, unknown>) =>
    rawRequest(s.port, {
      method: "POST",
      target: s.path,
      headers: [
        ["Host", host(s)],
        ["Origin", origin(s)],
        ["Content-Type", "application/json"],
      ],
      body: submitBody(s, fields),
    })

  beforeEach(async () => {
    t = await startTarget(runtime)
  })
  afterEach(async () => {
    await t?.close()
    expect(scanForLeaks(t.stderr())).toEqual([])
  })

  // I7: the listener stays bound, answering gone, until the latest expiry of
  // every URL handed out (so a still-open page never talks to whoever binds
  // the freed port), and held-open connections do not keep it bound past
  // that. Sessions use a short TTL so the tests do not wait ten minutes.
  const TTL = 1500

  it("I7: clients holding connections open (slow-loris) do not keep the server bound past the URL's expiry", async () => {
    const before = Date.now()
    const s = await create({ ...ONE, ttlMs: TTL })
    const sockets: Array<Socket> = []
    for (let i = 0; i < 5; i++) {
      const socket = connect({ host: "127.0.0.1", port: s.port })
      socket.on("error", () => {})
      socket.write(`POST ${s.path} HTTP/1.1\r\nHost: ${host(s)}\r\n`)
      sockets.push(socket)
    }
    // keep them trickling
    const trickle = setInterval(() => {
      for (const socket of sockets) if (!socket.destroyed) socket.write("X-A: b\r\n")
    }, 200)
    // Let the trickle start before the session ends.
    await quietPeriod(300)
    expect((await post(s, { value: makeCanary() })).status).toBe(200)
    // Still bound right after the session ended (answering gone)...
    expect(await isListening(s.port)).toBe(true)
    // ...never released before the URL's expiry, and gone within 5 s of it
    // despite the trickling clients.
    const stopped = await waitUntil(
      async () => !(await isListening(s.port)),
      before + TTL + 5000 - Date.now(),
    )
    const stoppedAfter = Date.now() - before
    clearInterval(trickle)
    for (const socket of sockets) socket.destroy()
    expect(stopped).toBe(true)
    expect(stoppedAfter).toBeGreaterThanOrEqual(TTL)
  })

  it("I7: an upload in flight to a session that is cancelled does not keep the server bound past the URL's expiry", async () => {
    const before = Date.now()
    const s = await create({ ...ONE, ttlMs: TTL })
    const socket = connect({ host: "127.0.0.1", port: s.port })
    const chunks: Array<Buffer> = []
    socket.on("data", (d) => chunks.push(d))
    socket.on("error", () => {})
    socket.write(
      `POST ${s.path} HTTP/1.1\r\nHost: ${host(s)}\r\nOrigin: ${origin(s)}\r\nContent-Type: application/json\r\nContent-Length: 100000\r\n\r\n{"fields":`,
    )
    // Let the partial upload reach the server before the cancel.
    await quietPeriod(200)
    await t.cancel(s.session)
    // It stops at the URL's expiry, not at the cancel.
    const stopped = await waitUntil(
      async () => !(await isListening(s.port)),
      before + TTL + 5000 - Date.now(),
    )
    const stoppedAfter = Date.now() - before
    socket.destroy()
    expect(stopped).toBe(true)
    expect(stoppedAfter).toBeGreaterThanOrEqual(TTL)
    const r = parseResponse(Buffer.concat(chunks))
    expect(r.status === 0 || r.status === 404 || r.status === 400).toBe(true)
  })

  it("I1 I7: the agent cannot open more than 8 pending sessions (each keeps the server and memory alive)", async () => {
    const ids: Array<number> = []
    let refused = 0
    for (let i = 0; i < 300; i++) {
      try {
        const s = await t.create({
          ...ONE,
          name: `FLOOD_${i}`,
          reason: "r".repeat(1000),
          ttlMs: 30 * 60_000,
        })
        ids.push(s.session)
      } catch {
        refused++
      }
    }
    const pending = await t.pending()
    for (const id of ids) await t.cancel(id)
    // I1: at most 8 sessions are pending per process; every later one is refused.
    expect(refused).toBeGreaterThan(0)
    expect(pending).toBeLessThan(300)
    expect(pending).toBe(8)
    expect(refused).toBe(300 - 8)
  })
})
