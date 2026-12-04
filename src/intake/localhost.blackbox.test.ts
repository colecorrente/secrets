/**
 * Black-box suite for the localhost intake server (I1-I7, S5), over real
 * sockets, run against the real intake services hosted under **Node**
 * (`NodeHttpServer`) and under **Bun** (`BunHttpServer`, the shipped code
 * path) by `test/support/intake/launcher.ts`.
 *
 * Every response's raw bytes and the launcher's stderr are scanned for
 * canaries, issued tokens and the unescaped hostile reason after each runtime.
 */
import { networkInterfaces } from "node:os"
import { afterAll, beforeAll, describe, expect, it } from "vitest"
import { makeCanary } from "../../test/support/canary.ts"
import { sha256 } from "../../test/support/intake/fakes.ts"
import {
  type CreatedSession,
  type IntakeTarget,
  type Runtime,
  type SessionSpec,
  startTarget,
} from "../../test/support/intake/harness.ts"
import {
  isListening,
  type RawRequest,
  type RawResponse,
  rawRequest,
} from "../../test/support/intake/raw-http.ts"
import { scanForLeaks } from "../../test/support/leak-scanner.ts"

const HOSTILE_REASON = "<script>alert(1)</script>"
const ONE: SessionSpec = {
  name: "API_KEY",
  fields: [{ name: "value", sensitive: true }],
  reason: HOSTILE_REASON,
}
const LOGIN: SessionSpec = {
  name: "db-login",
  fields: [
    { name: "username", sensitive: false },
    { name: "password", sensitive: true },
  ],
  reason: HOSTILE_REASON,
}

const SECURITY_HEADERS = {
  "cache-control": "no-store",
  "referrer-policy": "no-referrer",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "cross-origin-opener-policy": "same-origin",
  "cross-origin-resource-policy": "same-origin",
}

const CSP_PATTERN =
  /^default-src 'none'; script-src 'nonce-([A-Za-z0-9_-]{22})'; style-src 'nonce-\1'; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'$/

const expectSecurityHeaders = (r: RawResponse) => {
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) expect(r.header(k), k).toBe(v)
  expect(r.header("content-security-policy")).toMatch(CSP_PATTERN)
}

const nonceOf = (r: RawResponse) => CSP_PATTERN.exec(r.header("content-security-policy") ?? "")?.[1]

const expectNoPage = (r: RawResponse) => {
  expect(r.status).not.toBe(200)
  expect(r.text).not.toContain("<form")
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms))

describe.each(["node", "bun"] as const)("intake over HTTP on %s", (runtime: Runtime) => {
  let t: IntakeTarget
  const responses: Array<RawResponse> = []
  const tokens: Array<string> = []
  let counter = 0

  /** A session; names get a unique suffix (the fake sink remembers stored names) unless `exact`. */
  const create = async (spec: SessionSpec = ONE, exact = false): Promise<CreatedSession> => {
    const s = await t.create(exact ? spec : { ...spec, name: `${spec.name}_${++counter}` })
    tokens.push(s.token)
    return s
  }

  const send = async (port: number, req: RawRequest, timeoutMs?: number) => {
    const r = await rawRequest(port, req, timeoutMs)
    responses.push(r)
    return r
  }

  const host = (s: CreatedSession) => `127.0.0.1:${s.port}`
  const origin = (s: CreatedSession) => `http://127.0.0.1:${s.port}`

  const get = (
    s: CreatedSession,
    extra: ReadonlyArray<readonly [string, string]> = [],
    target = s.path,
  ) => send(s.port, { target, headers: [["Host", host(s)], ...extra] })

  const postRaw = (
    s: CreatedSession,
    body: string | Buffer,
    headers: ReadonlyArray<readonly [string, string]> = [
      ["Origin", origin(s)],
      ["Content-Type", "application/json"],
    ],
    rest: Partial<RawRequest> = {},
  ) =>
    send(s.port, {
      method: "POST",
      target: s.path,
      headers: [["Host", host(s)], ...headers],
      body,
      ...rest,
    })

  const post = (s: CreatedSession, fields: Record<string, unknown>) =>
    postRaw(s, JSON.stringify({ fields }))

  beforeAll(async () => {
    t = await startTarget(runtime)
  })

  afterAll(async () => {
    await t?.close()
    const stderr = t.stderr()
    // I2, S1: nothing the server sent or logged contains a value.
    expect(scanForLeaks(stderr), "stderr leak").toEqual([])
    for (const r of responses) {
      expect(scanForLeaks(r.raw), `response leak (${r.status})`).toEqual([])
      // The hostile reason is never reflected unescaped.
      expect(r.raw.includes(HOSTILE_REASON)).toBe(false)
      // I3: no CORS headers, ever.
      expect(r.headers.filter(([k]) => k.startsWith("access-control-"))).toEqual([])
      if (r.status === 0) continue
      if (r.header("content-security-policy") !== undefined) {
        expectSecurityHeaders(r)
      } else {
        // Answered by the platform before our handler ran: no detail at all.
        expect([400, 413, 501, 505], `platform response ${r.status}`).toContain(r.status)
        expect(r.body.length).toBeLessThan(64)
      }
    }
    // Logging never includes a token (or therefore a page URL).
    for (const token of tokens) expect(stderr.includes(token)).toBe(false)
  })

  describe("I3: binding and Host", () => {
    it("I3: binds 127.0.0.1 on an ephemeral port only", async () => {
      const s = await create()
      expect(new URL(s.url).hostname).toBe("127.0.0.1")
      expect(s.port).toBeGreaterThan(1023)
      expect(await isListening(s.port)).toBe(true)
      expect(await isListening(s.port, "::1")).toBe(false)
      const external = Object.values(networkInterfaces())
        .flat()
        .filter((i) => i !== undefined && !i.internal && i.family === "IPv4")
      for (const i of external) expect(await isListening(s.port, i?.address)).toBe(false)
    })

    it("I3: serves the page for the exact Host", async () => {
      const s = await create()
      const r = await get(s)
      expect(r.status).toBe(200)
      expect(r.header("content-type")).toBe("text/html; charset=utf-8")
      expect(r.text).toContain("<form")
    })

    const badHosts = (p: number) => [
      `localhost:${p}`,
      "127.0.0.1",
      `127.0.0.1:${p + 1}`,
      "evil.example",
      `evil.example:${p}`,
      `127.0.0.1:${p}.evil.example`,
      `127.0.0.1:${p}@evil.example`,
      `127.1:${p}`,
      `[::1]:${p}`,
      `0x7f000001:${p}`,
      `2130706433:${p}`,
      `127.000.000.001:${p}`,
      `127.0.0.1:0${p}`,
      `LOCALHOST:${p}`,
      "",
    ]

    it("I3: any other Host is refused with 403 (DNS rebinding)", async () => {
      const s = await create()
      for (const h of badHosts(s.port)) {
        const r = await get(s, [], s.path).then(() =>
          send(s.port, { target: s.path, headers: [["Host", h]] }),
        )
        expectNoPage(r)
        expect([400, 403], `Host: ${h}`).toContain(r.status)
        if (h !== "") expect(r.status, `Host: ${h}`).toBe(403)
      }
    })

    it("I3: a missing Host is refused (HTTP/1.1 and HTTP/1.0)", async () => {
      const s = await create()
      const r11 = await send(s.port, { target: s.path })
      expect(r11.status).toBe(400) // both platforms reject HTTP/1.1 without Host
      const r10 = await send(s.port, { target: s.path, version: "HTTP/1.0" })
      expect(r10.status).toBe(403)
      expectNoPage(r10)
    })

    it("I3: duplicate Host headers are refused in either order", async () => {
      const s = await create()
      for (const pair of [
        [host(s), "evil.example"],
        ["evil.example", host(s)],
        [host(s), host(s)],
      ] as const) {
        const r = await send(s.port, {
          target: s.path,
          headers: [
            ["Host", pair[0]],
            ["Host", pair[1]],
          ],
        })
        expectNoPage(r)
        expect([400, 403]).toContain(r.status)
      }
    })

    it("I3: an absolute-form target with a foreign Host header is refused", async () => {
      const s = await create()
      const r = await send(s.port, {
        target: `${origin(s)}${s.path}`,
        headers: [["Host", "evil.example"]],
      })
      expect(r.status).toBe(403)
    })

    it("I3: absolute-form targets: Node refuses them; Bun ignores their authority", async () => {
      const s = await create()
      const evil = await send(s.port, {
        target: `http://evil.example${s.path}`,
        headers: [["Host", host(s)]],
      })
      const ours = await send(s.port, {
        target: `${origin(s)}${s.path}`,
        headers: [["Host", host(s)]],
      })
      if (runtime === "node") {
        expect([evil.status, ours.status]).toEqual([403, 403])
      } else {
        // Bun builds Request.url from the Host header and the target's path and
        // exposes no raw target. The Host header is exactly ours, which is what
        // DNS rebinding protection needs; a browser never sends absolute-form.
        expect([evil.status, ours.status]).toEqual([200, 200])
      }
    })
  })

  describe("I3: paths and methods", () => {
    it("I3: only the exact /s/<token> path serves the page", async () => {
      const s = await create()
      const tok = s.token
      const targets = [
        `${s.path}/`,
        `${s.path}?a=1`,
        `${s.path}?`,
        `${s.path}#x`,
        `/${s.path}`,
        `/S/${tok}`,
        `/s/${tok}%00`,
        `/s/${tok}%2F`,
        `/s/${tok};x`,
        `${s.path}/../x`,
        `${s.path}/..`,
        `/s/${encodeURIComponent(tok).replace(/[A-Z]/, (c) => `%${c.charCodeAt(0).toString(16)}`)}`,
        `/s/%2e%2e/${tok}/x`,
        "/s/",
        "/s",
        "/",
        "/favicon.ico",
        `/s/${tok}x`,
        `/s/${tok.slice(1)}`,
      ]
      for (const target of targets) {
        const r = await get(s, [], target)
        expectNoPage(r)
        expect([403, 404], target).toContain(r.status)
      }
    })

    it("I3: dot segments: Node refuses them; Bun resolves them before we see the path", async () => {
      const s = await create()
      for (const target of [`/s/x/../${s.token}`, `/s/x/%2e%2e/${s.token}`, `/x/../s/${s.token}`]) {
        const r = await get(s, [], target)
        if (runtime === "node") expect(r.status, target).toBe(404)
        // Bun normalizes per WHATWG URL; the result is the canonical path,
        // which requires knowing the token anyway.
        else expect(r.status, target).toBe(200)
      }
    })

    it("I3: other methods get 405 with Allow and no body", async () => {
      const s = await create()
      for (const method of ["HEAD", "PUT", "DELETE", "PATCH", "TRACE", "OPTIONS"]) {
        const r = await send(s.port, { method, target: s.path, headers: [["Host", host(s)]] })
        expect(r.status, method).toBe(405)
        expect(r.header("allow")).toBe("GET, POST")
        expect(r.body.length).toBe(0)
      }
    })

    it("I3: a CORS preflight fails (405, no Access-Control-* headers)", async () => {
      const s = await create()
      const r = await send(s.port, {
        method: "OPTIONS",
        target: s.path,
        headers: [
          ["Host", host(s)],
          ["Origin", "https://evil.example"],
          ["Access-Control-Request-Method", "POST"],
          ["Access-Control-Request-Headers", "content-type"],
        ],
      })
      expect(r.status).toBe(405)
      expect(r.headers.some(([k]) => k.startsWith("access-control-"))).toBe(false)
    })

    it("I3: malformed request lines never reach the page", async () => {
      const s = await create()
      for (const req of [
        { method: "get", target: s.path },
        { method: "FOO", target: s.path },
        { method: "CONNECT", target: host(s) },
        { method: "OPTIONS", target: "*" },
        { method: "GET", target: `${s.path} extra` },
        { method: "GET", target: `${s.path}\tx` },
      ]) {
        const r = await send(s.port, { ...req, headers: [["Host", host(s)]] }, 2000)
        expectNoPage(r)
        expect([0, 400, 403, 404, 405, 501, 505]).toContain(r.status)
      }
    })
  })

  describe("I3: Origin, fetch metadata and content type", () => {
    it("I3: POST without exactly our Origin is refused and stores nothing", async () => {
      const s = await create()
      const before = (await t.stored()).calls
      const c = makeCanary()
      const body = JSON.stringify({ fields: { value: c } })
      const origins: Array<ReadonlyArray<readonly [string, string]>> = [
        [],
        [["Origin", "null"]],
        [["Origin", "https://evil.example"]],
        [["Origin", `http://localhost:${s.port}`]],
        [["Origin", `${origin(s)}/`]],
        [["Origin", `https://127.0.0.1:${s.port}`]],
        [["Origin", `http://127.0.0.1:${s.port + 1}`]],
        [["Origin", `http://127.0.0.1`]],
        [
          ["Origin", origin(s)],
          ["Origin", origin(s)],
        ],
        [
          ["Origin", origin(s)],
          ["Origin", "https://evil.example"],
        ],
      ]
      for (const o of origins) {
        const r = await postRaw(s, body, [...o, ["Content-Type", "application/json"]])
        expect(r.status, JSON.stringify(o)).toBe(403)
        expect(r.body.length).toBe(0)
      }
      expect((await t.stored()).calls).toBe(before)
      expect(await t.pending()).toBeGreaterThan(0)
      // The session is untouched and still works.
      expect((await post(s, { value: c })).status).toBe(200)
    })

    it("I3: POST with cross-site fetch metadata is refused even with our Origin", async () => {
      const s = await create()
      for (const site of ["cross-site", "same-site", "none"]) {
        const r = await postRaw(s, JSON.stringify({ fields: { value: makeCanary() } }), [
          ["Origin", origin(s)],
          ["Content-Type", "application/json"],
          ["Sec-Fetch-Site", site],
        ])
        expect(r.status, site).toBe(403)
      }
      const ok = await postRaw(s, JSON.stringify({ fields: { value: makeCanary() } }), [
        ["Origin", origin(s)],
        ["Content-Type", "application/json"],
        ["Sec-Fetch-Site", "same-origin"],
        ["Sec-Fetch-Mode", "cors"],
      ])
      expect(ok.status).toBe(200)
    })

    it("I3: what a cross-site HTML form can send is refused (CSRF)", async () => {
      const s = await create()
      const c = makeCanary()
      const forms: Array<[string, string]> = [
        ["application/x-www-form-urlencoded", `fields[value]=${encodeURIComponent(c)}`],
        ["text/plain", JSON.stringify({ fields: { value: c } })],
        [
          "multipart/form-data; boundary=x",
          `--x\r\nContent-Disposition: form-data; name="v"\r\n\r\n${c}\r\n--x--`,
        ],
      ]
      for (const [type, body] of forms) {
        const cross = await postRaw(s, body, [
          ["Origin", "https://evil.example"],
          ["Content-Type", type],
          ["Sec-Fetch-Site", "cross-site"],
        ])
        expect(cross.status).toBe(403)
        const same = await postRaw(s, body, [
          ["Origin", origin(s)],
          ["Content-Type", type],
        ])
        expect(same.status, type).toBe(415)
      }
      expect(
        (await t.stored()).stored.some((x) => x.fields.some((f) => f.sha256 === sha256(c))),
      ).toBe(false)
    })

    it("I3: POST needs application/json exactly (parameters allowed)", async () => {
      const s = await create()
      for (const type of [
        undefined,
        "application/jsonx",
        "application/json-seq",
        "application/x-json",
        "text/json",
        "application/json, text/plain",
        "application/ld+json",
      ]) {
        const headers: Array<readonly [string, string]> = [["Origin", origin(s)]]
        if (type !== undefined) headers.push(["Content-Type", type])
        const r = await postRaw(s, JSON.stringify({ fields: { value: makeCanary() } }), headers)
        expect(r.status, String(type)).toBe(415)
      }
      const r = await postRaw(s, JSON.stringify({ fields: { value: makeCanary() } }), [
        ["Origin", origin(s)],
        ["Content-Type", "Application/JSON; charset=utf-8"],
      ])
      expect(r.status).toBe(200)
    })

    it("I3: GET refuses cross-origin fetches and framing but allows a link from a chat", async () => {
      const s = await create()
      const refused: Array<ReadonlyArray<readonly [string, string]>> = [
        [["Origin", "https://evil.example"]],
        [["Origin", "null"]],
        [["Sec-Fetch-Mode", "no-cors"]],
        [["Sec-Fetch-Mode", "cors"]],
        [
          ["Sec-Fetch-Mode", "navigate"],
          ["Sec-Fetch-Dest", "iframe"],
        ],
        [["Sec-Fetch-Dest", "script"]],
        [["Sec-Fetch-Dest", "image"]],
      ]
      for (const h of refused) {
        const r = await get(s, h)
        expect(r.status, JSON.stringify(h)).toBe(403)
      }
      const fromChat = await get(s, [
        ["Sec-Fetch-Site", "cross-site"],
        ["Sec-Fetch-Mode", "navigate"],
        ["Sec-Fetch-Dest", "document"],
        ["Sec-Fetch-User", "?1"],
      ])
      expect(fromChat.status).toBe(200)
      const typed = await get(s, [["Sec-Fetch-Site", "none"]])
      expect(typed.status).toBe(200)
    })
  })

  describe("I2, S5: submit handling", () => {
    it("I2: a valid submit stores the value and answers only {status: stored}", async () => {
      const s = await create(LOGIN)
      const pw = makeCanary()
      const r = await post(s, { username: "me", password: pw })
      expect(r.status).toBe(200)
      expect(r.header("content-type")).toBe("application/json; charset=utf-8")
      expect(r.text).toBe('{"status":"stored"}')
      expect(await t.outcome(s.session)).toBe("stored")
      const stored = (await t.stored()).stored.at(-1)
      expect(stored).toEqual({
        name: expect.stringMatching(/^db-login_\d+$/),
        overwrite: false,
        fields: [
          { name: "username", sensitive: false, sha256: sha256("me") },
          { name: "password", sensitive: true, sha256: sha256(pw) },
        ],
      })
    })

    it("I1: the token is single use: replay and reload are gone", async () => {
      const s = await create()
      expect((await post(s, { value: makeCanary() })).status).toBe(200)
      const replay = await post(s, { value: makeCanary() })
      expect(replay.status).toBe(404)
      expect(replay.text).toBe('{"error":"gone"}')
      const reload = await get(s)
      expect(reload.status).toBe(404)
      expect(reload.text).not.toContain("<form")
    })

    it("I1: GET does not consume the token", async () => {
      const s = await create()
      for (let i = 0; i < 3; i++) expect((await get(s)).status).toBe(200)
      expect((await post(s, { value: makeCanary() })).status).toBe(200)
    })

    it("S5: field problems are reported by name and code; the session survives", async () => {
      const s = await create(LOGIN)
      const cases: Array<[Record<string, unknown>, Record<string, string>]> = [
        [{ username: "me", password: "1234567" }, { password: "too_short" }],
        [{ username: "", password: makeCanary() }, { username: "required" }],
        [{ password: makeCanary() }, { username: "required" }],
        [{ username: "me", password: 12345678 }, { password: "required" }],
        [{ username: "me", password: null }, { password: "required" }],
        [{ username: "me", password: "x".repeat(16_385) }, { password: "too_long" }],
        [{ username: "me", password: makeCanary(), extra: "x" }, { extra: "unexpected" }],
        [
          { username: "me", password: makeCanary(), constructor: "x" },
          { constructor: "unexpected" },
        ],
      ]
      for (const [fields, problems] of cases) {
        const r = await post(s, fields)
        expect(r.status).toBe(400)
        expect(r.json()).toEqual({ error: "invalid", fields: problems })
      }
      expect((await post(s, { username: "a", password: "12345678" })).status).toBe(200)
    })

    it("I2: unexpected keys that are not field names, or that hold a value, are not echoed", async () => {
      const s = await create()
      const c = makeCanary()
      for (const key of [c, HOSTILE_REASON, "Value", "__proto__", "a".repeat(40)]) {
        const r = await postRaw(
          s,
          `{"fields":{"value":${JSON.stringify(makeCanary())},${JSON.stringify(key)}:"x"}}`,
        )
        expect(r.status).toBe(400)
        expect(r.json()).toEqual({ error: "invalid", fields: {} })
      }
    })

    it("I2: malformed bodies are refused without echoing them", async () => {
      const s = await create()
      const c = makeCanary()
      const bodies: Array<string | Buffer> = [
        `{"fields":{"value":"${c}"`,
        `{"fields":{"value":"${c}"}}}`,
        `"${c}"`,
        `[{"fields":{"value":"${c}"}}]`,
        `{"fields":{"value":"${c}"},"extra":1}`,
        `{"fields":["${c}"]}`,
        `{"fields":null}`,
        `{"fields":"${c}"}`,
        `{"value":"${c}"}`,
        "",
        Buffer.concat([
          Buffer.from(`{"fields":{"value":"${c}`),
          Buffer.from([0xff, 0xfe]),
          Buffer.from(`"}}`),
        ]),
        `{"fields":{${Array.from({ length: 40 }, (_, i) => `"f${i}":"${c}"`).join(",")}}}`,
      ]
      for (const body of bodies) {
        const r = await postRaw(s, body)
        expect(r.status).toBe(400)
        expect(r.json()).toEqual({ error: "invalid", fields: {} })
      }
      expect((await post(s, { value: c })).status).toBe(200)
    })

    it("I3: bodies over 1 MiB are refused", async () => {
      const s = await create()
      const c = makeCanary()
      const big = JSON.stringify({ fields: { value: c + "x".repeat(1024 * 1024) } })
      const declared = await postRaw(
        s,
        "{}",
        [
          ["Origin", origin(s)],
          ["Content-Type", "application/json"],
          ["Content-Length", String(big.length)],
        ],
        { contentLength: false },
      )
      expect(declared.status).toBe(413)
      const actual = await postRaw(s, big)
      // Either our 413, or the platform closing the connection mid-upload.
      expect([0, 413]).toContain(actual.status)
      const chunked = await postRaw(
        s,
        `${big.length.toString(16)}\r\n${big}\r\n0\r\n\r\n`,
        [
          ["Origin", origin(s)],
          ["Content-Type", "application/json"],
          ["Transfer-Encoding", "chunked"],
        ],
        { contentLength: false },
      )
      expect([0, 413]).toContain(chunked.status)
      const huge = await postRaw(
        s,
        "{}",
        [
          ["Origin", origin(s)],
          ["Content-Type", "application/json"],
          ["Content-Length", "99999999999"],
        ],
        { contentLength: false },
      )
      expect([400, 413]).toContain(huge.status)
      expect(await t.pending()).toBeGreaterThan(0)
      expect((await post(s, { value: c })).status).toBe(200)
    })

    it("I1: concurrent submits store exactly once", async () => {
      const s = await create()
      const before = (await t.stored()).calls
      const rs = await Promise.all(
        Array.from({ length: 8 }, () => post(s, { value: makeCanary() })),
      )
      expect(rs.filter((r) => r.status === 200)).toHaveLength(1)
      expect(rs.filter((r) => r.status === 404)).toHaveLength(7)
      expect((await t.stored()).calls).toBe(before + 1)
    })
  })

  describe("I6 and sink failures", () => {
    it("I6: an existing secret is not overwritten: 409, outcome exists", async () => {
      await t.sink({ existing: ["EXISTING"] })
      const s = await create({ ...ONE, name: "EXISTING" }, true)
      const r = await post(s, { value: makeCanary() })
      expect(r.status).toBe(409)
      expect(r.text).toBe('{"error":"exists"}')
      expect(await t.outcome(s.session)).toBe("exists")
      expect((await post(s, { value: makeCanary() })).status).toBe(404)
    })

    it("I6: with the user's approval the secret is replaced", async () => {
      await t.sink({ existing: ["REPLACED"] })
      const s = await create({ ...ONE, name: "REPLACED", overwrite: true }, true)
      const c = makeCanary()
      expect((await post(s, { value: c })).status).toBe(200)
      expect((await t.stored()).stored.at(-1)).toMatchObject({ name: "REPLACED", overwrite: true })
    })

    it("I2: an unavailable or crashing sink is a 503 without detail; the user can retry", async () => {
      const s = await create()
      const c = makeCanary()
      await t.sink({ mode: "unavailable" })
      const r1 = await post(s, { value: c })
      await t.sink({ mode: "defect" }) // dies with the value in its message
      const r2 = await post(s, { value: c })
      await t.sink({ mode: "ok" })
      for (const r of [r1, r2]) {
        expect(r.status).toBe(503)
        expect(r.text).toBe('{"error":"unavailable"}')
      }
      expect((await post(s, { value: c })).status).toBe(200)
      expect(scanForLeaks(t.stderr())).toEqual([])
    })
  })

  describe("I5: indistinguishable failures", () => {
    it("I5: unknown, expired, used and cancelled tokens look the same", async () => {
      const used = await create()
      await post(used, { value: makeCanary() })
      const expired = await create({ ...ONE, ttlMs: 1000 })
      const cancelled = await create()
      await t.cancel(cancelled.session)
      await sleep(1100)
      const live = await create()
      const unknown = { ...live, path: `/s/${"A".repeat(43)}` }
      const nearMiss = {
        ...live,
        path: `${live.path.slice(0, -1)}${live.path.endsWith("A") ? "B" : "A"}`,
      }
      const shape = (r: RawResponse) => ({
        status: r.status,
        body: r.text,
        headers: r.headers
          .map(([k, v]) => `${k}: ${k === "content-security-policy" || k === "date" ? "*" : v}`)
          .sort(),
      })
      for (const send of [
        (s: CreatedSession) => post(s, { value: makeCanary() }),
        (s: CreatedSession) => get(s),
      ]) {
        const all = await Promise.all(
          [unknown, nearMiss, used, expired, cancelled].map((s) => send(s)),
        )
        const shapes = all.map(shape)
        for (const x of shapes) expect(x).toEqual(shapes[0])
        expect(shapes[0]?.status).toBe(404)
      }
      expect(await t.outcome(expired.session)).toBe("expired")
      expect((await get(live)).status).toBe(200)
    })
  })

  describe("I4: response headers", () => {
    it("I4: every kind of response carries the security headers and a fresh nonce", async () => {
      const s = await create()
      const page = await get(s)
      const page2 = await get(s)
      const kinds = [
        page,
        page2,
        await send(s.port, { target: "/nope", headers: [["Host", host(s)]] }),
        await send(s.port, { target: s.path, headers: [["Host", "evil.example"]] }),
        await send(s.port, { method: "PUT", target: s.path, headers: [["Host", host(s)]] }),
        await postRaw(s, "{}", [
          ["Origin", origin(s)],
          ["Content-Type", "text/plain"],
        ]),
        await postRaw(s, "nope"),
        await post(s, { value: makeCanary() }),
        await post(s, { value: makeCanary() }),
      ]
      expect(kinds.map((r) => r.status)).toEqual([200, 200, 404, 403, 405, 415, 400, 200, 404])
      for (const r of kinds) expectSecurityHeaders(r)
      const nonces = kinds.map(nonceOf)
      expect(new Set(nonces).size).toBe(nonces.length)
      // The page's inline script and style carry this response's nonce.
      const nonce = nonceOf(page)
      expect(page.text).toContain(`<script nonce="${nonce}">`)
      expect(page.text).toContain(`<style nonce="${nonce}">`)
      expect(page.text).not.toContain(nonceOf(page2))
    })

    it("I4: the hostile reason is rendered as text", async () => {
      const s = await create()
      const r = await get(s)
      expect(r.text).toContain("&lt;script&gt;alert(1)&lt;/script&gt;")
      expect(r.text.includes(HOSTILE_REASON)).toBe(false)
    })
  })
})

describe.each(["node", "bun"] as const)("intake server lifecycle on %s", (runtime: Runtime) => {
  let t: IntakeTarget
  beforeAll(async () => {
    t = await startTarget(runtime)
  })
  afterAll(async () => {
    await t?.close()
    expect(scanForLeaks(t.stderr())).toEqual([])
  })

  it("I7: the server stops when no session is pending and restarts on demand", async () => {
    expect(await t.status()).toEqual({ running: false })
    const a = await t.create(ONE)
    const b = await t.create(LOGIN)
    expect(b.port).toBe(a.port)
    expect(await t.status()).toEqual({ running: true, port: a.port, sessions: 2 })
    await t.cancel(a.session)
    await sleep(50)
    expect(await isListening(a.port)).toBe(true)
    const r = await rawRequest(b.port, {
      method: "POST",
      target: b.path,
      headers: [
        ["Host", `127.0.0.1:${b.port}`],
        ["Origin", `http://127.0.0.1:${b.port}`],
        ["Content-Type", "application/json"],
      ],
      body: JSON.stringify({ fields: { username: "me", password: makeCanary() } }),
    })
    expect(r.status).toBe(200)
    expect(scanForLeaks(r.raw)).toEqual([])
    await sleep(200)
    expect(await t.status()).toEqual({ running: false })
    expect(await isListening(a.port)).toBe(false)
    const c = await t.create({ ...ONE, ttlMs: 1000 })
    expect(await isListening(c.port)).toBe(true)
    expect(await t.outcome(c.session)).toBe("expired")
    await sleep(200)
    expect(await t.status()).toEqual({ running: false })
    expect(await isListening(c.port)).toBe(false)
  })
})
