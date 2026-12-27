/**
 * Black-box suite for the localhost intake server (I1-I7, I10, S5, S9), over real
 * sockets, run against the real intake services hosted under **Node**
 * (`NodeHttpServer`) and under **Bun** (`BunHttpServer`, the shipped code
 * path) by `test/support/intake/launcher.ts`.
 *
 * Every response's raw bytes and the launcher's stderr are scanned for
 * canaries, issued tokens and the unescaped hostile reason after each runtime.
 */
import { networkInterfaces } from "node:os"
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest"
import { makeCanary } from "../../test/support/canary.ts"
import { refCanary, sha256, TEST_LINK_VAULT } from "../../test/support/intake/fakes.ts"
import {
  type CreatedSession,
  challenge,
  type IntakeTarget,
  type Runtime,
  type SessionSpec,
  startTarget,
  NO_STORAGE,
  submitBody,
  verifyProof,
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
  fields: [{ name: "value" }],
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
  /^default-src 'none'; script-src 'nonce-([A-Za-z0-9_-]{22})'; style-src 'nonce-\1'; font-src data:; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'$/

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
  const open: Array<number> = []
  let counter = 0

  /** A session; names get a unique suffix (the fake sink remembers stored names) unless `exact`. */
  const create = async (spec: SessionSpec = ONE, exact = false): Promise<CreatedSession> => {
    const s = await t.create(exact ? spec : { ...spec, name: `${spec.name}_${++counter}` })
    tokens.push(s.token)
    open.push(s.session)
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

  /** A submit with a fresh challenge; string values carry the simulated user's choice. */
  const post = (s: CreatedSession, fields: Record<string, unknown>, ch = challenge()) =>
    postRaw(s, submitBody(s, fields, ch))

  const postTo = (s: CreatedSession, suffix: "/hello" | "/cancel", body: string) =>
    send(s.port, {
      method: "POST",
      target: `${s.path}${suffix}`,
      headers: [
        ["Host", host(s)],
        ["Origin", origin(s)],
        ["Content-Type", "application/json"],
      ],
      body,
    })

  /** The body of an authenticated reply, after checking its proof (I10). */
  const proven = (
    s: CreatedSession,
    r: RawResponse,
    purpose: "hello" | "submit" | "cancel",
    ch: string,
  ) => {
    const { proof, ...rest } = r.json() as Record<string, unknown>
    const result = (
      "status" in rest
        ? { _tag: rest.status }
        : rest.error === "invalid"
          ? { _tag: "invalid", fields: rest.fields }
          : { _tag: rest.error }
    ) as Parameters<typeof verifyProof>[3]
    expect(verifyProof(s, purpose, ch, result, proof), "proof").toBe(true)
    return rest
  }

  beforeAll(async () => {
    t = await startTarget(runtime)
  })

  // Stay under MAX_PENDING_INTAKES: end whatever a test left pending.
  afterEach(async () => {
    for (const id of open.splice(0)) await t.cancel(id)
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
        expect([400, 413, 431, 501, 505], `platform response ${r.status}`).toContain(r.status)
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
      for (const suffix of ["/hello", "/cancel"]) {
        for (const method of ["GET", "HEAD", "PUT", "OPTIONS"]) {
          const r = await send(s.port, {
            method,
            target: `${s.path}${suffix}`,
            headers: [["Host", host(s)]],
          })
          expect(r.status, `${method} ${suffix}`).toBe(405)
          expect(r.header("allow")).toBe("POST")
          expect(r.body.length).toBe(0)
        }
      }
      for (const target of [
        `${s.path}/hello/`,
        `${s.path}/Hello`,
        `${s.path}/submit`,
        `${s.path}/hello?x`,
      ]) {
        const r = await send(s.port, {
          method: "POST",
          target,
          headers: [
            ["Host", host(s)],
            ["Origin", origin(s)],
            ["Content-Type", "application/json"],
          ],
          body: "{}",
        })
        expect(r.status, target).toBe(404)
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
      const body = submitBody(s, { value: c })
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
        for (const [target, b] of [
          [s.path, body],
          [`${s.path}/hello`, JSON.stringify({ challenge: challenge() })],
          [`${s.path}/cancel`, JSON.stringify({ challenge: challenge() })],
        ] as const) {
          const r = await send(s.port, {
            method: "POST",
            target,
            headers: [["Host", host(s)], ...o, ["Content-Type", "application/json"]],
            body: b,
          })
          expect(r.status, `${target} ${JSON.stringify(o)}`).toBe(403)
          expect(r.body.length).toBe(0)
        }
      }
      expect((await t.stored()).calls).toBe(before)
      expect(await t.pending()).toBeGreaterThan(0)
      // The session is untouched and still works.
      expect((await post(s, { value: c })).status).toBe(200)
    })

    it("I3: POST with cross-site fetch metadata is refused even with our Origin", async () => {
      const s = await create()
      for (const site of ["cross-site", "same-site", "none"]) {
        const r = await postRaw(s, submitBody(s, { value: makeCanary() }), [
          ["Origin", origin(s)],
          ["Content-Type", "application/json"],
          ["Sec-Fetch-Site", site],
        ])
        expect(r.status, site).toBe(403)
      }
      const ok = await postRaw(s, submitBody(s, { value: makeCanary() }), [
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
        ["text/plain", submitBody(s, { value: c })],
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
        const r = await postRaw(s, submitBody(s, { value: makeCanary() }), headers)
        expect(r.status, String(type)).toBe(415)
      }
      const r = await postRaw(s, submitBody(s, { value: makeCanary() }), [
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
      const ch = challenge()
      const r = await post(s, { username: "me", password: pw }, ch)
      expect(r.status).toBe(200)
      expect(r.header("content-type")).toBe("application/json; charset=utf-8")
      expect(Object.keys(r.json() as object)).toEqual(["status", "proof"])
      expect(proven(s, r, "submit", ch)).toEqual({ status: "stored" })
      expect(await t.outcome(s.session)).toBe("stored")
      const stored = (await t.stored()).stored.at(-1)
      expect(stored).toEqual({
        name: expect.stringMatching(/^db-login_\d+$/),
        overwrite: false,
        fields: [
          { name: "username", sensitive: false, sha256: sha256("me") },
          { name: "password", sensitive: true, sha256: sha256(pw) },
        ],
        storage: { provider: "onepassword" },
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
          { username: "me", password: { value: makeCanary(), sensitive: "yes" } },
          { password: "required" },
        ],
        [{ username: "me", password: { value: makeCanary() } }, { password: "required" }],
        [
          { username: "me", password: makeCanary(), x: { value: "x", sensitive: true } },
          { x: "unexpected" },
        ],
        [{ username: "me\u0000", password: makeCanary() }, { username: "invalid_characters" }],
        [{ username: "me", password: `${makeCanary()}\uDFFF` }, { password: "invalid_characters" }],
        // The user ticked "Secret" for the username: then it must be 8+ characters too.
        [
          { username: { value: "me", sensitive: true }, password: makeCanary() },
          { username: "too_short" },
        ],
        [
          { username: "me", password: makeCanary(), constructor: "x" },
          { constructor: "unexpected" },
        ],
      ]
      for (const [fields, problems] of cases) {
        const ch = challenge()
        const r = await post(s, fields, ch)
        expect(r.status).toBe(400)
        expect(proven(s, r, "submit", ch)).toEqual({ error: "invalid", fields: problems })
      }
      expect((await post(s, { username: "a", password: "12345678" })).status).toBe(200)
    })

    it("I2: unexpected keys that are not field names, or that hold a value, are not echoed", async () => {
      const s = await create()
      const c = makeCanary()
      for (const key of [c, HOSTILE_REASON, "Value", "__proto__", "a".repeat(40)]) {
        const ch = challenge()
        const r = await postRaw(
          s,
          `{"challenge":"${ch}","fields":{"value":{"value":${JSON.stringify(makeCanary())},"sensitive":true},${JSON.stringify(key)}:{"value":"x","sensitive":false}}}`,
        )
        expect(r.status).toBe(400)
        expect(proven(s, r, "submit", ch)).toEqual({ error: "invalid", fields: {} })
      }
    })

    it("I2: malformed bodies are refused without echoing them", async () => {
      const s = await create()
      const c = makeCanary()
      const ch = challenge()
      const v = `{"value":"${c}","sensitive":true}`
      const bodies: Array<string | Buffer> = [
        `{"challenge":"${ch}","fields":{"value":${v}`,
        `{"challenge":"${ch}","fields":{"value":${v}}}}`,
        `"${c}"`,
        `[{"challenge":"${ch}","fields":{"value":${v}}}]`,
        `{"challenge":"${ch}","fields":{"value":${v}},"extra":1}`,
        `{"challenge":"${ch}","fields":[${v}]}`,
        `{"challenge":"${ch}","fields":null}`,
        `{"challenge":"${ch}","fields":"${c}"}`,
        `{"challenge":"${ch}","value":${v}}`,
        // I10: no challenge, or a malformed one.
        `{"fields":{"value":${v}}}`,
        `{"challenge":"short","fields":{"value":${v}}}`,
        `{"challenge":null,"fields":{"value":${v}}}`,
        `{"challenge":"${ch}=","fields":{"value":${v}}}`,
        "",
        Buffer.concat([
          Buffer.from(`{"challenge":"${ch}","fields":{"value":{"value":"${c}`),
          Buffer.from([0xff, 0xfe]),
          Buffer.from(`","sensitive":true}}}`),
        ]),
        `{"challenge":"${ch}","fields":{${Array.from({ length: 40 }, (_, i) => `"f${i}":${v}`).join(",")}}}`,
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
      const big = submitBody(s, { value: c + "x".repeat(1024 * 1024) })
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
      const ch = challenge()
      const r = await post(s, { value: makeCanary() }, ch)
      expect(r.status).toBe(409)
      expect(proven(s, r, "submit", ch)).toEqual({ error: "exists" })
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
      const ch1 = challenge()
      const r1 = await post(s, { value: c }, ch1)
      await t.sink({ mode: "defect" }) // dies with the value in its message
      const ch2 = challenge()
      const r2 = await post(s, { value: c }, ch2)
      await t.sink({ mode: "ok" })
      for (const [r, ch] of [
        [r1, ch1],
        [r2, ch2],
      ] as const) {
        expect(r.status).toBe(503)
        expect(proven(s, r, "submit", ch)).toEqual({ error: "unavailable" })
      }
      expect((await post(s, { value: c })).status).toBe(200)
      expect(scanForLeaks(t.stderr())).toEqual([])
    })

    it("I2 I10: a store that may have happened is a proven 504, never `unavailable`; the user can retry", async () => {
      const s = await create()
      await t.sink({ mode: "unconfirmed" })
      const ch = challenge()
      const r = await post(s, { value: makeCanary() }, ch)
      await t.sink({ mode: "ok" })
      expect(r.status).toBe(504)
      expect(proven(s, r, "submit", ch)).toEqual({ error: "unconfirmed" })
      expect((await post(s, { value: makeCanary() })).status).toBe(200)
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
      for (const request of [
        (s: CreatedSession) => post(s, { value: makeCanary() }),
        (s: CreatedSession) => get(s),
        (s: CreatedSession) => postTo(s, "/hello", JSON.stringify({ challenge: challenge() })),
        (s: CreatedSession) => postTo(s, "/cancel", JSON.stringify({ challenge: challenge() })),
      ]) {
        const all = await Promise.all(
          [unknown, nearMiss, used, expired, cancelled].map((s) => request(s)),
        )
        const shapes = all.map(shape)
        for (const x of shapes) expect(x).toEqual(shapes[0])
        expect(shapes[0]?.status).toBe(404)
      }
      expect(await t.outcome(expired.session)).toBe("expired")
      expect((await get(live)).status).toBe(200)
    })
  })

  describe("I10: the page can authenticate the server", () => {
    it("I10: hello answers a proof bound to the page's challenge and the session's page key", async () => {
      const s = await create()
      const ch = challenge()
      const r = await postTo(s, "/hello", JSON.stringify({ challenge: ch }))
      expect(r.status).toBe(200)
      expect(proven(s, r, "hello", ch)).toEqual({ status: "ready" })
      const { proof } = r.json() as { proof: string }
      // Bound to the challenge, the purpose and the key.
      expect(verifyProof(s, "hello", challenge(), { _tag: "ready" }, proof)).toBe(false)
      expect(verifyProof(s, "submit", ch, { _tag: "stored" }, proof)).toBe(false)
      const other = await create()
      expect(other.pageKey).not.toBe(s.pageKey)
      expect(verifyProof(other, "hello", ch, { _tag: "ready" }, proof)).toBe(false)
      // Hello does not consume or change anything.
      expect(await t.pending()).toBeGreaterThan(0)
      expect((await post(s, { value: makeCanary() })).status).toBe(200)
    })

    it("I10: the page key reaches nobody but the page: not in hello, submit or cancel replies", async () => {
      const s = await create()
      const replies = [
        await postTo(s, "/hello", JSON.stringify({ challenge: challenge() })),
        await post(s, { value: "short" }),
        await postTo(s, "/cancel", JSON.stringify({ challenge: challenge() })),
      ]
      for (const r of replies) expect(r.raw.includes(s.pageKey)).toBe(false)
      expect(t.stderr().includes(s.pageKey)).toBe(false)
    })

    it("I10: hello and cancel bodies must be exactly {challenge}", async () => {
      const s = await create()
      for (const suffix of ["/hello", "/cancel"] as const) {
        for (const body of [
          "{}",
          `{"challenge":"short"}`,
          `{"challenge":"${challenge()}","x":1}`,
          `["${challenge()}"]`,
          "",
          "nope",
        ]) {
          const r = await postTo(s, suffix, body)
          expect(r.status, `${suffix} ${body}`).toBe(400)
          expect(r.json()).toEqual({ error: "invalid", fields: {} })
        }
      }
      expect(await t.pending()).toBeGreaterThan(0)
    })

    it("I1: cancel from the page ends the session with outcome cancelled, authenticated", async () => {
      const s = await create()
      const ch = challenge()
      const r = await postTo(s, "/cancel", JSON.stringify({ challenge: ch }))
      expect(r.status).toBe(200)
      expect(proven(s, r, "cancel", ch)).toEqual({ status: "cancelled" })
      expect(await t.outcome(s.session)).toBe("cancelled")
      const again = await postTo(s, "/cancel", JSON.stringify({ challenge: challenge() }))
      expect(again.status).toBe(404)
      expect(again.text).toBe('{"error":"gone"}')
      expect((await post(s, { value: makeCanary() })).status).toBe(404)
      expect((await postTo(s, "/hello", JSON.stringify({ challenge: challenge() }))).status).toBe(
        404,
      )
    })
  })

  describe("L1: a submit with a link, over HTTP", () => {
    const LINKED: SessionSpec = {
      name: "LINKED",
      fields: [{ name: "username", sensitive: false }, { name: "token" }],
      reason: HOSTILE_REASON,
      link: true,
    }
    const REF = `op://${TEST_LINK_VAULT}/${refCanary()}/token`
    const linkFields = () => ({ username: "me", token: { reference: REF } })

    it("I10, L1: a valid link submit answers 202 confirming with a valid proof, and stores nothing", async () => {
      await t.sink({ linking: true })
      const s = await create(LINKED)
      const before = (await t.stored()).calls
      const ch = challenge()
      const r = await post(s, linkFields(), ch)
      expect(r.status).toBe(202)
      expect(proven(s, r, "submit", ch)).toEqual({ status: "confirming" })
      expect(Object.keys(r.json() as object).sort()).toEqual(["proof", "status"])
      // The proof is for `confirming`, not `stored`.
      const { proof } = r.json() as { proof: string }
      expect(verifyProof(s, "submit", ch, { _tag: "stored" }, proof)).toBe(false)
      expect(r.raw.includes("op://")).toBe(false)
      expect((await t.stored()).calls).toBe(before)
      // I1: a confirming session is still pending; the approval settles it.
      expect(await t.pending()).toBeGreaterThan(0)
      expect(await t.settle(s.session, true)).toBe("stored")
      expect((await t.stored()).stored.at(-1)?.links).toEqual([{ name: "token", reference: REF }])
    })

    it("I1, I5: once confirming, the token is spent: replay, a second submit, hello, cancel and the page look like an unknown token", async () => {
      await t.sink({ linking: true })
      const s = await create(LINKED)
      expect((await post(s, linkFields())).status).toBe(202)
      const unknown = { ...s, path: `/s/${"A".repeat(43)}` }
      const shape = (r: RawResponse) => ({
        status: r.status,
        body: r.text,
        headers: r.headers
          .map(([k, v]) => `${k}: ${k === "content-security-policy" || k === "date" ? "*" : v}`)
          .sort(),
      })
      for (const request of [
        (x: CreatedSession) => post(x, linkFields()),
        (x: CreatedSession) => post(x, { username: "me", token: makeCanary() }),
        (x: CreatedSession) => get(x),
        (x: CreatedSession) => postTo(x, "/hello", JSON.stringify({ challenge: challenge() })),
        (x: CreatedSession) => postTo(x, "/cancel", JSON.stringify({ challenge: challenge() })),
      ]) {
        const [confirming, other] = await Promise.all([request(s), request(unknown)])
        expect(shape(confirming as RawResponse)).toEqual(shape(other as RawResponse))
        expect(confirming?.status).toBe(404)
      }
      // The page's cancel could not end it; the user's decline does, storing nothing.
      const before = (await t.stored()).calls
      expect(await t.settle(s.session, false)).toBe("declined")
      expect((await t.stored()).calls).toBe(before)
    })

    it("L1, L2: a link where the session does not offer one, or a bad reference, is refused; the form stays open", async () => {
      await t.sink({ linking: true })
      const plain = await create({ ...LINKED, link: false })
      const ch = challenge()
      const r = await post(plain, linkFields(), ch)
      expect(r.status).toBe(400)
      expect(proven(plain, r, "submit", ch)).toEqual({
        error: "invalid",
        fields: { token: "link_not_allowed" },
      })
      const s = await create(LINKED)
      const c = refCanary()
      for (const [reference, problem] of [
        [`op://Private/${c}/x`, "link_not_allowed"],
        [`op://${TEST_LINK_VAULT}/${c}?attribute=otp`, "invalid_reference"],
      ] as const) {
        const bad = await post(s, { username: "me", token: { reference } })
        expect(bad.status).toBe(400)
        expect(bad.json()).toMatchObject({ error: "invalid", fields: { token: problem } })
        expect(bad.raw.includes(c)).toBe(false)
      }
      // A value that looks like a reference is stored as a value (L2).
      expect((await post(s, { username: "me", token: `${REF}-as-text` })).status).toBe(200)
      expect((await t.stored()).stored.at(-1)?.links).toBeUndefined()
    })

    it("I3: a cross-origin submit carrying a link is refused before the session is looked up", async () => {
      await t.sink({ linking: true })
      const s = await create(LINKED)
      const body = submitBody(s, linkFields())
      for (const headers of [
        [["Content-Type", "application/json"]],
        [
          ["Origin", "http://evil.example"],
          ["Content-Type", "application/json"],
        ],
        [
          ["Origin", origin(s)],
          ["Content-Type", "text/plain"],
        ],
      ] as ReadonlyArray<ReadonlyArray<readonly [string, string]>>) {
        const r = await postRaw(s, body, headers)
        expect([403, 415]).toContain(r.status)
      }
      // Still open: the real page can submit, which then waits for the approval.
      expect((await post(s, linkFields())).status).toBe(202)
    })
  })

  describe("I11: the user's choice of store, over HTTP", () => {
    const withChoice = (s: CreatedSession, storage: unknown, ch = challenge()) =>
      postRaw(s, submitBody(s, { value: makeCanary() }, ch, storage))

    /** Both stores, local preselected; restored to the default (1Password only) afterwards. */
    const bothStores = async () => {
      await t.sink({ stores: ["local", "onepassword"], defaultProvider: "local", linking: true })
    }
    afterEach(async () => {
      await t.sink({ stores: ["onepassword"], linking: false })
    })

    it("I11: the page gets the session's offer; the chosen store and lifetime are stored; the reply stays {status, proof}", async () => {
      await bothStores()
      const s = await create({ ...ONE, link: true })
      expect(s.storage).toEqual({
        providers: [
          {
            id: "local",
            label: "local store",
            expiry: { defaultSeconds: 86_400, minSeconds: 60, maxSeconds: 604_800 },
            links: false,
          },
          { id: "onepassword", label: "1Password", location: "Agents", links: true },
        ],
        defaultProvider: "local",
      })
      const ch = challenge()
      const r = await withChoice(s, { provider: "local", ttlSeconds: 3600 }, ch)
      expect(r.status).toBe(200)
      expect(Object.keys(r.json() as object)).toEqual(["status", "proof"])
      expect(proven(s, r, "submit", ch)).toEqual({ status: "stored" })
      expect((await t.stored()).stored.at(-1)?.storage).toEqual({
        provider: "local",
        ttlSeconds: 3600,
      })
    })

    it("I11, I1: a refused or missing choice is a proven invalid with no field named, stores nothing, and keeps the form open", async () => {
      await bothStores()
      const s = await create()
      const before = (await t.stored()).calls
      const c = makeCanary("choice")
      for (const storage of [
        NO_STORAGE,
        null,
        {},
        { provider: "local" },
        { provider: "local", ttlSeconds: 59 },
        { provider: "local", ttlSeconds: 604_801 },
        { provider: "local", ttlSeconds: 1.5 },
        { provider: "onepassword", ttlSeconds: 3600 },
        { provider: "local", ttlSeconds: 3600, extra: c },
        { provider: c },
      ]) {
        const ch = challenge()
        const r = await withChoice(s, storage, ch)
        expect(r.status, JSON.stringify(storage)).toBe(400)
        expect(proven(s, r, "submit", ch)).toEqual({ error: "invalid", fields: {} })
        expect(r.raw.includes(c)).toBe(false)
      }
      expect((await t.stored()).calls).toBe(before)
      // Still open: the right choice stores.
      expect((await withChoice(s, { provider: "onepassword" })).status).toBe(200)
    })

    it("I6: a session pinned to the store holding the secret refuses the other store", async () => {
      await bothStores()
      const name = `PINNED_${++counter}`
      await t.sink({ existing: [name] })
      const s = await create({ ...ONE, name, overwrite: true, provider: "onepassword" }, true)
      expect(s.storage.providers.map((p) => p.id)).toEqual(["onepassword"])
      expect((await withChoice(s, { provider: "local", ttlSeconds: 3600 })).status).toBe(400)
      expect((await withChoice(s, { provider: "onepassword" })).status).toBe(200)
      expect((await t.stored()).stored.at(-1)).toMatchObject({
        name,
        overwrite: true,
        storage: { provider: "onepassword" },
      })
    })

    it("L1: a link with the local store selected is link_not_allowed; with 1Password it waits for the approval", async () => {
      await bothStores()
      const s = await create({ name: "LINKED", fields: [{ name: "token" }], link: true })
      const link = { token: { reference: `op://${TEST_LINK_VAULT}/${refCanary()}/token` } }
      const local = await postRaw(
        s,
        submitBody(s, link, challenge(), { provider: "local", ttlSeconds: 3600 }),
      )
      expect(local.status).toBe(400)
      expect(local.json()).toMatchObject({ fields: { token: "link_not_allowed" } })
      const op = await postRaw(s, submitBody(s, link, challenge(), { provider: "onepassword" }))
      expect(op.status).toBe(202)
      expect(await t.settle(s.session, false)).toBe("declined")
    })
  })

  describe("I3: platform limits", () => {
    it("I3: a request header block over 16 KiB is refused by the platform (431); 15 KiB is fine", async () => {
      const s = await create()
      const big = await send(s.port, {
        target: s.path,
        headers: [
          ["Host", host(s)],
          ["X-Pad", "a".repeat(17 * 1024)],
        ],
      })
      expect(big.status).toBe(431)
      const ok = await send(s.port, {
        target: s.path,
        headers: [
          ["Host", host(s)],
          ["X-Pad", "a".repeat(15 * 1024)],
        ],
      })
      expect(ok.status).toBe(200)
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

    it("I4: fonts only from data: (the ones the build embeds in the page's style element), no other font source", async () => {
      const s = await create()
      const page = await get(s)
      const directives = (page.header("content-security-policy") ?? "").split("; ")
      expect(directives.filter((d) => d.startsWith("font-src"))).toEqual(["font-src data:"])
      expect(directives).toContain("default-src 'none'")
      expect(directives.filter((d) => /\b(https?:|\*|'unsafe-inline')/.test(d))).toEqual([])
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

  it("I7: the server stays bound, answering gone, until the latest expiry of every URL; then stops and restarts on demand", async () => {
    expect(await t.status()).toEqual({ running: false })
    const a = await t.create({ ...ONE, ttlMs: 1500 })
    const b = await t.create({ ...LOGIN, ttlMs: 2500 })
    expect(b.port).toBe(a.port)
    expect(await t.status()).toMatchObject({ running: true, port: a.port })
    await t.cancel(a.session)
    const r = await rawRequest(b.port, {
      method: "POST",
      target: b.path,
      headers: [
        ["Host", `127.0.0.1:${b.port}`],
        ["Origin", `http://127.0.0.1:${b.port}`],
        ["Content-Type", "application/json"],
      ],
      body: submitBody(b, { username: "me", password: makeCanary() }),
    })
    expect(r.status).toBe(200)
    expect(scanForLeaks(r.raw)).toEqual([])
    expect(await t.pending()).toBe(0)
    // Nothing pending, but the URLs handed out have not expired: still bound, answering gone.
    await sleep(200)
    expect(await isListening(a.port)).toBe(true)
    const gone = await rawRequest(a.port, {
      target: a.path,
      headers: [["Host", `127.0.0.1:${a.port}`]],
    })
    expect(gone.status).toBe(404)
    expect(gone.text).not.toContain("<form")
    // After the latest expiry it stops.
    await sleep(2600)
    expect(await t.status()).toEqual({ running: false })
    expect(await isListening(a.port)).toBe(false)
    const c = await t.create({ ...ONE, ttlMs: 1000 })
    expect(await isListening(c.port)).toBe(true)
    expect(await t.outcome(c.session)).toBe("expired")
    await sleep(300)
    expect(await t.status()).toEqual({ running: false })
    expect(await isListening(c.port)).toBe(false)
  })

  it("I1: at most 8 sessions are pending; the 9th is refused with a fixed error", async () => {
    const made: Array<CreatedSession> = []
    for (let i = 0; i < 8; i++) made.push(await t.create({ ...ONE, name: `CAP_${i}` }))
    await expect(t.create({ ...ONE, name: "CAP_X" })).rejects.toThrow(/TooManyPendingIntakes/)
    for (const s of made) await t.cancel(s.session)
    const again = await t.create({ ...ONE, name: "CAP_Y" })
    await t.cancel(again.session)
  })
})
