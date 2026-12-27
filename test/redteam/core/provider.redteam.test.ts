/**
 * Red team: the 1Password provider against a HOSTILE `op` (P1, P3, P5, S5,
 * S6, S8), written by an independent reviewer attacking the code. The fake
 * `op` in test/support is cooperative; here each test writes a tiny `op` that
 * prints whatever a compromised vault, a buggy `op` release or a malicious
 * executable earlier on PATH could print.
 *
 * The last section (links: L3, L4) was written by the author of the link
 * code, not by an independent reviewer; it still needs one.
 */
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { NodeServices } from "@effect/platform-node"
import { afterAll, describe, expect, it } from "@effect/vitest"
import { Effect, Redacted, Result } from "effect"
import {
  parseSecretName,
  parseSecretRef,
  type SecretName,
  type SecretRef,
} from "../../../src/domain/names.ts"
import type { LinkReference } from "../../../src/domain/reference.ts"
import * as OnePassword from "../../../src/provider/onepassword/OnePassword.ts"
import type { SecretProvider } from "../../../src/provider/SecretProvider.ts"
import { makeCanary } from "../../support/canary.ts"
import { scanForLeaks } from "../../support/leak-scanner.ts"
import { resolveOne, resolveShown } from "../../support/resolve.ts"

const tmp = realpathSync(mkdtempSync(join(tmpdir(), "secrets-redteam-op-")))
afterAll(() => rmSync(tmp, { recursive: true, force: true }))
let n = 0

/** C4: what the prompt showed for a field that is not a link. */
const NO_LINK = { link: null }

const ID = "abcdefghijklmnopqrstuvwxyz"
const ID2 = "zyxwvutsrqponmlkjihgfedcba"

/**
 * A hostile `op`: `list` and `get` are shell snippets whose stdout is the
 * reply. Every argv is appended to a log as one JSON line.
 */
const hostileOp = (script: { list: string; get?: string; other?: string }) => {
  const dir = join(tmp, `op${n++}`)
  mkdirSync(dir)
  const log = join(dir, "log")
  const path = join(dir, "op")
  writeFileSync(
    path,
    `#!/bin/sh
[ "$1" = --version ] && { echo 2.44.0; exit 0; }
node -e 'require("fs").appendFileSync(process.argv[1], JSON.stringify(process.argv.slice(2)) + "\\n")' ${log} "$@"
case "$1 $2" in
  "item list") ${script.list} ;;
  "item get") ${script.get ?? "exit 1"} ;;
  *) ${script.other ?? "cat > /dev/null; exit 0"} ;;
esac
`,
  )
  chmodSync(path, 0o755)
  return {
    path,
    calls: (): Array<Array<string>> => {
      try {
        return readFileSync(log, "utf8")
          .trim()
          .split("\n")
          .map((l) => JSON.parse(l))
      } catch {
        return []
      }
    },
  }
}

/** A `get` answer: `listed` as the listing has it, whole, with `fields`. */
const whole = (listed: object, ...fields: ReadonlyArray<object>) => json({ ...listed, fields })
const json = (v: unknown) => `printf '%s' '${JSON.stringify(v).replaceAll("'", "'\\''")}'`
const summary = (title: string, id = ID, vault = "Agents", extra: object = {}) => ({
  id,
  title,
  category: "API_CREDENTIAL",
  vault: { id: "v1", name: vault },
  ...extra,
})

const withProvider = <A, E>(
  opPath: string,
  f: (p: SecretProvider["Service"]) => Effect.Effect<A, E>,
) =>
  Effect.gen(function* () {
    const p = yield* OnePassword.make({ vault: "Agents", command: opPath, timeout: 10_000 })
    return yield* f(p)
  }).pipe(Effect.provide(NodeServices.layer))

const ref = (s: string): SecretRef => {
  const r = parseSecretRef(s)
  if (Result.isFailure(r)) throw new Error("bad ref")
  return r.success
}
const name = (s: string): SecretName => {
  const r = parseSecretName(s)
  if (Result.isFailure(r)) throw new Error("bad name")
  return r.success
}

// ---------------------------------------------------------------------------
// S6: provider output is capped while streaming
// ---------------------------------------------------------------------------

describe("S6: OpCli checks its output caps while the stream runs", () => {
  it.live("S6 X5: an `op` printing 400 MB to stdout is refused without buffering it all", () =>
    Effect.gen(function* () {
      const op = hostileOp({ list: "head -c 400000000 /dev/zero" })
      const before = process.memoryUsage().rss
      let peak = before
      const timer = setInterval(() => {
        peak = Math.max(peak, process.memoryUsage().rss)
      }, 5)
      const r = yield* Effect.result(withProvider(op.path, (p) => p.list))
      clearInterval(timer)
      peak = Math.max(peak, process.memoryUsage().rss)
      expect(Result.isFailure(r)).toBe(true)
      // MAX_STDOUT is 32 MiB; anything far above it means the cap is not a cap.
      expect(peak - before).toBeLessThan(128 * 1024 * 1024)
    }),
  )
})

// ---------------------------------------------------------------------------
// P1 P3 P5 S5 S6 S8: hostile `op` output
// ---------------------------------------------------------------------------

describe("P1 P3 P5 S5 S6 S8: hostile `op` output", () => {
  it.live(
    "P3 P1: hostile item IDs and titles from `op item list` never reach argv; an item of another vault refuses the listing",
    () =>
      Effect.gen(function* () {
        const op = hostileOp({
          list: json([
            summary("GITHUB", "--vault=Private"),
            summary("GITHUB", "-"),
            summary("--reveal", ID),
            summary("GITHUB ", ID),
            summary("G\u{399}THUB", ID), // Greek capital iota
          ]),
        })
        expect(yield* withProvider(op.path, (p) => p.list)).toEqual([])
        const elsewhere = hostileOp({ list: json([summary("GITHUB", ID2, "Private")]) })
        const listed = yield* Effect.result(withProvider(elsewhere.path, (p) => p.list))
        expect(Result.isFailure(listed) && listed.failure._tag).toBe("ProviderUnavailable")
        // Nor does an item another store's revision or a hostile one names.
        for (const revision of ["--vault=Private", "-", `${ID2}/../x`, "0".repeat(32)]) {
          const r = yield* Effect.result(
            withProvider(op.path, (p) => resolveOne(p, ref("GITHUB"), { link: null, revision })),
          )
          expect(Result.isFailure(r) && r.failure._tag).toMatch(/^(InvalidInput|SecretChanged)$/)
        }
        for (const argv of op.calls()) {
          expect(argv.slice(0, 2)).toEqual(["item", "list"])
          expect(argv).toContain("--vault")
          expect(argv[argv.indexOf("--vault") + 1]).toBe("Agents")
        }
      }),
  )

  it.live(
    "P5: two items with one name fail closed: marked as duplicates no run can use, refused on put, and neither is read",
    () =>
      Effect.gen(function* () {
        const op = hostileOp({ list: json([summary("DUP"), summary("DUP", ID2)]) })
        const [listed] = yield* withProvider(op.path, (p) => p.list)
        expect([listed?.duplicate, listed?.revision]).toEqual([true, undefined])
        const w = yield* Effect.result(
          withProvider(op.path, (p) =>
            p.put(
              name("DUP"),
              [{ name: "value" as never, sensitive: true, value: Redacted.make(makeCanary()) }],
              {
                overwrite: true,
              },
            ),
          ),
        )
        expect(Result.isFailure(w) && w.failure._tag).toBe("SecretAmbiguous")
        expect(op.calls().every((a) => a[1] === "list")).toBe(true)
      }),
  )

  it.live(
    "S6: wrong-shape, malformed and huge-stderr replies quoting values produce fixed errors",
    () =>
      Effect.gen(function* () {
        const v = makeCanary()
        for (const get of [
          json({ id: 1, type: "CONCEALED", label: "value", value: v }),
          json({ ...summary("TOKEN"), fields: { value: v } }),
          whole({ ...summary("TOKEN"), version: v }, { label: "value", value: v }),
          whole(summary("TOKEN"), { label: "value", value: [v] }),
          `printf '%s' '{"id":"x","label":"value","value":"${v}"'`,
          `printf '%s' '${v}' >&2; head -c 2000000 /dev/zero | tr '\\0' 'a' >&2; exit 1`,
          `printf '[ERROR] ${v} isn'"'"'t an item' >&2; exit 1`,
        ]) {
          const op = hostileOp({ list: json([summary("TOKEN")]), get })
          const r = yield* Effect.result(
            withProvider(op.path, (p) => resolveShown(p, ref("TOKEN"), NO_LINK)),
          )
          expect(Result.isFailure(r)).toBe(true)
          if (Result.isFailure(r)) {
            const e = r.failure as unknown as Record<string, unknown>
            const text = `${String(e.message)} ${JSON.stringify(e)}`
            expect(scanForLeaks(text, [v])).toEqual([])
          }
        }
      }),
  )

  it.live(
    "S5: a field `op` returns with an exotic or missing-looking type is treated as sensitive",
    () =>
      Effect.gen(function* () {
        const v = makeCanary()
        const objects = [["STRING"], { toString: 1, valueOf: 1 }]
        const texts = ["OTP", "SSHKEY", "concealed", "string", "", "STRING "]
        for (const type of [...texts, 7, null, ...objects]) {
          const op = hostileOp({
            list: json([summary("TOKEN")]),
            get: whole(summary("TOKEN"), { id: "x", type, label: "value", value: v }),
          })
          const r = yield* withProvider(op.path, (p) => resolveShown(p, ref("TOKEN"), NO_LINK))
          expect(r.sensitive, JSON.stringify(type)).toBe(true)
          expect(Redacted.value(r.value)).toBe(v)
        }
      }),
  )

  it.live(
    "P5: with case-variant field labels (`Password` beside `password`), resolving `password` returns exactly that field",
    () =>
      Effect.gen(function* () {
        const v = makeCanary()
        const item = summary("TOKEN", ID, "Agents", { category: "LOGIN" })
        const op = hostileOp({
          list: json([item]),
          get: whole(
            item,
            { id: "a", type: "CONCEALED", label: "Password", value: makeCanary() },
            { id: "b", type: "CONCEALED", label: "password", value: v },
          ),
        })
        const r = yield* withProvider(op.path, (p) =>
          resolveShown(p, ref("TOKEN.password"), NO_LINK),
        )
        expect(Redacted.value(r.value)).toBe(v)
      }),
  )

  it.live(
    "S8: list and exists make only `item list` calls, even when `op` returns fields in the listing",
    () =>
      Effect.gen(function* () {
        const v = makeCanary()
        const op = hostileOp({
          list: json([
            summary("TOKEN", ID, "Agents", { fields: [{ id: "credential", value: v }] }),
          ]),
        })
        const listed = yield* withProvider(op.path, (p) => p.list)
        yield* withProvider(op.path, (p) => p.exists(name("TOKEN")))
        expect(scanForLeaks(JSON.stringify(listed), [v])).toEqual([])
        expect(op.calls().every((a) => a[0] === "item" && a[1] === "list")).toBe(true)
      }),
  )
})

// ---------------------------------------------------------------------------
// L3 L4 P3 P5 S5 S6: links against a hostile `op`
// ---------------------------------------------------------------------------

describe("L3 L4 P3 P5 S5 S6: links against a hostile `op`", () => {
  const hex = (text: string) => Buffer.from(text, "utf8").toString("hex")
  /** `secrets/link/<field>/<N>x<hex>`: the hex's length, `x`, the hex. */
  const payload = (h: string) => `${h.length}x${h}`
  const linkTag = (field: string, reference: string) =>
    `secrets/link/${field}/${payload(hex(reference))}`
  const GOOD = "op://Linked/one/token"
  const expectGood = { link: GOOD as LinkReference }
  /** A listing per vault: `$4` is the value of `--vault`. */
  const byVault = (agents: unknown, linked: unknown) =>
    `case "$4" in Agents) ${json(agents)} ;; Linked) ${json(linked)} ;; *) exit 1 ;; esac`
  const linkedSummary = (title: string, id = ID2, extra: object = {}) =>
    summary(title, id, "Linked", { vault: { id: "v2", name: "Linked" }, ...extra })
  const withLinks = <A, E>(
    opPath: string,
    f: (p: SecretProvider["Service"]) => Effect.Effect<A, E>,
  ) =>
    Effect.gen(function* () {
      const p = yield* OnePassword.make({
        vault: "Agents",
        command: opPath,
        timeout: 10_000,
        linkVaults: ["Linked"],
      })
      return yield* f(p)
    }).pipe(Effect.provide(NodeServices.layer))
  const failure = (r: Result.Result<unknown, { readonly _tag: string }>) =>
    Result.isFailure(r)
      ? r.failure._tag === "LinkFailed"
        ? (r.failure as unknown as { reason: string }).reason
        : r.failure._tag
      : "succeeded"

  it.live(
    "L3: hostile link tags (huge, control characters, non-canonical, other vaults) are listed invalid and never followed",
    () =>
      Effect.gen(function* () {
        const tags = [
          `secrets/link/huge/${payload("61".repeat(50_000))}`,
          linkTag("nul", "op://Linked/one/tok\u0000en"),
          linkTag("bidi", "op://Linked/one/\u202Etoken"),
          linkTag("lower", "op://linked/one/token"),
          linkTag("private", "op://Private/one/token"),
          linkTag("self", "op://Agents/one/token"),
          linkTag("flag", "op://Linked/one/--reveal"),
          linkTag("otp", "op://Linked/one/token?attribute=otp"),
          `secrets/link/upper/${payload(hex(GOOD).toUpperCase())}`,
          `secrets/link/sep/${payload(hex(GOOD))},secrets/link/sep/2x00`,
        ]
        const op = hostileOp({
          list: byVault([summary("TOKEN", ID, "Agents", { tags })], [linkedSummary("one")]),
          get: json({ id: "x", type: "CONCEALED", label: "token", value: makeCanary() }),
        })
        const listed = yield* withLinks(op.path, (p) => p.list)
        const fields = listed[0]?.fields ?? []
        expect(fields.map((f) => f.name)).toEqual([
          "bidi",
          "flag",
          "huge",
          "lower",
          "nul",
          "otp",
          "private",
          "self",
          "sep",
          "upper",
        ])
        for (const f of fields) expect([f.name, f.link]).toEqual([f.name, { invalid: true }])
        for (const f of fields) {
          const r = yield* Effect.result(
            withLinks(op.path, (p) => resolveShown(p, ref(`TOKEN.${f.name}`), expectGood)),
          )
          expect(["invalid", "not-allowed"]).toContain(failure(r))
        }
        expect(op.calls().every((a) => a[1] === "list" && a[3] === "Agents")).toBe(true)
      }),
  )

  it.live(
    "P3 L4: a hostile link-vault listing cannot put a flag, another vault's item or the configured vault in argv",
    () =>
      Effect.gen(function* () {
        const agents = [summary("TOKEN", ID, "Agents", { tags: [linkTag("value", GOOD)] })]
        for (const [linked, expected] of [
          [[linkedSummary("one", "--vault=Private"), linkedSummary("one", "-")], "item-not-found"],
          [
            [summary("one", ID2, "Private", { vault: { id: "v3", name: "Private" } })],
            "ProviderUnavailable",
          ],
          [
            [linkedSummary("one "), linkedSummary("One"), linkedSummary("on\u0435")],
            "item-not-found",
          ],
          [[linkedSummary("one"), linkedSummary("one", "a".repeat(26))], "item-ambiguous"],
          // The configured vault answering under the link vault's name.
          [[summary("one", ID2, "Linked", { vault: { id: "v1", name: "Linked" } })], "not-allowed"],
          [[linkedSummary("one", ID2, { tags: [linkTag("x", GOOD)] })], "chain"],
        ] as const) {
          const op = hostileOp({
            list: byVault(agents, linked),
            get: json({ id: "x", type: "CONCEALED", label: "token", value: makeCanary() }),
          })
          const r = yield* Effect.result(
            withLinks(op.path, (p) => resolveShown(p, ref("TOKEN"), expectGood)),
          )
          expect(failure(r)).toBe(expected)
          for (const argv of op.calls()) {
            expect(argv[1]).toBe("list")
            expect(["Agents", "Linked"]).toContain(argv[3])
          }
        }
      }),
  )

  it.live(
    "S5 P5 L4: whatever a hostile `op item get` reports, a linked field is sensitive, and OTP, several or relabelled fields are refused",
    () =>
      Effect.gen(function* () {
        const v = makeCanary("linked")
        const agents = [summary("TOKEN", ID, "Agents", { tags: [linkTag("value", GOOD)] })]
        const one = linkedSummary("one")
        const field = (extra: object) => ({
          id: "x",
          type: "STRING",
          label: "token",
          value: v,
          ...extra,
        })
        for (const [get, expected] of [
          [whole(one, field({})), "succeeded"],
          [whole(one, field({ type: "EMAIL" })), "succeeded"],
          [whole(one, field({ type: "OTP" })), "unsupported-field"],
          [whole(one, field({}), field({ id: "y" })), "field-ambiguous"],
          [whole(one, field({ label: "Token" })), "field-not-found"],
          [whole(one, field({ value: "" })), "field-not-found"],
          [whole({ ...one, tags: [linkTag("x", GOOD)] }, field({})), "SecretChanged"],
          [whole(linkedSummary("one", ID), field({})), "SecretChanged"],
          [`printf '[ERROR] ${v} isn'"'"'t a vault in this account' >&2; exit 1`, "unreachable"],
        ] as const) {
          const op = hostileOp({ list: byVault(agents, [one]), get })
          const r = yield* Effect.result(
            withLinks(op.path, (p) => resolveShown(p, ref("TOKEN"), expectGood)),
          )
          expect(failure(r), get).toBe(expected)
          if (Result.isSuccess(r)) {
            expect(r.success.sensitive).toBe(true)
            expect(Redacted.value(r.success.value)).toBe(v)
          } else {
            const text = `${String(r.failure.message)} ${JSON.stringify(r.failure)}`
            expect(scanForLeaks(text, [v])).toEqual([])
            expect(text).not.toContain("op://")
          }
          expect(op.calls().filter((a) => a[1] === "get").length).toBeLessThanOrEqual(1)
        }
      }),
  )

  it.live("S6 L4: a failing link-vault listing that quotes a value surfaces fixed text only", () =>
    Effect.gen(function* () {
      const v = makeCanary("stderr")
      const op = hostileOp({
        list: `if [ "$4" = Agents ]; then ${json([summary("TOKEN", ID, "Agents", { tags: [linkTag("value", GOOD)] })])}; else printf '%s' '${v}' >&2; exit 1; fi`,
      })
      const r = yield* Effect.result(
        withLinks(op.path, (p) => resolveShown(p, ref("TOKEN"), expectGood)),
      )
      expect(failure(r)).toBe("unreachable")
      if (Result.isFailure(r)) {
        expect(scanForLeaks(`${r.failure.message} ${JSON.stringify(r.failure)}`, [v])).toEqual([])
      }
    }),
  )
})
