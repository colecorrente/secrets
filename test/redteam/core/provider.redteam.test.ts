/**
 * Red team: the 1Password provider against a HOSTILE `op` (P1, P3, P5, S5,
 * S6, S8), written by an independent reviewer attacking the code. The fake
 * `op` in test/support is cooperative; here each test writes a tiny `op` that
 * prints whatever a compromised vault, a buggy `op` release or a malicious
 * executable earlier on PATH could print.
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
import * as OnePassword from "../../../src/provider/onepassword/OnePassword.ts"
import type { SecretProvider } from "../../../src/provider/SecretProvider.ts"
import { makeCanary } from "../../support/canary.ts"
import { scanForLeaks } from "../../support/leak-scanner.ts"

const tmp = realpathSync(mkdtempSync(join(tmpdir(), "secrets-redteam-op-")))
afterAll(() => rmSync(tmp, { recursive: true, force: true }))
let n = 0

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
    "P3 P1: hostile item IDs and titles from `op item list` never reach argv; other vaults are ignored",
    () =>
      Effect.gen(function* () {
        const op = hostileOp({
          list: json([
            summary("GITHUB", "--vault=Private"),
            summary("GITHUB", "-"),
            summary("--reveal", ID),
            summary("GITHUB", ID2, "Private"),
            summary("GITHUB ", ID),
            summary("G\u{399}THUB", ID), // Greek capital iota
          ]),
        })
        const r = yield* Effect.result(withProvider(op.path, (p) => p.resolve(ref("GITHUB"))))
        expect(Result.isFailure(r) && r.failure._tag).toBe("SecretNotFound")
        for (const argv of op.calls()) {
          expect(argv.slice(0, 2)).toEqual(["item", "list"])
          expect(argv).toContain("--vault")
          expect(argv[argv.indexOf("--vault") + 1]).toBe("Agents")
        }
      }),
  )

  it.live(
    "P5: two items with one name fail closed (SecretAmbiguous) on resolve and on put, and neither is read",
    () =>
      Effect.gen(function* () {
        const op = hostileOp({ list: json([summary("DUP"), summary("DUP", ID2)]) })
        const r = yield* Effect.result(withProvider(op.path, (p) => p.resolve(ref("DUP"))))
        expect(Result.isFailure(r) && r.failure._tag).toBe("SecretAmbiguous")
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
          `printf '%s' '{"id":"x","label":"value","value":"${v}"'`,
          `printf '%s' '${v}' >&2; head -c 2000000 /dev/zero | tr '\\0' 'a' >&2; exit 1`,
          `printf '[ERROR] ${v} isn'"'"'t a field' >&2; exit 1`,
        ]) {
          const op = hostileOp({ list: json([summary("TOKEN")]), get })
          const r = yield* Effect.result(withProvider(op.path, (p) => p.resolve(ref("TOKEN"))))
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
        for (const type of ["OTP", "SSHKEY", "concealed", "string", "", "STRING "]) {
          const op = hostileOp({
            list: json([summary("TOKEN")]),
            get: json({ id: "x", type, label: "value", value: v }),
          })
          const r = yield* withProvider(op.path, (p) => p.resolve(ref("TOKEN")))
          expect(r.sensitive, type).toBe(true)
          expect(Redacted.value(r.value)).toBe(v)
        }
      }),
  )

  it.live(
    "P5: with case-variant field labels (`Password` beside `password`), resolving `password` returns exactly that field",
    () =>
      Effect.gen(function* () {
        const v = makeCanary()
        const op = hostileOp({
          list: json([summary("TOKEN", ID, "Agents", { category: "LOGIN" })]),
          get: json([
            { id: "a", type: "CONCEALED", label: "Password", value: makeCanary() },
            { id: "b", type: "CONCEALED", label: "password", value: v },
          ]),
        })
        const r = yield* withProvider(op.path, (p) => p.resolve(ref("TOKEN.password")))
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
