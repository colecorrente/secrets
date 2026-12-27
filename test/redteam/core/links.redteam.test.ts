/**
 * Red team: links (L1, L3, L4, P1, P3, P5) in the 1Password provider against
 * a HOSTILE `op`, written by an independent reviewer attacking the link code
 * (not by its author). Each test writes a tiny `op` that prints what a vault
 * writer, a misconfiguration or a buggy `op` release could make it print, and
 * logs every argv.
 *
 * One test was re-expressed by the feature's author, and the link tag helper
 * follows the tag format's change (length before the hex); the test says
 * why, in a comment above it.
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
  type FieldName,
  parseSecretName,
  parseSecretRef,
  type SecretName,
  type SecretRef,
} from "../../../src/domain/names.ts"
import type { LinkReference } from "../../../src/domain/reference.ts"
import { parseLinkVaults } from "../../../src/provider/onepassword/linkVaults.ts"
import * as OnePassword from "../../../src/provider/onepassword/OnePassword.ts"
import type { SecretProvider } from "../../../src/provider/SecretProvider.ts"
import { makeCanary } from "../../support/canary.ts"
import { resolveShown } from "../../support/resolve.ts"

const tmp = realpathSync(mkdtempSync(join(tmpdir(), "secrets-redteam-links-")))
afterAll(() => rmSync(tmp, { recursive: true, force: true }))
let n = 0

/** The configured vault's 1Password ID (op IDs are 26 lowercase letters and digits). */
const AGENTS_ID = "agentsvaultid0000000000000"
const ID = "abcdefghijklmnopqrstuvwxyz"
const ID2 = "zyxwvutsrqponmlkjihgfedcba"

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

const json = (v: unknown) => `printf '%s' '${JSON.stringify(v).replaceAll("'", "'\\''")}'`
const hex = (text: string) => Buffer.from(text, "utf8").toString("hex")
/** `secrets/link/<field>/<N>x<hex>`: the hex's length, `x`, the hex (L3). */
const linkTag = (field: string, reference: string) =>
  `secrets/link/${field}/${hex(reference).length}x${hex(reference)}`

const item = (title: string, id: string, vault: { id: string; name: string }, extra = {}) => ({
  id,
  title,
  category: "SECURE_NOTE",
  vault,
  ...extra,
})

/** `op item get`: `listed` as the listing has it, whole. */
const whole = (listed: object, field: object, ...more: ReadonlyArray<object>) =>
  json({ ...listed, fields: [field, ...more] })

/** A listing per `--vault` value (`$4`). */
const byVault = (lists: Record<string, unknown>) =>
  `case "$4" in ${Object.entries(lists)
    .map(([v, items]) => `${JSON.stringify(v)}) ${json(items)} ;;`)
    .join(" ")} *) exit 1 ;; esac`

const provider = <A, E>(
  config: { vault: string; linkVaults: ReadonlyArray<string> },
  opPath: string,
  f: (p: SecretProvider["Service"]) => Effect.Effect<A, E>,
) =>
  Effect.gen(function* () {
    const p = yield* OnePassword.make({ ...config, command: opPath, timeout: 10_000 })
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
const failure = (r: Result.Result<unknown, { readonly _tag: string }>) =>
  Result.isFailure(r)
    ? r.failure._tag === "LinkFailed"
      ? (r.failure as unknown as { reason: string }).reason
      : r.failure._tag
    : "succeeded"

const writes = (calls: ReadonlyArray<ReadonlyArray<string>>) =>
  calls.filter((a) => a[0] === "item" && (a[1] === "create" || a[1] === "edit"))

// ---------------------------------------------------------------------------
// L4 P1: the configured vault under another of its names
// ---------------------------------------------------------------------------

describe("L4 P1: no link into the configured vault, whatever name reaches it", () => {
  // SECRETS_VAULT may be a vault ID (the provider matches the listing's
  // `vault.id` as well as its name). The user then lists the same vault by
  // name in SECRETS_LINK_VAULTS, e.g. copying names from the 1Password app.
  const config = { vault: AGENTS_ID, linkVaults: ["Agents"] }
  const agents = { id: AGENTS_ID, name: "Agents" }
  const SELF_REF = "op://Agents/one/token"

  // Re-expressed by the feature's author (the reviewer's version asserted a
  // refusal at start-up): the server cannot tell that a vault name and a
  // vault ID are the same vault without an `op` call, so start-up compares
  // the two settings as written (docs/security.md, L4). This asserts what
  // holds instead: the alias is refused at first use, before any write or
  // value read.
  it.live(
    "L4: SECRETS_LINK_VAULTS naming the configured vault, given by ID in SECRETS_VAULT, is refused at first use: nothing is stored or read through it",
    () =>
      Effect.gen(function* () {
        // Start-up cannot know the alias: the settings differ as written.
        expect(Result.isSuccess(parseLinkVaults("Agents", AGENTS_ID))).toBe(true)
        const target = item("one", ID2, agents)
        const op = hostileOp({
          list: byVault({
            [AGENTS_ID]: [item("SELF", ID, agents, { tags: [linkTag("token", SELF_REF)] })],
            Agents: [target],
          }),
          get: whole(target, { type: "CONCEALED", label: "token", value: makeCanary("alias") }),
        })
        const stored = yield* Effect.result(
          provider(config, op.path, (p) =>
            p.put(name("OTHER"), [], {
              overwrite: false,
              links: [{ name: "token" as FieldName, reference: SELF_REF as LinkReference }],
            }),
          ),
        )
        expect(failure(stored)).toBe("not-allowed")
        const read = yield* Effect.result(
          provider(config, op.path, (p) =>
            resolveShown(p, ref("SELF.token"), { link: SELF_REF as LinkReference }),
          ),
        )
        expect(failure(read)).toBe("not-allowed")
        expect(writes(op.calls())).toEqual([])
        expect(op.calls().filter((a) => a[1] === "get")).toEqual([])
      }),
  )

  it.live(
    "L4 P1: storing a link into the configured vault under its name is refused, even while the configured vault lists no secret",
    () =>
      Effect.gen(function* () {
        const op = hostileOp({
          list: byVault({
            // `--vault <id>`: the configured vault, empty so far.
            [AGENTS_ID]: [],
            // `--vault Agents`: the same vault, by name.
            Agents: [item("one", ID2, agents)],
          }),
        })
        const r = yield* Effect.result(
          provider(config, op.path, (p) =>
            p.put(name("SELF"), [], {
              overwrite: false,
              links: [{ name: "token" as FieldName, reference: SELF_REF as LinkReference }],
            }),
          ),
        )
        expect(failure(r)).toBe("not-allowed")
        expect(writes(op.calls())).toEqual([])
      }),
  )

  it.live(
    "L4 P1: resolving a link into the configured vault under its name is refused before any value is read",
    () =>
      Effect.gen(function* () {
        const target = item("one", ID2, agents)
        const op = hostileOp({
          list: byVault({
            [AGENTS_ID]: [item("SELF", ID, agents, { tags: [linkTag("token", SELF_REF)] })],
            Agents: [target],
          }),
          get: whole(target, { type: "CONCEALED", label: "token", value: makeCanary("self") }),
        })
        const r = yield* Effect.result(
          provider(config, op.path, (p) =>
            resolveShown(p, ref("SELF.token"), { link: SELF_REF as LinkReference }),
          ),
        )
        expect(failure(r)).toBe("not-allowed")
        expect(op.calls().filter((a) => a[1] === "get")).toEqual([])
      }),
  )
})

// ---------------------------------------------------------------------------
// L4 P5: what a reference names is what is read
// ---------------------------------------------------------------------------

describe("L4 P5 P3: a reference reads exactly the item, section and field it names", () => {
  const config = { vault: "Agents", linkVaults: ["Linked"] }
  const agents = { id: "v1", name: "Agents" }
  const linked = { id: "v2", name: "Linked" }

  it.live(
    "L4: a reference with a section never reads the same label from another section or from no section",
    () =>
      Effect.gen(function* () {
        const reference = "op://Linked/one/Prod/token"
        const v = makeCanary("staging")
        for (const section of [{ id: "s1", label: "Staging" }, undefined, { id: "prod2" }]) {
          const op = hostileOp({
            list: byVault({
              Agents: [item("TOKEN", ID, agents, { tags: [linkTag("value", reference)] })],
              Linked: [item("one", ID2, linked)],
            }),
            get: whole(
              { ...item("one", ID2, linked), sections: [{ id: "s2", label: "Prod" }] },
              {
                id: "t",
                type: "CONCEALED",
                label: "token",
                value: v,
                ...(section === undefined ? {} : { section }),
              },
            ),
          })
          const r = yield* Effect.result(
            provider(config, op.path, (p) =>
              resolveShown(p, ref("TOKEN"), { link: reference as LinkReference }),
            ),
          )
          expect(failure(r), JSON.stringify(section)).toBe("field-not-found")
        }
      }),
  )

  it.live(
    "P5 L4: without a section, the same label in two sections is ambiguous and nothing is returned",
    () =>
      Effect.gen(function* () {
        const reference = "op://Linked/one/token"
        const op = hostileOp({
          list: byVault({
            Agents: [item("TOKEN", ID, agents, { tags: [linkTag("value", reference)] })],
            Linked: [item("one", ID2, linked)],
          }),
          get: whole(
            item("one", ID2, linked),
            {
              id: "a",
              type: "CONCEALED",
              label: "token",
              value: makeCanary("a"),
              section: { id: "A" },
            },
            {
              id: "b",
              type: "CONCEALED",
              label: "token",
              value: makeCanary("b"),
              section: { id: "B" },
            },
          ),
        })
        const r = yield* Effect.result(
          provider(config, op.path, (p) =>
            resolveShown(p, ref("TOKEN"), { link: reference as LinkReference }),
          ),
        )
        expect(failure(r)).toBe("field-ambiguous")
      }),
  )

  it.live(
    "L3 P3: an item named by ID matches that ID only; its argv carries the ID after `--` and no field",
    () =>
      Effect.gen(function* () {
        const reference = `op://Linked/${ID2}/api key.v2`
        const v = makeCanary("byid")
        const op = hostileOp({
          list: byVault({
            Agents: [item("TOKEN", ID, agents, { tags: [linkTag("value", reference)] })],
            Linked: [item("other", ID2, linked), item(ID2.toUpperCase(), "a".repeat(26), linked)],
          }),
          get: whole(item("other", ID2, linked), {
            id: "k",
            type: "CONCEALED",
            label: "api key.v2",
            value: v,
          }),
        })
        const r = yield* Effect.result(
          provider(config, op.path, (p) =>
            resolveShown(p, ref("TOKEN"), { link: reference as LinkReference }),
          ),
        )
        expect(failure(r)).toBe("succeeded")
        if (Result.isSuccess(r)) expect(Redacted.value(r.success.value)).toBe(v)
        const gets = op.calls().filter((a) => a[1] === "get")
        expect(gets).toEqual([
          ["item", "get", "--vault", "Linked", "--format", "json", "--reveal", "--", ID2],
        ])
      }),
  )

  it.live(
    "L1 L3: `put` stores only a canonical reference, as the exact hex of what was approved; anything else is refused unwritten",
    () =>
      Effect.gen(function* () {
        const list = byVault({ Agents: [], Linked: [item("one", ID2, linked)] })
        for (const bad of [
          "OP://Linked/one/token",
          " op://Linked/one/token",
          "op://Linked/one/token ",
          "op://Linked//one/token",
          "op://Linked/one/token/",
          "op://Linked/one/../token",
          "op://Linked/one/%74oken",
        ]) {
          const op = hostileOp({ list })
          const r = yield* Effect.result(
            provider(config, op.path, (p) =>
              p.put(name("BAD"), [], {
                overwrite: false,
                links: [{ name: "token" as FieldName, reference: bad as LinkReference }],
              }),
            ),
          )
          expect(failure(r), bad).toBe("InvalidInput")
          expect(writes(op.calls()), bad).toEqual([])
        }
        const op = hostileOp({ list })
        const good = "op://Linked/one/token"
        yield* provider(config, op.path, (p) =>
          p.put(name("GOOD"), [], {
            overwrite: false,
            links: [{ name: "token" as FieldName, reference: good as LinkReference }],
          }),
        )
        const [create] = writes(op.calls())
        expect(create?.find((a) => a.startsWith("--tags="))).toBe(
          `--tags=${linkTag("token", good)}`,
        )
      }),
  )
})
