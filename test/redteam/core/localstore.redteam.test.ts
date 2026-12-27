/**
 * Red team: the local store (T1-T8, S6, S8, C2, C4, P1, P5) in-process,
 * against a real directory, planted and hostile files, and a file-system
 * seam that injects faults and records every byte read. Written by an
 * independent reviewer attacking the code; since then the code's author has
 * turned the tests that expected a failure (`it.fails`) into plain tests as
 * the code was fixed, rewriting some assertions to match (`git log` of this
 * file). The entry files are written by this suite's own encoder
 * (`support-localstore.ts`), not by `src/provider/local/format.ts`.
 *
 * The attacker here is whatever can write the store's directory or the
 * store's inputs: a forged name, a lifetime, a planted file. Same-user
 * processes are out of scope for confidentiality (docs/security.md), but the
 * store's own promises (what it reads, what it shows, what it refuses) must
 * hold whatever the files say.
 */
import { execFileSync } from "node:child_process"
import {
  chmodSync,
  existsSync,
  linkSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  statSync,
  symlinkSync,
  truncateSync,
  writeFileSync,
} from "node:fs"
import { join } from "node:path"
import { Effect, Redacted, Result } from "effect"
import { afterEach, describe, expect, it } from "vitest"
import { ProviderUnavailable } from "../../../src/domain/errors.ts"
import type { SecretName } from "../../../src/domain/names.ts"
import { LOCAL_EXPIRY_POLICY } from "../../../src/domain/storage.ts"
import * as InMemory from "../../../src/provider/InMemory.ts"
import * as Registry from "../../../src/provider/Registry.ts"
import type { SecretProviderService } from "../../../src/provider/SecretProvider.ts"
import { makeCanary } from "../../support/canary.ts"
import { scanForLeaks } from "../../support/leak-scanner.ts"
import { resolveOne } from "../../support/resolve.ts"
import {
  at,
  bodyText,
  cleanupParents,
  DAY,
  errno,
  errorTexts,
  field,
  fileOf,
  freshParent,
  goodEntry,
  HOUR,
  headerText,
  MIN,
  must,
  newRev,
  openStore,
  plant,
  rawEntry,
  recordingIo,
  ref,
  resolveValue,
  storeDirOf,
  tagOf,
  UID,
} from "./support-localstore.ts"

const isUnix = UID >= 0
afterEach(cleanupParents)

const N = (s: string) => s as SecretName

/** A store directory created by the store itself, and the store. */
const fresh = async (io?: Parameters<typeof openStore>[1], maxEntries?: number) => {
  const parent = freshParent()
  const dir = storeDirOf(parent)
  const store = await must(openStore(dir, io, maxEntries))
  return { parent, dir, store }
}

const noLeak = (where: string, text: string) =>
  expect(scanForLeaks(text).map((f) => `${where}: ${f.form}`)).toEqual([])

describe.runIf(isUnix)("T1: the store directory", () => {
  it("T1: a store directory that is a symbolic link to a private directory is refused; nothing behind it is read or written", async () => {
    const parent = freshParent()
    const target = join(parent, "elsewhere")
    mkdirSync(target, { mode: 0o700 })
    const value = makeCanary()
    plant(target, "NPM", goodEntry("NPM", { value }).bytes)
    symlinkSync(target, storeDirOf(parent))
    const rec = recordingIo()
    const opened = await at(openStore(storeDirOf(parent), rec.io))
    expect(tagOf(opened)).toBe("ProviderUnavailable")
    expect(rec.reads).toEqual([])
    expect(readdirSync(target)).toEqual([fileOf("NPM")])
    noLeak("error", errorTexts(opened))
  })

  it("T1: a loose store directory is refused at every call, never repaired, and the refusal names no path", async () => {
    for (const mode of [0o750, 0o701, 0o702, 0o710, 0o1700 | 0o004]) {
      const { dir, store } = await fresh()
      const value = makeCanary()
      await must(
        store.put(N("NPM"), [field("value", value)], { overwrite: false, ttlSeconds: 3600 }),
      )
      chmodSync(dir, mode)
      const calls = [
        store.list,
        store.exists(N("NPM")),
        resolveOne(store, ref("NPM"), { link: null, revision: null }),
        store.put(N("OTHER"), [field("value", makeCanary())], {
          overwrite: false,
          ttlSeconds: 3600,
        }),
        store.remove?.(N("NPM")) ?? Effect.void,
        store.sweep ?? Effect.void,
      ]
      for (const call of calls) {
        const r = await at(call as Effect.Effect<unknown, unknown>)
        expect(Result.isFailure(r), `mode ${mode.toString(8)}`).toBe(true)
        expect(errorTexts(r)).not.toContain(dir)
        noLeak("error", errorTexts(r))
      }
      expect(statSync(dir).mode & 0o7777).toBe(mode)
      chmodSync(dir, 0o700)
      expect(await resolveValue(store, "NPM")).toBe(value)
      expect(readdirSync(dir)).toEqual([fileOf("NPM")])
    }
  })

  it("T1: a directory owned by someone else, or replaced between lstat and fstat, is refused (simulated at the seam)", async () => {
    const parent = freshParent()
    const dir = storeDirOf(parent)
    mkdirSync(dir, { mode: 0o700 })
    const value = makeCanary()
    plant(dir, "NPM", goodEntry("NPM", { value }).bytes)
    const foreign = recordingIo({
      lstat: (p, s) => (p === dir ? Object.assign(Object.create(s), { uid: s.uid + 1 }) : s),
    })
    expect(tagOf(await at(openStore(dir, foreign.io)))).toBe("ProviderUnavailable")
    const swapped = recordingIo({
      fstat: (p, s) => (p === dir ? Object.assign(Object.create(s), { ino: s.ino + 1 }) : s),
    })
    expect(tagOf(await at(openStore(dir, swapped.io)))).toBe("ProviderUnavailable")
    // Swapped only after start-up: every call is refused, nothing past the directory is read.
    let swap = false
    const late = recordingIo({
      fstat: (p, s) =>
        swap && p === dir ? Object.assign(Object.create(s), { ino: s.ino + 1 }) : s,
    })
    const store = await must(openStore(dir, late.io))
    swap = true
    late.reads.length = 0
    expect(tagOf(await at(store.list))).toBe("ProviderUnavailable")
    expect(tagOf(await at(resolveOne(store, ref("NPM"), { link: null, revision: null })))).toBe(
      "ProviderUnavailable",
    )
    expect(late.reads).toEqual([])
  })

  it("T1: a missing store directory is never created inside a loose parent", async () => {
    const parent = freshParent()
    chmodSync(parent, 0o755)
    const r = await at(openStore(storeDirOf(parent)))
    expect(tagOf(r)).toBe("ProviderUnavailable")
    expect(existsSync(storeDirOf(parent))).toBe(false)
    expect(statSync(parent).mode & 0o777).toBe(0o755)
  })
})

describe.runIf(isUnix)("T2: entry files are checked before they are read", () => {
  it("T2 S8: a symbolic-link entry is unusable, refused at run, and its target is never read", async () => {
    const { parent, dir, store } = await fresh()
    const value = makeCanary()
    // A perfectly valid entry for NPM, outside the store, linked in.
    const outside = join(parent, "outside.secret")
    writeFileSync(outside, goodEntry("NPM", { value }).bytes, { mode: 0o600 })
    symlinkSync(outside, join(dir, fileOf("NPM")))
    const rec = recordingIo()
    const s = await must(openStore(dir, rec.io))
    const listed = await must(s.list)
    expect(listed.map((m) => [m.name, m.unusable, m.fields.length])).toEqual([["NPM", true, 0]])
    const r = await at(resolveOne(s, ref("NPM"), { link: null, revision: null }))
    expect(tagOf(r)).toBe("SecretUnusable")
    expect(rec.reads.filter((x) => x.path.endsWith(fileOf("NPM")))).toEqual([])
    for (const x of rec.reads) noLeak(`read of ${x.path}`, x.data.toString("latin1"))
    expect(store).toBeDefined()
  })

  it("T2: a FIFO named like an entry neither hangs nor is read; it lists unusable at once", async () => {
    const { dir } = await fresh()
    execFileSync("mkfifo", ["-m", "600", join(dir, fileOf("PIPE"))])
    const rec = recordingIo()
    const s = await must(openStore(dir, rec.io))
    const started = Date.now()
    const listed = await must(s.list)
    expect(listed.map((m) => [m.name, m.unusable])).toEqual([["PIPE", true]])
    expect(tagOf(await at(resolveOne(s, ref("PIPE"), { link: null, revision: null })))).toBe(
      "SecretUnusable",
    )
    expect(await must(s.sweep ?? Effect.void)).toBeUndefined()
    expect(Date.now() - started).toBeLessThan(5_000)
    expect(rec.reads).toEqual([])
  })

  it("T2: a hard-linked entry (both names), a directory, and a link to a device are unusable and never read", async () => {
    const { dir } = await fresh()
    const value = makeCanary()
    const a = plant(dir, "AAA", goodEntry("AAA", { value }).bytes)
    linkSync(a, join(dir, ".hardlink-elsewhere"))
    mkdirSync(join(dir, fileOf("ADIR")), { mode: 0o700 })
    symlinkSync("/dev/zero", join(dir, fileOf("ZERO")))
    const rec = recordingIo()
    const s = await must(openStore(dir, rec.io))
    const listed = await must(s.list)
    expect(listed.map((m) => [m.name, m.unusable])).toEqual([
      ["AAA", true],
      ["ADIR", true],
      ["ZERO", true],
    ])
    for (const name of ["AAA", "ADIR", "ZERO"]) {
      expect(tagOf(await at(resolveOne(s, ref(name), { link: null, revision: null })))).toBe(
        "SecretUnusable",
      )
    }
    expect(rec.reads).toEqual([])
  })

  it("T2: an entry with loose or odd permissions is unusable and its mode is never changed", async () => {
    for (const mode of [0o640, 0o604, 0o400, 0o700, 0o4600, 0o2600, 0o1600]) {
      const { dir } = await fresh()
      const value = makeCanary()
      const path = plant(dir, "NPM", goodEntry("NPM", { value }).bytes, mode)
      const rec = recordingIo()
      const s = await must(openStore(dir, rec.io))
      expect((await must(s.list)).map((m) => m.unusable)).toEqual([true])
      expect(tagOf(await at(resolveOne(s, ref("NPM"), { link: null, revision: null })))).toBe(
        "SecretUnusable",
      )
      await must(s.sweep ?? Effect.void)
      expect(statSync(path).mode & 0o7777, mode.toString(8)).toBe(mode)
      expect(rec.reads).toEqual([])
    }
  })

  it("T2 T8: removing a symbolic-link entry removes the link, never what it points to", async () => {
    const { parent, dir, store } = await fresh()
    const victim = join(parent, "victim")
    writeFileSync(victim, "keep me", { mode: 0o600 })
    symlinkSync(victim, join(dir, fileOf("NPM")))
    await must(store.remove?.(N("NPM")) ?? Effect.void)
    expect(existsSync(join(dir, fileOf("NPM")))).toBe(false)
    expect(readFileSync(victim, "utf8")).toBe("keep me")
  })
})

describe.runIf(isUnix)("S8 C2: only resolve reads a values section", () => {
  it("S8: list, exists, put, remove and sweep never read a byte of any entry's values section", async () => {
    const { dir } = await fresh()
    const value = makeCanary()
    const entry = goodEntry("NPM", { value, extra: makeCanary() })
    plant(dir, "NPM", entry.bytes)
    plant(
      dir,
      "OLD",
      goodEntry("OLD", { value: makeCanary() }, { createdAt: Date.now() - 2 * HOUR }).bytes,
    )
    plant(dir, "GONE", goodEntry("GONE", { value: makeCanary() }).bytes)
    const valuesStart = 25 + Buffer.byteLength(headerText(entry.header), "latin1")
    const rec = recordingIo()
    const s = await must(openStore(dir, rec.io))
    await must(s.list)
    await must(s.exists(N("NPM")))
    await must(
      s.put(N("NEW"), [field("value", makeCanary())], { overwrite: false, ttlSeconds: 60 }),
    )
    await must(s.remove?.(N("GONE")) ?? Effect.void)
    await must(s.sweep ?? Effect.void)
    // An overwrite of another entry, and a refused put of this one.
    await must(s.put(N("NEW"), [field("value", makeCanary())], { overwrite: true, ttlSeconds: 60 }))
    expect(
      tagOf(
        await at(
          s.put(N("NPM"), [field("value", makeCanary())], { overwrite: false, ttlSeconds: 60 }),
        ),
      ),
    ).toBe("SecretAlreadyExists")
    const onNpm = rec.reads.filter((x) => x.path.endsWith(fileOf("NPM")))
    expect(onNpm.length).toBeGreaterThan(0)
    for (const x of onNpm) expect(x.position + x.bytes).toBeLessThanOrEqual(valuesStart)
    for (const x of rec.reads) noLeak(`read of ${x.path}`, x.data.toString("latin1"))
    // The control: resolve does read it, and returns only the bound field.
    rec.reads.length = 0
    expect(await resolveValue(s, "NPM")).toBe(value)
    expect(rec.reads.some((x) => x.data.toString("latin1").includes(value))).toBe(true)
  })
})

describe.runIf(isUnix)("T5 T7: hostile entry contents", () => {
  const variants = (canary: string, rev: string, now: number) => {
    const h = {
      name: "NPM",
      rev,
      createdAt: now,
      expiresAt: now + HOUR,
      fields: [{ name: "value", sensitive: true }],
    }
    const head = headerText(h)
    const body = bodyText(rev, { value: canary })
    const other = goodEntry("OTHER", { value: canary })
    return {
      "another secret's entry under this name": other.bytes,
      "a body spliced from another revision": rawEntry(head, bodyText(newRev(), { value: canary })),
      "a duplicate key in the header": rawEntry(
        head.replace('"v":1,', `"v":1,"name":"NPM",`),
        body,
      ),
      "a duplicate value key in the body": rawEntry(
        head,
        `{"rev":"${rev}","values":{"value":"decoy-decoy-decoy","value":"${canary}"}}`,
      ),
      "a duplicate rev key in the body": rawEntry(
        head,
        `{"rev":"${newRev()}","rev":"${rev}","values":{"value":"${canary}"}}`,
      ),
      "an extra header key carrying text": rawEntry(
        head.replace("}]}", `}],"note":"${canary}"}`),
        body,
      ),
      "an extra body key": rawEntry(head, `{"rev":"${rev}","values":{"value":"${canary}"},"x":1}`),
      "an extra field in the body": rawEntry(head, bodyText(rev, { value: canary, more: canary })),
      "a missing field in the body": rawEntry(
        headerText({ ...h, fields: [...h.fields, { name: "zzz", sensitive: true }] }),
        body,
      ),
      "whitespace in the header": rawEntry(head.replace('"v":1', '"v": 1'), body),
      "whitespace in the body": rawEntry(head, body.replace('"values":', '"values": ')),
      "an empty value": rawEntry(head, bodyText(rev, { value: "" })),
      "a non-string value": rawEntry(head, `{"rev":"${rev}","values":{"value":12345678901}}`),
      "unsorted header fields": rawEntry(
        headerText({
          ...h,
          fields: [
            { name: "value", sensitive: true },
            { name: "alpha", sensitive: true },
          ],
        }),
        bodyText(rev, { alpha: canary, value: canary }),
      ),
      "a field name that is not a field name": rawEntry(
        headerText({ ...h, fields: [{ name: "Value", sensitive: true }] }),
        bodyText(rev, { Value: canary }),
      ),
      "version 2": rawEntry(head.replace('"v":1', '"v":2'), body),
      "an upper-case revision": rawEntry(
        head.replace(rev, rev.toUpperCase()),
        body.replace(rev, rev.toUpperCase()),
      ),
      "a sensitivity that is a string": rawEntry(head.replace("true", '"true"'), body),
      "a non-ASCII byte in the header": rawEntry(
        Buffer.concat([
          Buffer.from(head.slice(0, -2), "latin1"),
          Buffer.from([0xe9]),
          Buffer.from("]}"),
        ]),
        body,
      ),
      "invalid UTF-8 in the body": rawEntry(
        head,
        Buffer.concat([
          Buffer.from(body.slice(0, -3), "utf8"),
          Buffer.from([0xc3, 0x28]),
          Buffer.from('"}}'),
        ]),
      ),
      "a byte-order mark before the body": rawEntry(head, `${String.fromCodePoint(0xfeff)}${body}`),
      "no final newline": rawEntry(head, body, { tail: "" }),
      "garbage after the final newline": rawEntry(head, body, { tail: `\n${canary}` }),
      "an upper-case header length": rawEntry(head, body, {
        hlen: head.length.toString(16).toUpperCase().padStart(8, "0"),
      }),
      "a header length of zero": rawEntry(head, body, { hlen: "00000000" }),
      "a header length past 16 KiB": rawEntry(head, body, { hlen: "00004001" }),
      "a header length of 4 GiB": rawEntry(head, body, { hlen: "ffffffff" }),
      "a header length one short": rawEntry(head, body, {
        hlen: (head.length - 1).toString(16).padStart(8, "0"),
      }),
      "a header length one long": rawEntry(head, body, {
        hlen: (head.length + 1).toString(16).padStart(8, "0"),
      }),
      "a truncated file": rawEntry(head, body).subarray(0, 25 + head.length - 3),
      "only the magic": Buffer.from("SECRETS-STORE-1\n"),
      "an empty file": Buffer.alloc(0),
      "a JSON body without the format": Buffer.from(`${body}\n`),
    } as const
  }

  it("T7 T5 S8: no hostile variant yields a value, and nothing about its contents reaches a listing or an error", async () => {
    const now = Date.now()
    for (const [label, makeBytes] of Object.entries(variants(makeCanary(), newRev(), now))) {
      const { dir } = await fresh()
      plant(dir, "NPM", makeBytes)
      const s = await must(openStore(dir))
      const listed = await at(s.list, now)
      expect(Result.isSuccess(listed), label).toBe(true)
      const entries = Result.isSuccess(listed) ? listed.success : []
      noLeak(`${label}: list`, JSON.stringify(entries))
      const m = entries.find((e) => e.name === "NPM")
      const r = await at(
        resolveOne(s, ref("NPM"), { link: null, revision: m?.revision ?? null }),
        now,
      )
      expect(Result.isFailure(r), `${label}: resolved a value`).toBe(true)
      expect(
        ["SecretUnusable", "SecretChanged", "SecretNotFound", "FieldNotFound"],
        label,
      ).toContain(tagOf(r))
      noLeak(`${label}: error`, errorTexts(r))
    }
  })

  it("T7: an entry copied whole under another secret's name is never used for that secret", async () => {
    const { dir } = await fresh()
    const deploy = makeCanary()
    plant(dir, "DEPLOY", goodEntry("DEPLOY", { value: deploy }).bytes)
    // The attacker copies DEPLOY's file to NPM's name, hoping a run binding NPM gets it.
    plant(dir, "NPM", readFileSync(join(dir, fileOf("DEPLOY"))))
    const s = await must(openStore(dir))
    const listed = await must(s.list)
    expect(listed.map((m) => [m.name, m.unusable === true])).toEqual([
      ["DEPLOY", false],
      ["NPM", true],
    ])
    const deployRev = listed.find((m) => m.name === "DEPLOY")?.revision ?? null
    expect(tagOf(await at(resolveOne(s, ref("NPM"), { link: null, revision: deployRev })))).toBe(
      "SecretUnusable",
    )
  })
})

describe.runIf(isUnix)("T4: every entry expires", () => {
  const withTimes = (createdAt: string, expiresAt: string) => {
    const rev = newRev()
    return rawEntry(
      `{"v":1,"name":"NPM","rev":"${rev}","createdAt":${createdAt},"expiresAt":${expiresAt},"fields":[{"name":"value","sensitive":true}]}`,
      bodyText(rev, { value: makeCanary() }),
    )
  }

  it("T4: a lifetime outside 60 s..7 days, a creation time in the future, and timestamps that are not safe whole numbers make the entry unusable", async () => {
    const now = Date.now()
    const t = (n: number) => String(n)
    const cases: Record<string, [string, string]> = {
      "59.999 s": [t(now), t(now + 59_999)],
      "7 days and 1 ms": [t(now - MIN), t(now - MIN + 7 * DAY + 1)],
      negative: [t(now), t(now - 1)],
      zero: [t(now), t(now)],
      "created 5 min 1 s ahead": [t(now + 5 * MIN + 1000), t(now + 5 * MIN + 1000 + HOUR)],
      fractional: [`${now}.5`, `${now + HOUR}.5`],
      exponent: ["1.7e12", "1.7000036e12"],
      "negative created": ["-1", t(HOUR)],
      "unsafe integer": ["9007199254740993", "9007199254740993"],
      overflowing: ["1e400", "1e400"],
      string: [`"${now}"`, `"${now + HOUR}"`],
      null: ["null", t(now + HOUR)],
    }
    for (const [label, [c, e]] of Object.entries(cases)) {
      const { dir } = await fresh()
      plant(dir, "NPM", withTimes(c, e))
      const s = await must(openStore(dir))
      const listed = await must(s.list, now)
      expect(
        listed.map((m) => [m.name, m.unusable === true]),
        label,
      ).toEqual([["NPM", true]])
      expect(
        tagOf(await at(resolveOne(s, ref("NPM"), { link: null, revision: null }), now)),
        label,
      ).toBe("SecretUnusable")
    }
  })

  it("T4: a clock set back revives an expired entry only until the entry is seen once, and never more than 5 minutes before its creation", async () => {
    const { dir, store } = await fresh()
    const created = Date.now()
    const value = makeCanary()
    plant(dir, "NPM", goodEntry("NPM", { value }, { createdAt: created, lifeMs: MIN }).bytes)
    // Documented (What this does not protect): back within the lifetime, before it is seen, it is live.
    expect(await resolveValue(store, "NPM", created + 30_000)).toBe(value)
    // Further back than 5 minutes before its creation: unusable, not live.
    const early = await must(store.list, created - 6 * MIN)
    expect(early.map((m) => m.unusable === true)).toEqual([true])
    // Seen after expiry: deleted, so no later clock brings it back.
    expect(await must(store.list, created + 2 * MIN)).toEqual([])
    expect(existsSync(join(dir, fileOf("NPM")))).toBe(false)
    expect(await must(store.list, created + 30_000)).toEqual([])
    expect(
      tagOf(
        await at(resolveOne(store, ref("NPM"), { link: null, revision: null }), created + 30_000),
      ),
    ).toBe("SecretNotFound")
  })

  it("T4: a lifetime cannot be extended without retyping: put without overwrite is refused and leaves the entry byte for byte", async () => {
    const { dir, store } = await fresh()
    await must(
      store.put(N("NPM"), [field("value", makeCanary())], { overwrite: false, ttlSeconds: 60 }),
    )
    const before = readFileSync(join(dir, fileOf("NPM")))
    for (const name of ["NPM", "npm", "Npm"]) {
      const r = await at(
        store.put(N(name), [field("value", makeCanary())], {
          overwrite: false,
          ttlSeconds: 604_800,
        }),
      )
      expect(tagOf(r), name).toBe("SecretAlreadyExists")
    }
    expect(readFileSync(join(dir, fileOf("NPM")))).toEqual(before)
  })

  it("T4 I11: a lifetime that is not a whole number of seconds in 60..604800 is refused before anything is written", async () => {
    const { dir, store } = await fresh()
    const bad: ReadonlyArray<unknown> = [
      undefined,
      null,
      0,
      59,
      -60,
      60.5,
      604_801,
      Number.NaN,
      Number.POSITIVE_INFINITY,
      "3600",
      3600n,
      [3600],
      { valueOf: () => 3600 },
      2 ** 53,
    ]
    for (const ttlSeconds of bad) {
      const r = await at(
        store.put(N("NPM"), [field("value", makeCanary())], {
          overwrite: false,
          ttlSeconds: ttlSeconds as number,
        }),
      )
      expect(tagOf(r), String(ttlSeconds)).toBe("InvalidInput")
    }
    expect(readdirSync(dir)).toEqual([])
  })
})

describe.runIf(isUnix)("T6: bounds", () => {
  it("T6: more than 512 files named like entries make every call unavailable, with fixed text; other files never count", async () => {
    const { dir, store } = await fresh()
    const value = makeCanary()
    await must(store.put(N("NPM"), [field("value", value)], { overwrite: false, ttlSeconds: 3600 }))
    // 600 files that are not entry-named: README, upper-case hex, odd length, too long.
    for (let i = 0; i < 150; i++) {
      writeFileSync(join(dir, `note-${i}`), "")
      // Not NPM's own name in upper case (4E504D): where the file system
      // ignores letter case (macOS) that would be NPM's entry itself.
      writeFileSync(join(dir, `${(0x4e6000 + i).toString(16).toUpperCase()}.secret`), "")
      writeFileSync(join(dir, `${(0x4e500 + i).toString(16)}.secret`), "")
      writeFileSync(join(dir, `${"41".repeat(65)}${i.toString(16).padStart(2, "0")}.secret`), "")
    }
    expect(await resolveValue(store, "NPM")).toBe(value)
    // 511 more entry-named files (names that are not secret names): 512 in all, still fine.
    for (let i = 0; i < 511; i++) {
      writeFileSync(join(dir, `${i.toString(16).padStart(6, "0")}.secret`), "", { mode: 0o600 })
    }
    expect((await must(store.list)).map((m) => m.name)).toEqual(["NPM"])
    writeFileSync(join(dir, "ffffff.secret"), "", { mode: 0o600 })
    const calls = [
      store.list,
      store.exists(N("NPM")),
      resolveOne(store, ref("NPM"), { link: null, revision: null }),
      store.put(N("OTHER"), [field("value", makeCanary())], { overwrite: false, ttlSeconds: 60 }),
      store.remove?.(N("NPM")) ?? Effect.void,
    ]
    for (const call of calls) {
      const r = await at(call as Effect.Effect<unknown, unknown>)
      expect(tagOf(r)).toBe("ProviderUnavailable")
      noLeak("error", errorTexts(r))
      expect(errorTexts(r)).not.toContain(dir)
    }
    expect(existsSync(join(dir, fileOf("NPM")))).toBe(true)
  })

  it("T6: an entry over 1 MiB is unusable and never read, and listing never reads more than the header bound", async () => {
    const { dir } = await fresh()
    const path = plant(dir, "BIG", goodEntry("BIG", { value: makeCanary() }).bytes)
    truncateSync(path, 1024 * 1024 + 1)
    // A header length at the bound, in a file of exactly the bound.
    const rev = newRev()
    const pad = " ".repeat(16_384 - 200)
    plant(
      dir,
      "WIDE",
      rawEntry(`{"v":1,${pad}}`.slice(0, 16_384), bodyText(rev, { value: "x".repeat(8) })),
    )
    const rec = recordingIo()
    const s = await must(openStore(dir, rec.io))
    const listed = await must(s.list)
    expect(listed.map((m) => [m.name, m.unusable])).toEqual([
      ["BIG", true],
      ["WIDE", true],
    ])
    expect(tagOf(await at(resolveOne(s, ref("BIG"), { link: null, revision: null })))).toBe(
      "SecretUnusable",
    )
    expect(rec.reads.filter((x) => x.path.endsWith(fileOf("BIG")))).toEqual([])
    for (const x of rec.reads) expect(x.bytes).toBeLessThanOrEqual(16_384)
  })

  it("T6: the 257th secret is refused with fixed text and nothing is written", async () => {
    const { dir, store } = await fresh(undefined, 3)
    for (const n of ["A1", "A2", "A3"]) {
      await must(
        store.put(N(n), [field("value", makeCanary())], { overwrite: false, ttlSeconds: 60 }),
      )
    }
    const r = await at(
      store.put(N("A4"), [field("value", makeCanary())], { overwrite: false, ttlSeconds: 60 }),
    )
    expect(tagOf(r)).toBe("ProviderUnavailable")
    expect(readdirSync(dir).sort()).toEqual(["A1", "A2", "A3"].map(fileOf).sort())
    // An overwrite of an existing one still works at the cap.
    await must(
      store.put(N("A1"), [field("value", makeCanary())], { overwrite: true, ttlSeconds: 60 }),
    )
  })
})

describe.runIf(isUnix)("P1 T5: names and file names", () => {
  it("T5 P1: files whose names decode to path parts, controls or a name in upper-case hex are never secrets", async () => {
    const { dir } = await fresh()
    const decoys = [
      "..",
      "/",
      "a/b",
      "NPM\n",
      "NPM\u001b[31m",
      " NPM",
      "1NPM",
      "NPM.",
      "x".repeat(65),
    ]
    for (const d of decoys) {
      const hex = Buffer.from(d, "latin1").toString("hex")
      if (hex.length <= 128)
        plant(dir, `${hex}.secret`, goodEntry(d, { value: makeCanary() }).bytes)
    }
    plant(
      dir,
      `${Buffer.from("NPM").toString("hex").toUpperCase()}.secret`,
      goodEntry("NPM", { value: makeCanary() }).bytes,
    )
    const s = await must(openStore(dir))
    expect(await must(s.list)).toEqual([])
    expect(await must(s.exists(N("NPM")))).toBe(false)
  })

  it("P1 P2: forged names never reach a path: put, resolve, exists and remove refuse them and nothing is written outside the store", async () => {
    const { parent, dir, store } = await fresh()
    const forged = [
      "../x",
      "..",
      "a/b",
      "NPM/../../x",
      "",
      "NPM\u0000",
      `${String.fromCodePoint(0x212a)}pm`,
      "x".repeat(65),
      "-x",
    ]
    for (const name of forged) {
      const calls = [
        store.put(N(name), [field("value", makeCanary())], { overwrite: true, ttlSeconds: 60 }),
        resolveOne(store, ref(name), { link: null, revision: null }),
        store.exists(N(name)),
        store.remove?.(N(name)) ?? Effect.void,
      ]
      for (const call of calls) {
        expect(tagOf(await at(call as Effect.Effect<unknown, unknown>)), JSON.stringify(name)).toBe(
          "InvalidInput",
        )
      }
    }
    expect(readdirSync(dir)).toEqual([])
    expect(readdirSync(parent)).toEqual(["store"])
  })
})

describe.runIf(isUnix)("P5: names are unique ignoring case", () => {
  it("P5: two planted entries that differ only by case are both unusable; neither resolves, and no third spelling can be stored", async () => {
    const { dir } = await fresh()
    const a = goodEntry("NPM", { value: makeCanary() })
    const b = goodEntry("npm", { value: makeCanary() })
    plant(dir, "NPM", a.bytes)
    plant(dir, "npm", b.bytes)
    const s = await must(openStore(dir))
    expect((await must(s.list)).map((m) => [m.name, m.unusable])).toEqual([
      ["NPM", true],
      ["npm", true],
    ])
    expect(tagOf(await at(resolveOne(s, ref("NPM"), { link: null, revision: a.header.rev })))).toBe(
      "SecretUnusable",
    )
    expect(tagOf(await at(resolveOne(s, ref("npm"), { link: null, revision: b.header.rev })))).toBe(
      "SecretUnusable",
    )
    for (const [name, overwrite] of [
      ["Npm", false],
      ["Npm", true],
      ["NPM", true],
    ] as const) {
      expect(
        tagOf(
          await at(s.put(N(name), [field("value", makeCanary())], { overwrite, ttlSeconds: 60 })),
        ),
        `${name} ${overwrite}`,
      ).toBe("SecretAlreadyExists")
    }
  })
})

describe.runIf(isUnix)("T3: writes are atomic", () => {
  const faults: Record<string, Parameters<typeof recordingIo>[0]> = {
    "a full disk on write": { write: (p) => (p.includes(".tmp-") ? errno("ENOSPC")() : undefined) },
    "a short write of zero bytes": { write: (p) => (p.includes(".tmp-") ? 0 : undefined) },
    "a failed fsync of the file": {
      fsync: (_p, isDir) => {
        if (!isDir) errno("EIO")()
      },
    },
    "a failed rename": { rename: errno("EIO") },
    "a temporary file that already exists": {
      open: (p) => {
        if (p.includes(".tmp-")) errno("EEXIST")()
      },
    },
  }

  it("T3: a failed write before the rename leaves the old entry readable, no temporary file, and fixed text", async () => {
    for (const [label, f] of Object.entries(faults)) {
      let armed = false
      const gated = recordingIo({
        ...(f?.write === undefined
          ? {}
          : { write: (p: string) => (armed ? f.write?.(p) : undefined) }),
        ...(f?.fsync === undefined
          ? {}
          : { fsync: (p: string, d: boolean) => (armed ? f.fsync?.(p, d) : undefined) }),
        ...(f?.rename === undefined
          ? {}
          : { rename: (a: string, b: string) => (armed ? f.rename?.(a, b) : undefined) }),
        ...(f?.open === undefined
          ? {}
          : { open: (p: string, fl: number) => (armed ? f.open?.(p, fl) : undefined) }),
      })
      const { dir, store } = await fresh(gated.io)
      const old = makeCanary()
      await must(store.put(N("NPM"), [field("value", old)], { overwrite: false, ttlSeconds: 3600 }))
      armed = true
      const neu = makeCanary()
      const r = await at(
        store.put(N("NPM"), [field("value", neu)], { overwrite: true, ttlSeconds: 3600 }),
      )
      armed = false
      expect(tagOf(r), label).toBe("ProviderUnavailable")
      noLeak(label, errorTexts(r))
      expect(readdirSync(dir), label).toEqual([fileOf("NPM")])
      expect(await resolveValue(store, "NPM"), label).toBe(old)
    }
  })

  // When the rename succeeds but the directory fsync after it fails, the new
  // entry is in place: the store reports `store-failed` with a text saying
  // the change was written but not confirmed as saved, never "nothing was
  // changed".
  it("T3: a failed directory fsync after the rename never claims that nothing was changed while the new entry is in place", async () => {
    let armed = false
    const rec = recordingIo({
      fsync: (_p, isDir) => {
        if (armed && isDir) errno("EIO")()
      },
    })
    const { store } = await fresh(rec.io)
    const old = makeCanary()
    await must(store.put(N("NPM"), [field("value", old)], { overwrite: false, ttlSeconds: 3600 }))
    armed = true
    const r = await at(
      store.put(N("NPM"), [field("value", makeCanary())], { overwrite: true, ttlSeconds: 3600 }),
    )
    armed = false
    const now = await resolveValue(store, "NPM")
    // Either the call succeeded, or it failed and says "nothing was changed"
    // only while the old value is still there.
    expect(
      Result.isSuccess(r) || !errorTexts(r).includes("nothing was changed") || now === old,
    ).toBe(true)
    // Here the new entry is in place, and the error says so.
    expect(now).not.toBe(old)
    expect(errorTexts(r)).toContain("could not confirm")
  })

  it("T3 S6: a temporary file a crash left (with a value in it) is removed by the sweep; nothing else is", async () => {
    const { parent, dir, store } = await fresh()
    const value = makeCanary()
    const crash = join(dir, `.tmp-${newRev()}`)
    writeFileSync(crash, goodEntry("NPM", { value }).bytes, { mode: 0o600 })
    const keep = [
      `.tmp-${newRev().toUpperCase()}`,
      `.tmp-${newRev().slice(1)}`,
      `.tmp-${newRev()}0`,
      "notes.txt",
      fileOf("ODD"),
    ]
    for (const k of keep)
      writeFileSync(join(dir, k), "keep", { mode: k === fileOf("ODD") ? 0o644 : 0o600 })
    const outside = join(parent, "victim")
    writeFileSync(outside, "keep", { mode: 0o600 })
    symlinkSync(outside, join(dir, `.tmp-${newRev()}`))
    await must(store.sweep ?? Effect.void)
    expect(existsSync(crash)).toBe(false)
    expect(readdirSync(dir).sort()).toEqual([...keep].sort())
    expect(readFileSync(outside, "utf8")).toBe("keep")
  })
})

describe.runIf(isUnix)("C4: the revision the prompt showed", () => {
  it("C4 C2: a stale, missing or link expectation is refused before the values section is read", async () => {
    const rec = recordingIo()
    const { store } = await fresh(rec.io)
    const first = makeCanary()
    await must(store.put(N("NPM"), [field("value", first)], { overwrite: false, ttlSeconds: 3600 }))
    const oldRev = (await must(store.list))[0]?.revision ?? null
    await must(
      store.put(N("NPM"), [field("value", makeCanary())], { overwrite: true, ttlSeconds: 3600 }),
    )
    const newRevision = (await must(store.list))[0]?.revision ?? null
    expect(newRevision).not.toBe(oldRev)
    rec.reads.length = 0
    for (const expectation of [
      { link: null, revision: oldRev },
      { link: null, revision: null },
      { link: null },
      { link: "op://Shared/npm/token", revision: newRevision },
      { link: null, revision: (newRevision ?? "").toUpperCase() },
    ]) {
      const r = await at(resolveOne(store, ref("NPM"), expectation as never))
      expect(["SecretChanged", "InvalidInput"], JSON.stringify(expectation)).toContain(tagOf(r))
    }
    for (const x of rec.reads) noLeak("read", x.data.toString("latin1"))
    expect(rec.reads.every((x) => x.position < 25 + 512)).toBe(true)
  })
})

describe.runIf(isUnix)("P5 C4: two stores through the registry", () => {
  /** A second store that records whether anything called it. */
  const counting = (inner: SecretProviderService) => {
    const calls: Array<string> = []
    const wrap =
      <A extends Array<unknown>, R>(k: string, f: (...a: A) => R) =>
      (...a: A): R => {
        calls.push(k)
        return f(...a)
      }
    const p: SecretProviderService = {
      ...inner,
      list: Effect.suspend(() => {
        calls.push("list")
        return inner.list
      }),
      exists: wrap("exists", inner.exists),
      resolve: wrap("resolve", inner.resolve),
      put: wrap("put", inner.put),
    }
    return { p, calls }
  }

  const registry = async (opSeed: ReadonlyArray<InMemory.SeedSecret>, failOpList = false) => {
    const { dir, store } = await fresh()
    const op = await Effect.runPromise(InMemory.make(opSeed, { id: "onepassword" }))
    const c = counting(
      failOpList
        ? {
            ...op,
            list: Effect.fail(new ProviderUnavailable({ reason: "failed", detail: "down" })),
          }
        : op,
    )
    const reg = await Effect.runPromise(
      Registry.make([store, c.p], { defaultProvider: "local", reservedEnv: ["OP_*"] }),
    )
    return { dir, store, reg, calls: c.calls }
  }

  it("P5: a name 1Password holds, in any case, can never be saved locally (with or without overwrite), and the reverse", async () => {
    const opValue = makeCanary()
    const { dir, reg } = await registry([{ name: N("DEPLOY"), fields: { value: opValue } }])
    for (const name of ["DEPLOY", "deploy", "Deploy"]) {
      for (const overwrite of [false, true]) {
        const r = await at(
          reg.put("local", N(name), [field("value", makeCanary())], { overwrite, ttlSeconds: 60 }),
        )
        expect(tagOf(r), `${name} ${overwrite}`).toBe("SecretAlreadyExists")
      }
    }
    expect(readdirSync(dir)).toEqual([])
    await must(
      reg.put("local", N("npm"), [field("value", makeCanary())], {
        overwrite: false,
        ttlSeconds: 60,
      }),
    )
    for (const name of ["NPM", "npm"]) {
      const r = await at(
        reg.put("onepassword", N(name), [field("value", makeCanary())], { overwrite: true }),
      )
      expect(tagOf(r), name).toBe("SecretAlreadyExists")
    }
  })

  it("P5: when the other store cannot be listed, saving fails closed and nothing is written", async () => {
    const { dir, reg } = await registry([], true)
    const r = await at(
      reg.put("local", N("NPM"), [field("value", makeCanary())], {
        overwrite: false,
        ttlSeconds: 60,
      }),
    )
    expect(Result.isFailure(r)).toBe(true)
    expect(readdirSync(dir)).toEqual([])
  })

  it("C4: resolving a local secret never consults 1Password, even when 1Password holds the same name", async () => {
    const opValue = makeCanary()
    const { reg, store, calls } = await registry([{ name: N("NPM"), fields: { value: opValue } }])
    // Planted in the local store behind the registry's back (a race, P5's documented gap).
    const local = makeCanary()
    await must(store.put(N("npm"), [field("value", local)], { overwrite: false, ttlSeconds: 60 }))
    const listed = await must(reg.list)
    expect(listed.map((m) => [m.name, m.provider, m.ambiguous])).toEqual([
      ["NPM", "onepassword", true],
      ["npm", "local", true],
    ])
    calls.length = 0
    const rev = listed.find((m) => m.provider === "local")?.revision ?? null
    const r = await must(
      resolveOne(reg, ref("npm"), { link: null, revision: rev, provider: "local" }),
    )
    expect(Redacted.value(r.value)).toBe(local)
    expect(calls).toEqual([])
    // And a 1Password expectation never reads the local entry of another case.
    const viaOp = await at(
      resolveOne(reg, ref("npm"), { link: null, revision: null, provider: "onepassword" }),
    )
    expect(Result.isFailure(viaOp)).toBe(true)
    expect(errorTexts(viaOp)).not.toContain(local)
  })

  it("P4 C4: a store that is not enabled is refused by the registry before any store is called", async () => {
    const { reg, calls } = await registry([])
    calls.length = 0
    for (const id of ["memory", "LOCAL", "", "__proto__", "constructor"]) {
      expect(
        tagOf(await at(resolveOne(reg, ref("NPM"), { link: null, provider: id as never }))),
      ).toBe("InvalidInput")
      expect(
        tagOf(
          await at(
            reg.put(id as never, N("NPM"), [field("value", makeCanary())], { overwrite: false }),
          ),
        ),
      ).toBe("InvalidInput")
    }
    expect(calls).toEqual([])
    expect(LOCAL_EXPIRY_POLICY.maxSeconds).toBe(604_800)
  })
})
