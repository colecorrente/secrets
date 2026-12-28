import { Cause, Effect, Exit, Layer, Redacted } from "effect"
import { afterEach, describe, expect, it, vi } from "vitest"
import { makeCanary } from "../../test/support/canary.ts"
import { resolveOne } from "../../test/support/resolve.ts"
import { CallBudget } from "../domain/callBudget.ts"
import type { SecretName } from "../domain/names.ts"
import { SecretRef } from "../domain/names.ts"
import type { LinkReference } from "../domain/reference.ts"
import { LOCAL_EXPIRY_POLICY } from "../domain/storage.ts"
import type { ClearResult } from "../process/reaper.ts"
import type { TryLock, UserLock } from "../process/userLock.ts"
import * as InMemory from "../provider/InMemory.ts"
import * as Registry from "../provider/Registry.ts"
import { SecretProvider, type SecretProviderService } from "../provider/SecretProvider.ts"
import { Runner } from "../runner/Runner.ts"
import {
  BUSY_ELSEWHERE_TEXT,
  BUSY_HERE_TEXT,
  layer as guardLayer,
  makeGuard,
  makeGuards,
  NO_LOCK_TEXT,
  type Refusal,
  RUN_LOST_TEXT,
  STORE_LOST_TEXT,
} from "./Exclusive.ts"

class Refused {
  readonly kind: Refusal
  constructor(kind: Refusal) {
    this.kind = kind
  }
}

/** An in-memory stand-in for the per-user lock, shared by "servers". */
const fakeLock = () => {
  let holder: object | undefined
  const events: Array<string> = []
  const handle = (): UserLock => {
    const me = {}
    return {
      path: "/fake",
      runtimeDir: true,
      tryLock: (): TryLock => {
        if (holder === undefined || holder === me) {
          holder = me
          events.push("lock")
          return "acquired"
        }
        return "busy"
      },
      unlock: () => {
        if (holder === me) holder = undefined
        events.push("unlock")
      },
    }
  }
  return { handle, events, held: () => holder !== undefined }
}

const run = <A, E>(effect: Effect.Effect<A, E>) => Effect.runPromiseExit(effect)

afterEach(() => vi.restoreAllMocks())

describe("provider/run guard (X6, X5)", () => {
  it("X6: sweeps before and after the operation, under the lock, and releases it", async () => {
    const lock = fakeLock()
    const calls: Array<string> = []
    const guard = await Effect.runPromise(
      makeGuard({
        lock: lock.handle(),
        clear: async () => {
          calls.push("sweep")
          return { ok: true, killed: 0 }
        },
        lockWaitMs: 1000,
      }),
    )
    const exit = await run(
      guard(
        Effect.sync(() => {
          calls.push(`op(held=${lock.held()})`)
          return 1
        }),
        (k) => new Refused(k),
      ),
    )
    expect(Exit.isSuccess(exit)).toBe(true)
    expect(calls).toEqual(["sweep", "op(held=true)", "sweep"])
    expect(lock.held()).toBe(false)
  })

  it("X6: a second server waits for the lock, and gives up with `busy-elsewhere` after the bounded wait without running anything", async () => {
    const lock = fakeLock()
    const ok = async (): Promise<ClearResult> => ({ ok: true, killed: 0 })
    const a = await Effect.runPromise(
      makeGuard({ lock: lock.handle(), clear: ok, lockWaitMs: 1000 }),
    )
    const b = await Effect.runPromise(
      makeGuard({ lock: lock.handle(), clear: ok, lockWaitMs: 300 }),
    )
    let ran = false
    const slow = run(a(Effect.sleep("1500 millis"), (k) => new Refused(k)))
    await new Promise((r) => setTimeout(r, 50))
    const t0 = Date.now()
    const exit = await run(
      b(
        Effect.sync(() => (ran = true)),
        (k) => new Refused(k),
      ),
    )
    expect(Date.now() - t0).toBeGreaterThanOrEqual(250)
    expect(exit).toEqual(Exit.fail(new Refused("busy-elsewhere")))
    expect(ran).toBe(false)
    await slow
    // Once free, the other server gets it.
    expect(
      Exit.isSuccess(
        await run(
          b(
            Effect.sync(() => (ran = true)),
            (k) => new Refused(k),
          ),
        ),
      ),
    ).toBe(true)
    expect(ran).toBe(true)
  })

  it("X6: a per-user lock that cannot be used refuses at once and runs nothing, not even the sweep", async () => {
    let calls = 0
    const guard = await Effect.runPromise(
      makeGuard({
        lock: { tryLock: () => "error", unlock: () => calls++ },
        clear: async () => {
          calls++
          return { ok: true }
        },
        lockWaitMs: 60_000,
      }),
    )
    const operation = guard(
      Effect.sync(() => calls++),
      (k) => new Refused(k),
    )
    // Tried again, it would wait the whole minute.
    expect(await run(operation.pipe(Effect.timeout("5 seconds")))).toEqual(
      Exit.fail(new Refused("no-lock")),
    )
    expect(calls).toBe(0)
  })

  it("X6: the wait for the lock stays bounded when the system's clock is set back", async () => {
    const lock = fakeLock()
    lock.handle().tryLock()
    const guard = await Effect.runPromise(
      makeGuard({ lock: lock.handle(), clear: async () => ({ ok: true }), lockWaitMs: 200 }),
    )
    const waiting = run(guard(Effect.void, (k) => new Refused(k)))
    await new Promise((r) => setTimeout(r, 50))
    const now = Date.now
    vi.spyOn(Date, "now").mockImplementation(() => now() - 3_600_000)
    expect(await waiting).toEqual(Exit.fail(new Refused("busy-elsewhere")))
  })

  it("X6: the wait for the lock can be interrupted, runs nothing and leaves the lock to its holder", async () => {
    const lock = fakeLock()
    const theirs = lock.handle()
    theirs.tryLock()
    let calls = 0
    const guard = await Effect.runPromise(
      makeGuard({
        lock: lock.handle(),
        clear: async () => {
          calls++
          return { ok: true }
        },
        lockWaitMs: 5000,
      }),
    )
    const operation = guard(
      Effect.sync(() => calls++),
      (k) => new Refused(k),
    )
    const t0 = performance.now()
    await run(operation.pipe(Effect.timeout("100 millis")))
    expect(performance.now() - t0).toBeLessThan(2000)
    expect([calls, lock.held()]).toEqual([0, true])
    // And it still works, with the lock its own only while it runs.
    theirs.unlock()
    expect(Exit.isSuccess(await run(operation))).toBe(true)
    expect([calls, lock.held()]).toEqual([3, false])
  })

  it("X5 X6: an interrupted request releases the lock only once its sweep has ended, and not after a failed one", async () => {
    const lock = fakeLock()
    let ok = true
    let sweeping = false
    const guard = await Effect.runPromise(
      makeGuard({
        lock: lock.handle(),
        clear: async () => {
          sweeping = true
          await new Promise((r) => setTimeout(r, 300))
          sweeping = false
          return { ok }
        },
      }),
    )
    let ran = false
    const operation = guard(
      Effect.sync(() => (ran = true)),
      (k) => new Refused(k),
    ).pipe(Effect.timeout("50 millis"))
    await run(operation)
    expect([sweeping, ran, lock.held()]).toEqual([false, false, false])
    ok = false
    await run(operation)
    expect([sweeping, ran, lock.held()]).toEqual([false, false, true])
  })

  it("X5 X6: leftovers that cannot be cleared refuse the operation (nothing runs) and keep the lock until a later sweep succeeds", async () => {
    const lock = fakeLock()
    const results: Array<boolean> = [true, false, false, true, true]
    const guard = await Effect.runPromise(
      makeGuard({
        lock: lock.handle(),
        clear: async () => ({ ok: results.shift() ?? true, killed: 0 }) as ClearResult,
        lockWaitMs: 200,
      }),
    )
    const ops: Array<string> = []
    // 1st: pre-sweep ok, run, post-sweep FAILS -> lock kept.
    expect(
      Exit.isSuccess(
        await run(
          guard(
            Effect.sync(() => ops.push("run1")),
            (k) => new Refused(k),
          ),
        ),
      ),
    ).toBe(true)
    expect(lock.held()).toBe(true)
    // Another server cannot take it meanwhile.
    const other = await Effect.runPromise(
      makeGuard({
        lock: lock.handle(),
        clear: async () => ({ ok: true, killed: 0 }),
        lockWaitMs: 100,
      }),
    )
    expect(await run(other(Effect.void, (k) => new Refused(k)))).toEqual(
      Exit.fail(new Refused("busy-elsewhere")),
    )
    // 2nd: pre-sweep fails -> refused, nothing runs, lock still kept.
    expect(
      await run(
        guard(
          Effect.sync(() => ops.push("run2")),
          (k) => new Refused(k),
        ),
      ),
    ).toEqual(Exit.fail(new Refused("stuck")))
    expect(lock.held()).toBe(true)
    // 3rd: sweeps succeed -> runs, lock released.
    expect(
      Exit.isSuccess(
        await run(
          guard(
            Effect.sync(() => ops.push("run3")),
            (k) => new Refused(k),
          ),
        ),
      ),
    ).toBe(true)
    expect(ops).toEqual(["run1", "run3"])
    expect(lock.held()).toBe(false)
  })

  it("X6: an operation is stopped, and swept, when the lock it runs under no longer counts; the refusals say so", async () => {
    const calls: Array<string> = []
    let ours = true
    const lock = {
      tryLock: (): TryLock => (ours ? "acquired" : "busy"),
      unlock: () => void calls.push("unlock"),
    }
    const clear = async () => {
      calls.push("sweep")
      return { ok: true, killed: 0 }
    }
    const guards = await Effect.runPromise(makeGuards({ lock, clear, lockWaitMs: 100 }))
    const endless = Effect.sync(() => {
      calls.push("started")
      setTimeout(() => (ours = false), 120)
    }).pipe(
      Effect.andThen(Effect.never),
      Effect.onInterrupt(() => Effect.sync(() => void calls.push("stopped"))),
    )
    const order = ["sweep", "started", "stopped", "sweep", "unlock"]
    const ran = await run(guards.runner({ run: () => endless }).run({} as never, [], {} as never))
    expect(calls).toEqual(order)
    expect(Exit.isFailure(ran) && Cause.squash(ran.cause)).toMatchObject({
      _tag: "SpawnFailed",
      message: RUN_LOST_TEXT,
    })
    expect(RUN_LOST_TEXT).not.toContain("Nothing was run")
    // The next one is refused: another process has the lock.
    const next = await run(guards.runner({ run: () => endless }).run({} as never, [], {} as never))
    expect(Exit.isFailure(next) && Cause.squash(next.cause)).toMatchObject({
      message: `${BUSY_ELSEWHERE_TEXT}. Nothing was run.`,
    })
    // What was being stored may be stored: `unconfirmed`, never "not stored".
    ours = true
    calls.length = 0
    const base = await Effect.runPromise(InMemory.make([]))
    const put = guards.provider({ ...base, put: () => endless }).put
    const stored = await run(put("NPM" as SecretName, [], { overwrite: false }))
    expect(calls).toEqual(order)
    expect(Exit.isFailure(stored) && Cause.squash(stored.cause)).toMatchObject({
      _tag: "ProviderUnavailable",
      reason: "unconfirmed",
      message: STORE_LOST_TEXT,
    })
  })

  it("X6: with no directory to lock an operation is refused at once, and the refusal does not blame another process", async () => {
    const guards = await Effect.runPromise(
      makeGuards({
        lock: { tryLock: () => "error", unlock: () => {} },
        clear: async () => ({ ok: true, killed: 0 }),
      }),
    )
    let ran = false
    const refused = await run(
      guards
        .runner({ run: () => Effect.sync(() => (ran = true)) as never })
        .run({} as never, [], {} as never),
    )
    expect(ran).toBe(false)
    expect(Exit.isFailure(refused) && Cause.squash(refused.cause)).toMatchObject({
      _tag: "SpawnFailed",
      message: `${NO_LOCK_TEXT}. Nothing was run.`,
    })
  })

  it("X6: a lock kept because of leftovers is asked again before the next operation", async () => {
    const results = [true, false]
    let ours = true
    const guard = await Effect.runPromise(
      makeGuard({
        lock: { tryLock: () => (ours ? "acquired" : "busy"), unlock: () => {} },
        clear: async () => ({ ok: results.shift() ?? true, killed: 0 }),
        lockWaitMs: 100,
      }),
    )
    const operation = guard(Effect.void, (k) => new Refused(k))
    expect(Exit.isSuccess(await run(operation))).toBe(true)
    ours = false
    expect(await run(operation)).toEqual(Exit.fail(new Refused("busy-elsewhere")))
  })

  it("X5: the post-run sweep also runs when the operation fails or is interrupted", async () => {
    let sweeps = 0
    const guard = await Effect.runPromise(
      makeGuard({
        lock: undefined,
        clear: async () => {
          sweeps++
          return { ok: true, killed: 0 }
        },
        lockWaitMs: 100,
      }),
    )
    await run(guard(Effect.fail("boom"), (k) => new Refused(k)))
    expect(sweeps).toBe(2)
    await run(guard(Effect.never, (k) => new Refused(k)).pipe(Effect.timeout("50 millis")))
    expect(sweeps).toBe(4)
  })

  it("C4 L4: the guarded provider passes resolve's expectation and the reference syntax through unchanged", async () => {
    const value = makeCanary("guarded")
    const revision = "0123456789abcdef0123456789abcdef"
    const link = "mem://npm" as LinkReference
    let sweeps = 0
    const runner = Layer.succeed(Runner, Runner.of({ run: () => Effect.die("not used") }))
    const provider = InMemory.layer(
      [{ name: "LINKED" as SecretName, fields: {}, links: { value: "mem://npm" }, revision }],
      { linkTargets: { npm: value } },
    )
    const guarded = guardLayer({
      lock: undefined,
      clear: async () => {
        sweeps++
        return { ok: true, killed: 0 }
      },
      lockWaitMs: 1000,
    }).pipe(Layer.provide(Layer.merge(provider, runner)))
    const ref = new SecretRef({ name: "LINKED" as SecretName, field: "value" as never })
    const program = Effect.gen(function* () {
      const p = yield* SecretProvider
      expect(p.references).toBe(InMemory.memReferenceSyntax)
      const linked = yield* resolveOne(p, ref, { link, revision })
      expect([Redacted.value(linked.value), linked.sensitive]).toEqual([value, true])
      const changed = yield* Effect.flip(resolveOne(p, ref, { link: null, revision }))
      expect(changed._tag).toBe("SecretChanged")
      // Each resolve went through the guard (a sweep before and after).
      expect(sweeps).toBe(4)
      // X6: however many fields a request reads, the guard is taken once.
      sweeps = 0
      yield* p.resolve(Array.from({ length: 3 }, () => ({ ref, link, revision })))
      expect(sweeps).toBe(2)
    }).pipe(Effect.provide(guarded))
    await Effect.runPromise(program)
  })

  it("X6: every call to a store runs under the per-user lock, with the sweep around it", async () => {
    const lock = fakeLock()
    const calls: Array<string> = []
    const guards = await Effect.runPromise(
      makeGuards({
        lock: lock.handle(),
        clear: async () => {
          calls.push("clear")
          return { ok: true, killed: 0 }
        },
        lockWaitMs: 1000,
      }),
    )
    const inner = await Effect.runPromise(InMemory.make([]))
    const seen = (call: string) =>
      Effect.sync(() => void calls.push(`${call}(held=${lock.held()})`))
    const provider: SecretProviderService = {
      ...inner,
      list: Effect.as(seen("list"), []),
      exists: () => Effect.as(seen("exists"), true),
      resolve: () => Effect.as(seen("resolve"), []),
      put: () => seen("put"),
      remove: () => seen("remove"),
      sweep: seen("sweep"),
    }
    const guarded = guards.provider(provider)
    expect(guarded.info).toBe(provider.info)
    const NPM = "NPM" as SecretName
    const all: { readonly [K in keyof SecretProviderService]?: Effect.Effect<unknown, unknown> } = {
      list: guarded.list,
      exists: guarded.exists(NPM),
      resolve: guarded.resolve([]),
      put: guarded.put(NPM, [], { overwrite: false }),
      remove: guarded.remove?.(NPM) ?? Effect.die("no remove"),
      sweep: guarded.sweep ?? Effect.die("no sweep"),
    }
    // Whatever of a provider starts something is in the list above.
    const inert = ["info", "references", "childEnvDenylist"]
    expect([...Object.keys(all), ...inert].sort()).toEqual(Object.keys(provider).sort())
    for (const [call, effect] of Object.entries(all)) {
      calls.length = 0
      await Effect.runPromise(effect)
      expect(calls).toEqual(["clear", `${call}(held=true)`, "clear"])
      expect(lock.held()).toBe(false)
    }
    // A provider without them stays without them.
    expect(guards.provider(inner).remove).toBeUndefined()
    expect(guards.provider(inner).sweep).toBeUndefined()
  })

  it("X6: two guarded providers and the runner share one lock: a call of one waits for the other", async () => {
    const lock = fakeLock()
    const guards = await Effect.runPromise(
      makeGuards({
        lock: lock.handle(),
        clear: async () => ({ ok: true, killed: 0 }),
        lockWaitMs: 300,
      }),
    )
    const base = await Effect.runPromise(InMemory.make([]))
    const slow = guards.provider({ ...base, list: Effect.sleep("1000 millis").pipe(Effect.as([])) })
    let ran = 0
    const other = guards.provider({ ...base, list: Effect.sync(() => (ran++, [])) })
    const runner = guards.runner({ run: () => Effect.sync(() => ran++) as never })
    const first = Effect.runPromise(slow.list)
    await new Promise((r) => setTimeout(r, 50))
    // The holder is this server, and the refusals say so: they do not send
    // the user to another window.
    const listed = await run(other.list)
    expect(Exit.isFailure(listed) && Cause.squash(listed.cause)).toMatchObject({
      _tag: "ProviderUnavailable",
      message: BUSY_HERE_TEXT,
    })
    const ran2 = await run(runner.run({} as never, [], {} as never))
    expect(Exit.isFailure(ran2) && Cause.squash(ran2.cause)).toMatchObject({
      _tag: "SpawnFailed",
      message: `${BUSY_HERE_TEXT}. Nothing was run.`,
    })
    expect(BUSY_HERE_TEXT).toMatch(/^This secrets server is still running/)
    expect(ran).toBe(0)
    await first
    expect(Exit.isSuccess(await run(other.list))).toBe(true)
    expect(ran).toBe(1)
  })

  it("X6: a refusal because another process holds the per-user lock says so", async () => {
    const lock = fakeLock()
    const clear = async () => ({ ok: true, killed: 0 })
    const theirs = await Effect.runPromise(makeGuards({ lock: lock.handle(), clear }))
    const ours = await Effect.runPromise(
      makeGuards({ lock: lock.handle(), clear, lockWaitMs: 100 }),
    )
    const base = await Effect.runPromise(InMemory.make([]))
    const slow = theirs.provider({ ...base, list: Effect.sleep("500 millis").pipe(Effect.as([])) })
    const first = Effect.runPromise(slow.list)
    await new Promise((r) => setTimeout(r, 50))
    const refused = await run(ours.provider(base).list)
    expect(Exit.isFailure(refused) && Cause.squash(refused.cause)).toMatchObject({
      _tag: "ProviderUnavailable",
      message: BUSY_ELSEWHERE_TEXT,
    })
    expect(BUSY_ELSEWHERE_TEXT).toMatch(/^Another secrets process of this user/)
    await first
  })

  it("X6: a tool call waits for the lock no longer than it has time left; a free lock it still gets", async () => {
    const lock = fakeLock()
    const clear = async () => ({ ok: true, killed: 0 })
    const theirs = await Effect.runPromise(makeGuard({ lock: lock.handle(), clear }))
    const ours = await Effect.runPromise(makeGuard({ lock: lock.handle(), clear }))
    const withLeft = (ms: number) =>
      Effect.provideService(CallBudget, { left: Effect.succeed(ms), restart: Effect.void })
    const refused = (kind: Refusal) => new Refused(kind)
    const first = run(theirs(Effect.sleep("600 millis"), refused))
    await new Promise((r) => setTimeout(r, 50))
    const began = performance.now()
    const elsewhere = run(withLeft(100)(ours(Effect.void, refused)))
    await new Promise((r) => setTimeout(r, 20))
    // The call before it waits for the other process as well: that one is busy.
    expect(await run(withLeft(20)(ours(Effect.void, refused)))).toEqual(
      Exit.fail(new Refused("busy-elsewhere")),
    )
    expect(await elsewhere).toEqual(Exit.fail(new Refused("busy-elsewhere")))
    expect(performance.now() - began).toBeLessThan(500)
    await first
    expect(Exit.isSuccess(await run(withLeft(0)(ours(Effect.void, refused))))).toBe(true)
  })

  it("X6: when another process has the lock that counts, what runs is stopped without the usual grace", async () => {
    const events: Array<string> = []
    let ours = true
    const guard = await Effect.runPromise(
      makeGuard({
        lock: { tryLock: () => (ours ? "acquired" : "busy"), unlock: () => {} },
        clear: async () => ({ ok: true }),
        stop: () => events.push("stop"),
      }),
    )
    const refused = (kind: Refusal) => new Refused(kind)
    // The end of a run takes its time; the stop must not come after it.
    const operation = Effect.never.pipe(
      Effect.onInterrupt(() => Effect.sync(() => events.push("ends"))),
    )
    const running = run(guard(operation, refused))
    await new Promise((r) => setTimeout(r, 120))
    expect(events).toEqual([])
    ours = false
    expect(await running).toEqual(Exit.fail(new Refused("lost")))
    expect(events).toEqual(["stop", "ends"])
    ours = true
    expect(Exit.isSuccess(await run(guard(Effect.void, refused)))).toBe(true)
    expect(events).toHaveLength(2)
  })

  it("C6: `cleared` is true at once after a clean sweep, and after a failed one only once a new sweep succeeds", async () => {
    const lock = fakeLock()
    const results: Array<boolean> = [true, false, false, true]
    let sweeps = 0
    const guards = await Effect.runPromise(
      makeGuards({
        lock: lock.handle(),
        clear: async () => {
          sweeps++
          return { ok: results.shift() ?? true, killed: 0 }
        },
        lockWaitMs: 200,
      }),
    )
    expect(await Effect.runPromise(guards.cleared)).toBe(true)
    expect(sweeps).toBe(0)
    // A command whose leftovers cannot be cleared: the sweep after it fails.
    const runner = guards.runner({ run: () => Effect.succeed("ran") as never })
    expect(Exit.isSuccess(await run(runner.run({} as never, [], {} as never)))).toBe(true)
    expect(sweeps).toBe(2)
    expect(await Effect.runPromise(guards.cleared)).toBe(false)
    expect(lock.held()).toBe(true)
    expect(await Effect.runPromise(guards.cleared)).toBe(true)
    expect(lock.held()).toBe(false)
  })

  it("X6: the registry over two guarded stores runs each store's sweep, put check and write under the lock", async () => {
    const lock = fakeLock()
    const calls: Array<string> = []
    const guards = await Effect.runPromise(
      makeGuards({
        lock: lock.handle(),
        clear: async () => ({ ok: true, killed: 0 }),
        lockWaitMs: 1000,
      }),
    )
    const held = (what: string) =>
      Effect.sync(() => void calls.push(`${what}(held=${lock.held()})`))
    const local = await Effect.runPromise(InMemory.make([], { expiry: LOCAL_EXPIRY_POLICY }))
    const op = await Effect.runPromise(InMemory.make())
    const registry = await Effect.runPromise(
      Registry.make(
        [
          guards.provider({
            ...local,
            sweep: held("local.sweep"),
            put: (name, fields, options) =>
              held("local.put").pipe(Effect.andThen(local.put(name, fields, options))),
          }),
          guards.provider({
            ...op,
            sweep: held("op.sweep"),
            list: held("op.list").pipe(Effect.andThen(op.list)),
          }),
        ],
        { defaultProvider: "local", reservedEnv: [] },
      ),
    )
    await Effect.runPromise(registry.sweep)
    await Effect.runPromise(
      registry.put(
        "local",
        "NPM" as SecretName,
        [{ name: "value" as never, sensitive: true, value: Redacted.make(makeCanary()) }],
        { overwrite: false, ttlSeconds: 3600 },
      ),
    )
    expect(calls).toEqual([
      "local.sweep(held=true)",
      "op.sweep(held=true)",
      "op.list(held=true)",
      "local.put(held=true)",
    ])
    expect(lock.held()).toBe(false)
  })
})
