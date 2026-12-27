/**
 * The provider contract against a real `op` (opt-in).
 *
 *   SECRETS_LIVE_OP=1 SECRETS_LIVE_VAULT=<vault> bunx vitest run src/provider/onepassword/OnePassword.live.test.ts
 *
 * Needs a signed-in `op` (or OP_SERVICE_ACCOUNT_TOKEN) with write access to
 * the vault. `SECRETS_LIVE_OP_COMMAND` overrides the executable (default `op`
 * on PATH). Use a dedicated, otherwise empty test vault.
 *
 * Links (L1-L4): with `SECRETS_LIVE_LINK_VAULT=<second vault>` (also
 * dedicated, writable, and a name a reference can hold), the contract's link
 * tests run too: their targets are created in that vault under the same
 * prefix and removed the same way. Without it they are skipped.
 *
 * Safety: every item this suite creates is titled `secretsLive-<random>-...`
 * (a fresh random prefix per run). Cleanup lists the vault (metadata only)
 * and deletes only items whose title starts with that prefix, after each
 * test and again after the run. Nothing else in the vault is read for values,
 * edited or deleted. Deleted items stay in 1Password's Recently Deleted for
 * 30 days.
 *
 * Every `op` call goes through a recording shim (argv only, never stdin), so
 * the contract's S8/S6/P2 checks on calls run against the real CLI too.
 *
 * The same wiring also runs against the fake `op` on every test run ("live
 * wiring"), which proves the prefixing, recording and cleanup work.
 */
import { spawnSync } from "node:child_process"
import { randomBytes } from "node:crypto"
import { NodeServices } from "@effect/platform-node"
import { afterAll, describe, expect, it } from "@effect/vitest"
import { Effect, Layer, Redacted } from "effect"
import { makeCanary } from "../../../test/support/canary.ts"
import {
  isMetadataOnlyOpCall,
  type OpRecorder,
  setupFakeOp,
  setupOpRecorder,
} from "../../../test/support/fake-op/index.ts"
import { fieldName, providerContract, secretName } from "../../../test/support/provider-contract.ts"
import { SecretProvider } from "../SecretProvider.ts"
import * as OnePassword from "./OnePassword.ts"
import { isLinkableVaultName } from "./reference.ts"

const PREFIX_PATTERN = /^secretsLive-[a-z0-9]{8}-$/

const newPrefix = () => {
  const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
  let s = ""
  for (const b of randomBytes(8)) s += alphabet[b % alphabet.length]
  return `secretsLive-${s}-`
}

interface ListedItem {
  readonly id: string
  readonly title: string
  readonly vault?: { readonly id?: string; readonly name?: string }
}

/**
 * Delete every item in `vault` whose title starts with `prefix`. Uses
 * `op item list` (metadata only) and `op item delete <id>`.
 */
const deletePrefixed = (op: string, vault: string, prefix: string): number => {
  if (!PREFIX_PATTERN.test(prefix)) throw new Error("live cleanup: refusing an unexpected prefix")
  const listed = spawnSync(op, ["item", "list", "--vault", vault, "--format", "json"], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "ignore"],
  })
  if (listed.status !== 0) throw new Error(`live cleanup: op item list failed (${listed.status})`)
  // An empty vault may be `null` or nothing, as for the provider.
  const items = (JSON.parse(listed.stdout.trim() || "null") ?? []) as ReadonlyArray<ListedItem>
  let deleted = 0
  for (const item of items) {
    if (!item.title.startsWith(prefix) || !/^[a-z0-9]{26}$/.test(item.id)) continue
    if (item.vault?.name !== undefined && item.vault.name !== vault && item.vault.id !== vault) {
      continue
    }
    const r = spawnSync(op, ["item", "delete", "--vault", vault, "--", item.id], {
      stdio: ["ignore", "ignore", "ignore"],
    })
    if (r.status !== 0) throw new Error(`live cleanup: op item delete failed (${r.status})`)
    deleted++
  }
  return deleted
}

interface LiveTargetOptions {
  readonly name: string
  /** The `op` to run (real, or the fake for the wiring check). */
  readonly op: string
  readonly vault: string
  /** A second vault for link targets; absent: the link tests are skipped. */
  readonly linkVault?: string
  readonly skip: boolean
  readonly timeout: number
  /** Runs after the tests, before the final sweep. */
  readonly beforeSweep?: () => void
  /** Runs after the final sweep, even if it failed. */
  readonly afterSweep?: () => void
}

const liveContract = (options: LiveTargetOptions) => {
  const prefix = newPrefix()
  let recorder: OpRecorder | undefined
  const getRecorder = () => {
    recorder ??= setupOpRecorder(options.op)
    return recorder
  }

  afterAll(() => {
    try {
      if (options.skip) return
      options.beforeSweep?.()
      deletePrefixed(options.op, options.vault, prefix)
      if (options.linkVault !== undefined) deletePrefixed(options.op, options.linkVault, prefix)
    } finally {
      recorder?.cleanup()
      options.afterSweep?.()
    }
  })

  providerContract({
    name: options.name,
    prefix,
    skip: options.skip,
    timeout: options.timeout,
    ...(options.linkVault === undefined
      ? {}
      : {
          links: {
            reference: (key: string) => `op://${options.linkVault}/${prefix}${key}/token`,
            notAllowed: "op://secretsLiveNotAllowed/item/token",
          },
        }),
    setup: (seed, setupOptions) => {
      const rec = getRecorder()
      const linkVault = options.linkVault
      const targets = setupOptions?.linkTargets
      const provider = Effect.gen(function* () {
        // Each test starts from no prefixed items and leaves none behind.
        const sweep = () => {
          deletePrefixed(options.op, options.vault, prefix)
          if (linkVault !== undefined) deletePrefixed(options.op, linkVault, prefix)
        }
        yield* Effect.acquireRelease(Effect.sync(sweep), () => Effect.sync(sweep))
        if (targets !== undefined && linkVault !== undefined) {
          const targetVault = yield* OnePassword.make({
            vault: linkVault,
            command: rec.opPath,
            timeout: 60_000,
          })
          for (const t of targets) {
            yield* targetVault.put(
              secretName(`${prefix}${t.key}`),
              [
                {
                  name: fieldName("token"),
                  sensitive: t.sensitive,
                  value: Redacted.make(t.value),
                },
              ],
              { overwrite: false },
            )
          }
        }
        const service = yield* OnePassword.make({
          vault: options.vault,
          command: rec.opPath,
          timeout: 60_000,
          linkVaults: targets !== undefined && linkVault !== undefined ? [linkVault] : [],
        })
        for (const s of seed) {
          yield* service.put(
            s.name,
            s.fields.map((f) => ({
              name: fieldName(f.name),
              sensitive: f.sensitive,
              value: Redacted.make(f.value),
            })),
            { overwrite: false },
          )
        }
        return service
      })
      return {
        layer: Layer.effect(SecretProvider, provider).pipe(Layer.provide(NodeServices.layer)),
        probe: { calls: () => rec.log(), isMetadataOnly: (c) => isMetadataOnlyOpCall(c.argv) },
      }
    },
  })
  return { prefix }
}

// ---------------------------------------------------------------------------
// Real op (opt-in)
// ---------------------------------------------------------------------------

const LIVE = process.env.SECRETS_LIVE_OP === "1"
const LIVE_VAULT = process.env.SECRETS_LIVE_VAULT ?? ""
if (LIVE && LIVE_VAULT === "") {
  throw new Error("SECRETS_LIVE_OP=1 needs SECRETS_LIVE_VAULT (use a dedicated test vault)")
}
const LIVE_LINK_VAULT = process.env.SECRETS_LIVE_LINK_VAULT
if (
  LIVE &&
  LIVE_LINK_VAULT !== undefined &&
  (!isLinkableVaultName(LIVE_LINK_VAULT) || LIVE_LINK_VAULT === LIVE_VAULT)
) {
  throw new Error(
    "SECRETS_LIVE_LINK_VAULT must be a second dedicated vault whose name a reference can hold",
  )
}

describe.skipIf(!LIVE)("live op", () => {
  liveContract({
    name: `OnePassword (live op, vault ${LIVE_VAULT || "<unset>"})`,
    op: process.env.SECRETS_LIVE_OP_COMMAND ?? "op",
    vault: LIVE_VAULT,
    ...(LIVE_LINK_VAULT === undefined ? {} : { linkVault: LIVE_LINK_VAULT }),
    skip: !LIVE,
    timeout: 120_000,
  })
})

// ---------------------------------------------------------------------------
// The same wiring against the fake op, on every run
// ---------------------------------------------------------------------------

describe("live wiring (fake op)", () => {
  const untouched = makeCanary("bystander")
  const fake = setupFakeOp({
    vaults: {
      Shared: [
        { title: "BYSTANDER", fields: { value: untouched } },
        // Shares the contract's base name but not the run prefix.
        { title: "GITHUB_TOKEN", fields: { value: untouched } },
      ],
      SharedLinks: [{ title: "npm", fields: { token: untouched } }],
    },
  })
  const { prefix } = liveContract({
    name: "OnePassword (live wiring, fake op)",
    op: fake.opPath,
    vault: "Shared",
    linkVault: "SharedLinks",
    skip: false,
    timeout: 60_000,
    // The per-test finalizers alone must have removed every prefixed item,
    // and nothing else in the vault may have changed.
    beforeSweep: () => {
      const items = fake.state().vaults.flatMap((v) => v.items)
      expect(items.filter((i) => i.title.startsWith(prefix))).toEqual([])
      expect(items.map((i) => [i.title, i.version])).toEqual([
        ["BYSTANDER", 1],
        ["GITHUB_TOKEN", 1],
        ["npm", 1],
      ])
    },
    afterSweep: () => fake.cleanup(),
  })

  it("cleanup removes only this run's prefixed items", () => {
    // `op` takes a template from a pipe only, and `input` is a socket.
    const run = (args: ReadonlyArray<string>, input: string) =>
      spawnSync("/bin/sh", ["-c", 'cat | "$0" "$@"', fake.opPath, ...args], {
        input,
        stdio: ["pipe", "ignore", "ignore"],
      }).status
    const template = JSON.stringify({
      title: `${prefix}LEFTOVER`,
      category: "API_CREDENTIAL",
      fields: [{ id: "credential", type: "CONCEALED", label: "credential", value: makeCanary() }],
    })
    expect(run(["item", "create", "--vault", "Shared", "--", "-"], template)).toBe(0)
    expect(deletePrefixed(fake.opPath, "Shared", prefix)).toBe(1)
    const titles = fake.state().vaults.flatMap((v) => v.items.map((i) => i.title))
    expect(titles).toEqual(["BYSTANDER", "GITHUB_TOKEN", "npm"])
    expect(() => deletePrefixed(fake.opPath, "Shared", "secrets")).toThrow(/unexpected prefix/)
  })
})
