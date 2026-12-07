/**
 * The provider contract on the real local store, in a fresh private
 * temporary directory per test. Seeds are stored through the store's own
 * `put` with the default lifetime, as the server would.
 */
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { Effect, Layer, Redacted } from "effect"
import {
  type ContractSeedSecret,
  fieldName,
  providerContract,
} from "../../../test/support/provider-contract.ts"
import { LOCAL_EXPIRY_POLICY } from "../../domain/storage.ts"
import { SecretProvider } from "../SecretProvider.ts"
import * as LocalStore from "./LocalStore.ts"

const uid = process.getuid?.() ?? -1

const seeded = (seed: ReadonlyArray<ContractSeedSecret>) =>
  Layer.effect(
    SecretProvider,
    Effect.gen(function* () {
      // mkdtemp creates the parent 0700; the store creates `store` inside it (T1).
      const parent = yield* Effect.acquireRelease(
        Effect.sync(() => mkdtempSync(join(tmpdir(), "secrets-local-contract-"))),
        (d) => Effect.sync(() => rmSync(d, { recursive: true, force: true })),
      )
      const provider = yield* LocalStore.make({
        dir: join(parent, "store"),
        uid,
        ttl: LOCAL_EXPIRY_POLICY,
      })
      for (const s of seed) {
        yield* provider.put(
          s.name,
          s.fields.map((f) => ({
            name: fieldName(f.name),
            sensitive: f.sensitive,
            value: Redacted.make(f.value),
          })),
          { overwrite: false, ttlSeconds: LOCAL_EXPIRY_POLICY.defaultSeconds },
        )
      }
      return provider
    }),
  )

providerContract({
  name: "LocalStore",
  setup: (seed) => ({ layer: seeded(seed) }),
  skip: uid < 0,
})
