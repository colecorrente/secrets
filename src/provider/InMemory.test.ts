import { providerContract } from "../../test/support/provider-contract.ts"
import * as InMemory from "./InMemory.ts"

providerContract({
  name: "InMemory",
  setup: (seed) => ({
    layer: InMemory.layer(
      seed.map((s) => ({
        name: s.name,
        fields: Object.fromEntries(
          s.fields.map((f) => [f.name, { value: f.value, sensitive: f.sensitive }]),
        ),
      })),
    ),
  }),
})
