import { providerContract } from "../../test/support/provider-contract.ts"
import * as InMemory from "./InMemory.ts"

providerContract({
  name: "InMemory",
  layer: (seed) => InMemory.layer(seed),
})
