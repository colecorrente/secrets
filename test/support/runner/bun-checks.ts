/**
 * Test-only launcher: runs the runner scenarios under the Bun runtime with
 * `BunServices.layer` (the platform the shipped binary uses) and prints one
 * JSON document of observations on stdout.
 *
 *   bun test/support/runner/bun-checks.ts < context.json
 *
 * stdin: `{ "node": "/path/to/node", "tmp": "/tmp/dir", "canaries": [...], "only"?: [...] }`.
 * Canaries come in on stdin, not env, so children cannot inherit them by
 * accident. Driven by `src/runner/Runner.bun.test.ts`.
 */
import { BunServices } from "@effect/platform-bun"
import { Effect } from "effect"
import { type Observation, type ScenarioContext, scenarios } from "./scenarios.ts"

interface Input extends ScenarioContext {
  readonly only?: ReadonlyArray<string>
}

const input: Input = JSON.parse(await new Response(Bun.stdin.stream()).text())

const results: Record<string, Observation | { readonly crash: string }> = {}
for (const [name, scenario] of Object.entries(scenarios)) {
  if (input.only !== undefined && !input.only.includes(name)) continue
  try {
    results[name] = await Effect.runPromise(scenario(input).pipe(Effect.provide(BunServices.layer)))
  } catch (e) {
    results[name] = { crash: e instanceof Error ? `${e.name}: ${e.message}` : String(e) }
  }
}

process.stdout.write(
  JSON.stringify({ runtime: "bun", version: Bun.version, platform: process.platform, results }),
)
