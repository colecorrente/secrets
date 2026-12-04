/**
 * Red-team launcher: runs one Runner request under Bun with `BunServices`
 * and the runner's DEFAULT parent env (`process.env`), exactly as the shipped
 * binary does, and prints the RunResult (or error tag) as JSON.
 *
 *   bun test/redteam/core/support/run-launcher.ts < {"command":[...],"denylist":[...]}
 *
 * The caller decides what is in this process's environment.
 */
import { BunServices } from "@effect/platform-bun"
import { Effect } from "effect"
import { make } from "../../../../src/runner/Runner.ts"

const input: { command: Array<string>; denylist: Array<string> } = JSON.parse(
  await new Response(Bun.stdin.stream()).text(),
)
const out = await Effect.runPromise(
  Effect.gen(function* () {
    const runner = yield* make({ killGrace: "300 millis", drainGrace: "200 millis" })
    return yield* Effect.result(
      runner.run({ command: input.command, timeoutSeconds: 10, maxOutputBytes: 1 << 20 }, [], {
        childEnvDenylist: input.denylist,
      }),
    )
  }).pipe(Effect.provide(BunServices.layer)),
)
process.stdout.write(
  JSON.stringify(out._tag === "Success" ? { result: out.success } : { error: out.failure._tag }),
)
