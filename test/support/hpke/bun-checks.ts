/** Runs `hpkeChecks` on Bun and prints the result as JSON. Driven by `src/domain/hpke.bun.test.ts`. */
import { hpkeChecks } from "./checks.ts"

process.stdout.write(JSON.stringify({ version: Bun.version, results: await hpkeChecks() }))
