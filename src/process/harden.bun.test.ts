/**
 * The environment scrub on a real process (X6): Bun, hardened as the server
 * is, looks at its own original environment block through a descriptor it
 * opened before, as another process of the user that was faster would.
 */
import { spawnSync } from "node:child_process"
import { join } from "node:path"
import { describe, expect, it } from "vitest"
import { bunExecutable } from "../../test/support/bun.ts"
import { makeCanary } from "../../test/support/canary.ts"
import { assertNoLeaks } from "../../test/support/leak-scanner.ts"

const REPO = join(import.meta.dirname, "..", "..")

/** Prints which of `PROBED` hold their value where; never a value. */
const SCRIPT = `
const { openSync, readSync } = await import("node:fs")
const { hardenProcess } = await import("./src/process/harden.ts")
const op = await import("./src/provider/onepassword/env.ts")
const names = JSON.parse(process.env.PROBED)
const values = Object.fromEntries(names.map((n) => [n, process.env[n]]))
const fd = openSync("/proc/self/environ", "r")
const inBlock = () => {
  const block = Buffer.alloc(1 << 20)
  let length = 0
  for (let n; (n = readSync(fd, block, length, block.length - length, length)) > 0; ) length += n
  return names.filter((n) => block.subarray(0, length).includes(values[n]))
}
const before = inBlock()
const report = hardenProcess({ isVariable: op.isOnePasswordVariable, isCredential: op.isOnePasswordCredential })
const after = inBlock()
const inProcessEnv = names.filter((n) => process.env[n] === values[n])
console.log(JSON.stringify({ before, after, inProcessEnv, report }))
`

describe.runIf(process.platform === "linux")("the environment scrub in Bun (X6)", () => {
  it("X6 (Bun, Linux): after hardening no provider variable's value is in the original environment block, also through a descriptor opened before", () => {
    const provider = {
      OP_SERVICE_ACCOUNT_TOKEN: makeCanary("token"),
      OP_SESSION_abc: makeCanary("session"),
      OP_ACCOUNT: makeCanary("account"),
    }
    // Not the provider's, so left alone: shows that the descriptor still reads.
    const env = { ...provider, OTHER: makeCanary("other") }
    const names = Object.keys(env)
    const r = spawnSync(bunExecutable(), ["-e", SCRIPT], {
      cwd: REPO,
      encoding: "utf8",
      timeout: 30_000,
      env: { PATH: process.env.PATH ?? "", PROBED: JSON.stringify(names), ...env },
    })
    expect(r.status, r.stderr).toBe(0)
    assertNoLeaks("hardened Bun", `${r.stdout}\n${r.stderr}`)
    expect(JSON.parse(r.stdout)).toEqual({
      before: names,
      after: ["OTHER"],
      // `op` still gets them: Bun's own copy keeps the values.
      inProcessEnv: names,
      report: {
        platform: "linux",
        credentialsPresent: true,
        environScrubbed: true,
        inspectionBlocked: true,
        childSubreaper: true,
        problems: [],
      },
    })
  }, 40_000)
})
