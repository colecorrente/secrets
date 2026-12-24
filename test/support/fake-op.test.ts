import { spawn } from "node:child_process"
import { setTimeout as sleep } from "node:timers/promises"
import { afterEach, describe, expect, it } from "vitest"
import { type FakeOp, setupFakeOp } from "./fake-op/index.ts"

let fake: FakeOp | undefined
afterEach(() => fake?.cleanup())

describe("fake op", () => {
  it("waits for a template that is slow to come on stdin", async () => {
    fake = setupFakeOp()
    const op = spawn(
      fake.opPath,
      ["item", "create", "--vault", "Agents", "--format", "json", "-"],
      { stdio: ["pipe", "ignore", "pipe"] },
    )
    let stderr = ""
    op.stderr.on("data", (chunk: Buffer) => void (stderr += chunk.toString("utf8")))
    const exited = new Promise((done) => op.on("close", done))
    await sleep(700)
    op.stdin.on("error", () => {})
    op.stdin.end(JSON.stringify({ title: "LATE", category: "API_CREDENTIAL", fields: [] }))
    expect(await exited, stderr).toBe(0)
    expect(fake.state().vaults[0]?.items.map((item) => item.title)).toEqual(["LATE"])
  })
})
