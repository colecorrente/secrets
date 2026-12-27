import { spawn, spawnSync } from "node:child_process"
import { setTimeout as sleep } from "node:timers/promises"
import { afterEach, describe, expect, it } from "vitest"
import { makeCanary } from "./canary.ts"
import { type FakeOp, setupFakeOp } from "./fake-op/index.ts"

let fake: FakeOp | undefined
afterEach(() => fake?.cleanup())

const CREATE = ["item", "create", "--vault", "Agents", "--format", "json", "-"]

describe("fake op", () => {
  it("waits for a template that is slow to come on stdin", async () => {
    fake = setupFakeOp()
    const op = spawn("/bin/sh", ["-c", 'cat | "$0" "$@"', fake.opPath, ...CREATE], {
      stdio: ["pipe", "ignore", "pipe"],
    })
    let stderr = ""
    op.stderr.on("data", (chunk: Buffer) => void (stderr += chunk.toString("utf8")))
    const exited = new Promise((done) => op.on("close", done))
    await sleep(700)
    op.stdin.on("error", () => {})
    op.stdin.end(JSON.stringify({ title: "LATE", category: "API_CREDENTIAL", fields: [] }))
    expect(await exited, stderr).toBe(0)
    expect(fake.state().vaults[0]?.items.map((item) => item.title)).toEqual(["LATE"])
  })

  it("finds no template on a stdin that is not a pipe, as op does", () => {
    fake = setupFakeOp({
      vaults: { Agents: [{ title: "KEPT", fields: { credential: makeCanary() } }] },
    })
    const before = fake.state().vaults[0]?.items[0]
    // `input` gives the child a socket.
    const input = JSON.stringify({ title: "NEW", category: "API_CREDENTIAL", fields: [] })
    const created = spawnSync(fake.opPath, CREATE, { input, encoding: "utf8" })
    expect(created.status).toBe(1)
    expect(created.stderr).toContain("expected data on stdin but none found")
    const edited = spawnSync(
      fake.opPath,
      ["item", "edit", "--vault", "Agents", "--", String(before?.id)],
      { input, encoding: "utf8" },
    )
    expect(edited.status).toBe(0)
    const items = fake.state().vaults[0]?.items ?? []
    expect(items.map(({ title, version, fields }) => ({ title, version, fields }))).toEqual([
      { title: "KEPT", version: 2, fields: before?.fields },
    ])
  })
})
