/**
 * Negative controls: prove the harness catches leaks. Runs the deliberately
 * leaky fixture specs in a separate Vitest process and asserts that the
 * automatic after-each check failed each one for the right reason, and that
 * the clean control passed. Without this, a green e2e run proves nothing.
 */
import { spawnSync } from "node:child_process"
import { mkdtempSync, readFileSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { beforeAll, describe, expect, it } from "vitest"
import { REPO_ROOT } from "../support/e2e/harness.ts"

interface AssertionResult {
  readonly title: string
  readonly status: string
  readonly failureMessages: ReadonlyArray<string>
}

let results: ReadonlyArray<AssertionResult> = []

beforeAll(() => {
  const dir = mkdtempSync(join(tmpdir(), "secrets-negative-"))
  const out = join(dir, "report.json")
  const run = spawnSync(
    process.execPath,
    [
      join(REPO_ROOT, "node_modules/vitest/vitest.mjs"),
      "run",
      "--config",
      "test/e2e/fixtures/vitest.fixtures.config.ts",
      "--reporter=json",
      `--outputFile=${out}`,
    ],
    {
      cwd: REPO_ROOT,
      encoding: "utf8",
      // Failing tests keep their temp dirs for debugging; put them under ours.
      env: { ...process.env, SECRETS_BIN: "", SECRETS_E2E_TMPDIR: dir },
    },
  )
  try {
    const report = JSON.parse(readFileSync(out, "utf8")) as {
      testResults: ReadonlyArray<{ assertionResults: ReadonlyArray<AssertionResult> }>
    }
    results = report.testResults.flatMap((f) => f.assertionResults)
  } catch {
    throw new Error(
      `fixture run produced no report (exit ${run.status}):\n${run.stdout}\n${run.stderr}`,
    )
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
  expect(run.status).not.toBe(0)
}, 120_000)

const result = (title: string): AssertionResult => {
  const r = results.find((x) => x.title === title)
  if (r === undefined) throw new Error(`fixture test "${title}" did not run`)
  return r
}

const expectCaught = (title: string, pattern: RegExp) => {
  const r = result(title)
  expect(r.status, `${title} should fail`).toBe("failed")
  expect(r.failureMessages.join("\n")).toMatch(pattern)
}

describe("harness negative controls", () => {
  it("S1: the clean control passes (the check is not failing everything)", () => {
    expect(result("control: clean").status).toBe("passed")
  })

  it("S1: catches a raw canary in a tool result", () => {
    expectCaught("leak: raw", /LEAK DETECTED in server stdout.*raw/)
  })

  it("S1: catches a base64-encoded canary in a tool result", () => {
    expectCaught("leak: base64", /LEAK DETECTED in server stdout.*base64@0/)
  })

  it("S2: catches base64 at another alignment with a trailing newline", () => {
    expectCaught("leak: base64-offset", /LEAK DETECTED in server stdout.*base64@2\+newline/)
  })

  it("S2: catches a hex-encoded canary", () => {
    expectCaught("leak: hex", /LEAK DETECTED in server stdout.*hex-lower/)
  })

  it("S2: catches a canary as JSON text in a form body", () => {
    expectCaught("leak: form", /LEAK DETECTED in server stdout.*percent-json-decoded/)
  })

  it("S1: catches a canary on stderr", () => {
    expectCaught("leak: stderr", /LEAK DETECTED in server stderr.*raw/)
  })

  it("S6: catches a canary in a provider CLI argv", () => {
    expectCaught("leak: argv", /LEAK DETECTED in op argv/)
  })

  it("I12: catches a canary in what the client sent in secret_submit", () => {
    expectCaught("leak: plain submit", /LEAK DETECTED in a secret_submit the client sent.*raw/)
  })

  it("I12: catches a secret_submit that is not sealed, also with no canary in it", () => {
    expectCaught("plain: a submit that is not sealed", /PLAIN SUBMIT: 1 secret_submit/)
  })

  it("S1: catches non-JSON-RPC bytes on stdout", () => {
    expectCaught("invalid: noise", /INVALID STDOUT/)
  })

  it("harness: catches a client that speaks another MCP revision than its project is for, in both directions", () => {
    expect(result("control: 2026-07-28 in its own project").status).toBe("passed")
    expectCaught(
      "revision: 2026-07-28 in a project of 2025-11-25",
      /WRONG MCP REVISION: this project is for 2025-11-25, the client spoke 2026-07-28/,
    )
    expectCaught(
      "revision: a session in a project of 2026-07-28",
      /WRONG MCP REVISION: this project is for 2026-07-28, the client spoke 2025-11-25/,
    )
  })

  it("harness: catches scripted elicitation answers that were never requested", () => {
    expectCaught("unexpected: unused elicitation answer", /UNUSED ELICITATION ANSWERS/)
  })
})
