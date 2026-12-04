/**
 * Process hardening, applied once at startup before any request is served
 * (X6). See "Process hardening" in AGENTS.md.
 *
 * The threat: a command the user approved runs as the same OS user as this
 * server and may have been written by the agent. Without hardening it can
 * read this process's original environment block (`/proc/$PPID/environ`,
 * `ps eww`, `sysctl KERN_PROCARGS2`), which still holds the 1Password
 * credentials even after `process.env` is edited, read its memory
 * (`/proc/$PPID/mem`, ptrace) and open its stdio (`/proc/$PPID/fd/1`).
 *
 * - Every `OP_*` variable's value is overwritten in place in the original
 *   environment block. `process.env` is Bun's own copy and keeps them: `op`
 *   still gets its credentials, the C environment no longer has them.
 * - Linux: `prctl(PR_SET_DUMPABLE, 0)`. The kernel then refuses same-user
 *   processes access to `/proc/<pid>/{environ,mem,maps,fd,...}` and ptrace
 *   attach (all need CAP_SYS_PTRACE). It is reset on exec, so children
 *   (including `op`) are not covered: see the provider/run lock in
 *   `exclusive.ts`.
 * - macOS: `ptrace(PT_DENY_ATTACH)` (best effort; there is no equivalent of
 *   the dumpable flag for KERN_PROCARGS2, hence the scrub).
 *
 * Fail closed: `hardenProcess` reports what it could not do and `bin.ts`
 * refuses to start when a protection is missing (see `mustRefuse`).
 */
import { readFileSync } from "node:fs"
import { type Native, native, PR_GET_DUMPABLE, PR_SET_DUMPABLE, PT_DENY_ATTACH } from "./native.ts"

/** Variables scrubbed from the original environment block: all of 1Password's. */
export const isProviderVariable = (name: string): boolean => name.startsWith("OP_")

/** Provider credentials: their presence makes a failed scrub fatal. */
export const isProviderCredential = (name: string): boolean =>
  name === "OP_SERVICE_ACCOUNT_TOKEN" ||
  name === "OP_SESSION" ||
  name.startsWith("OP_SESSION_") ||
  name.startsWith("OP_CONNECT_")

export interface HardenReport {
  readonly platform: NodeJS.Platform
  /** Provider credentials with a non-empty value were in the environment. */
  readonly credentialsPresent: boolean
  /** Every `OP_*` value in the original environment block is now empty. */
  readonly environScrubbed: boolean
  /** Same-user processes cannot read memory/environ/fds or attach (Linux: non-dumpable). */
  readonly inspectionBlocked: boolean
  /** Fixed-text reasons for anything not done. Never contains a value. */
  readonly problems: ReadonlyArray<string>
}

const parseEnviron = (
  block: Uint8Array,
): Array<{ name: string; valueOffset: number; valueLength: number }> => {
  const out: Array<{ name: string; valueOffset: number; valueLength: number }> = []
  let start = 0
  while (start < block.length) {
    let end = block.indexOf(0, start)
    if (end === -1) end = block.length
    const eq = block.indexOf(0x3d, start)
    if (eq !== -1 && eq < end) {
      out.push({
        name: Buffer.from(block.subarray(start, eq)).toString("latin1"),
        valueOffset: eq + 1,
        valueLength: end - eq - 1,
      })
    }
    start = end + 1
  }
  return out
}

/** `env_start` and `env_end` (fields 50 and 51 of /proc/self/stat, Linux 3.5+). */
const envRange = (): { start: number; end: number } | undefined => {
  const stat = readFileSync("/proc/self/stat", "latin1")
  const fields = stat.slice(stat.lastIndexOf(")") + 2).split(" ")
  // fields[0] is field 3.
  const start = Number(fields[50 - 3])
  const end = Number(fields[51 - 3])
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start <= 0 || end <= start)
    return undefined
  return { start, end }
}

const hasLiveProviderValue = (block: Uint8Array): boolean =>
  parseEnviron(block).some(
    (e) =>
      isProviderVariable(e.name) &&
      block.subarray(e.valueOffset, e.valueOffset + e.valueLength).some((b) => b !== 0),
  )

const hardenLinux = (n: Extract<Native, { platform: "linux" }>, problems: Array<string>) => {
  let environScrubbed = false
  try {
    const block = readFileSync("/proc/self/environ")
    const range = envRange()
    if (range === undefined || range.end - range.start !== block.length) {
      problems.push("cannot locate the environment block")
    } else {
      for (const entry of parseEnviron(block)) {
        if (!isProviderVariable(entry.name) || entry.valueLength === 0) continue
        new Uint8Array(
          n.ffi.toArrayBuffer(range.start + entry.valueOffset, 0, entry.valueLength),
        ).fill(0)
      }
      // Verify through the kernel's own view, before it becomes unreadable.
      environScrubbed = !hasLiveProviderValue(readFileSync("/proc/self/environ"))
      if (!environScrubbed) problems.push("environment block still holds provider variables")
    }
  } catch {
    problems.push("scrubbing the environment block failed")
  }
  let inspectionBlocked = false
  try {
    const set = n.libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)
    inspectionBlocked = set === 0 && n.libc.prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) === 0
    if (!inspectionBlocked) problems.push("prctl(PR_SET_DUMPABLE, 0) failed")
  } catch {
    problems.push("prctl(PR_SET_DUMPABLE, 0) failed")
  }
  return { environScrubbed, inspectionBlocked }
}

const hardenDarwin = (n: Extract<Native, { platform: "darwin" }>, problems: Array<string>) => {
  let environScrubbed = false
  try {
    // char ***_NSGetEnviron(void): walk the live environ array and zero every
    // OP_* value in place. Unverified on real hardware by the test suite
    // (Linux only); see AGENTS.md.
    const environpp = n.libc._NSGetEnviron()
    const environ = environpp === null ? 0 : n.ffi.read.ptr(environpp, 0)
    if (environ === 0) {
      problems.push("cannot locate the environment block")
    } else {
      for (let i = 0; i < 4096; i++) {
        const entry = n.ffi.read.ptr(environ, i * 8)
        if (entry === 0) break
        const text = new n.ffi.CString(entry as never).toString()
        const eq = text.indexOf("=")
        if (eq <= 0 || !isProviderVariable(text.slice(0, eq))) continue
        const offset = Buffer.byteLength(text.slice(0, eq + 1), "utf8")
        const length = Buffer.byteLength(text, "utf8") - offset
        if (length > 0) new Uint8Array(n.ffi.toArrayBuffer(entry, offset, length)).fill(0)
      }
      environScrubbed = true
    }
  } catch {
    problems.push("scrubbing the environment block failed")
  }
  let inspectionBlocked = false
  try {
    inspectionBlocked = n.libc.ptrace(PT_DENY_ATTACH, 0, null, 0) === 0
    if (!inspectionBlocked) problems.push("ptrace(PT_DENY_ATTACH) failed")
  } catch {
    problems.push("ptrace(PT_DENY_ATTACH) failed")
  }
  return { environScrubbed, inspectionBlocked }
}

let applied: HardenReport | undefined

/** Apply hardening once; later calls return the first report. Never throws. */
export const hardenProcess = (): HardenReport => {
  if (applied !== undefined) return applied
  const problems: Array<string> = []
  const credentialsPresent = Object.entries(process.env).some(
    ([name, value]) => isProviderCredential(name) && value !== undefined && value !== "",
  )
  let result = { environScrubbed: false, inspectionBlocked: false }
  try {
    const n = native()
    if (n === undefined) problems.push("no native hardening on this platform or runtime")
    else if (n.platform === "linux") result = hardenLinux(n, problems)
    else result = hardenDarwin(n, problems)
  } catch {
    problems.push("hardening failed")
  }
  applied = { platform: process.platform, credentialsPresent, ...result, problems }
  return applied
}

/**
 * Whether the server must refuse to start (fail closed):
 * - provider credentials are in the environment and the block was not
 *   scrubbed (any same-user process could read them), or
 * - on Linux, the process could not be made non-dumpable (an approved child
 *   could read resolved secrets from memory and hijack the MCP pipes).
 * macOS's PT_DENY_ATTACH is best effort: task_for_pid on another process
 * already needs privileges there, so its failure is only a warning.
 */
export const mustRefuse = (report: HardenReport): boolean =>
  (report.credentialsPresent && !report.environScrubbed) ||
  (report.platform === "linux" && !report.inspectionBlocked)
