/**
 * Process hardening, applied once at startup before any request is served
 * (X6). See "Process lifecycle" in docs/design.md.
 *
 * OS-level only: which variables belong to the password manager is the
 * caller's knowledge (`cli/startup.ts` passes the provider's list as
 * `ProviderVariables`), so this module imports nothing of the application.
 *
 * The threat: a command the user approved runs as the same OS user as this
 * server and may have been written by the agent. Without hardening it can
 * read this process's original environment block (`/proc/$PPID/environ`,
 * `ps eww`, `sysctl KERN_PROCARGS2`), which still holds the 1Password
 * credentials even after `process.env` is edited, read its memory
 * (`/proc/$PPID/mem`, ptrace) and open its stdio (`/proc/$PPID/fd/1`).
 *
 * - Every provider variable's value (1Password: every `OP_*`) is overwritten
 *   in place in the original environment block. `process.env` is Bun's own
 *   copy and keeps them: `op` still gets its credentials, the C environment
 *   no longer has them.
 * - Linux: `prctl(PR_SET_DUMPABLE, 0)`. The kernel then refuses same-user
 *   processes access to `/proc/<pid>/{environ,mem,maps,fd,...}` and ptrace
 *   attach (all need CAP_SYS_PTRACE). It is reset on exec, so children
 *   (including `op`) are not covered: see the provider/run lock in
 *   `guard/Exclusive.ts`.
 * - Linux: `prctl(PR_SET_CHILD_SUBREAPER, 1)`, so a process that escapes a
 *   run (setsid, double fork) is re-parented to this server and stays
 *   findable; `reaper.ts` kills such processes before and after every `op`
 *   call and run. SIGCHLD goes back to its default first: a parent may have
 *   started the server with it ignored, and dead children then vanish at
 *   once, with their exit status, and their PIDs are free while the sweep is
 *   about to signal them.
 * - macOS: `ptrace(PT_DENY_ATTACH)` (best effort; there is no equivalent of
 *   the dumpable flag for KERN_PROCARGS2, hence the scrub). The scrub walks
 *   raw bytes (a value need not be UTF-8) and is verified by reading this
 *   process's own arguments area back with `sysctl(KERN_PROCARGS2)`, which
 *   is what other processes see.
 *
 * Fail closed: `hardenProcess` reports what it could not do and
 * `cli/startup.ts` refuses to start when a protection is missing (see
 * `mustRefuse`).
 */
import { readFileSync } from "node:fs"
import {
  CTL_KERN,
  KERN_ARGMAX,
  KERN_PROCARGS2,
  type Native,
  native,
  PR_GET_CHILD_SUBREAPER,
  PR_GET_DUMPABLE,
  PR_SET_CHILD_SUBREAPER,
  PR_SET_DUMPABLE,
  PT_DENY_ATTACH,
  SIGCHLD,
} from "./native.ts"

/** The password manager's environment variables, as the caller knows them. */
export interface ProviderVariables {
  /** Scrubbed from the original environment block. */
  readonly isVariable: (name: string) => boolean
  /** Credentials: their presence makes a failed scrub fatal. */
  readonly isCredential: (name: string) => boolean
}

export interface HardenReport {
  readonly platform: NodeJS.Platform
  /** Provider credentials with a non-empty value were in the environment. */
  readonly credentialsPresent: boolean
  /** Every provider variable's value in the original environment block is now empty. */
  readonly environScrubbed: boolean
  /** Same-user processes cannot read memory/environ/fds or attach (Linux: non-dumpable). */
  readonly inspectionBlocked: boolean
  /** Linux: orphaned descendants are re-parented to this process (child subreaper). */
  readonly childSubreaper: boolean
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

const hasLiveProviderValue = (block: Uint8Array, variables: ProviderVariables): boolean =>
  parseEnviron(block).some(
    (e) =>
      variables.isVariable(e.name) &&
      block.subarray(e.valueOffset, e.valueOffset + e.valueLength).some((b) => b !== 0),
  )

const hardenLinux = (
  n: Extract<Native, { platform: "linux" }>,
  variables: ProviderVariables,
  problems: Array<string>,
) => {
  let environScrubbed = false
  try {
    const block = readFileSync("/proc/self/environ")
    const range = envRange()
    if (range === undefined || range.end - range.start !== block.length) {
      problems.push("cannot locate the environment block")
    } else {
      for (const entry of parseEnviron(block)) {
        if (!variables.isVariable(entry.name) || entry.valueLength === 0) continue
        new Uint8Array(
          n.ffi.toArrayBuffer(range.start + entry.valueOffset, 0, entry.valueLength),
        ).fill(0)
      }
      // Verify through the kernel's own view, before it becomes unreadable.
      environScrubbed = !hasLiveProviderValue(readFileSync("/proc/self/environ"), variables)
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
  let childSubreaper = false
  try {
    n.libc.signal(SIGCHLD, null) // SIG_DFL
    const set = n.libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)
    const out = new Int32Array(1)
    const got = n.libc.prctl(PR_GET_CHILD_SUBREAPER, BigInt(n.ffi.ptr(out)), 0, 0, 0)
    childSubreaper = set === 0 && got === 0 && out[0] === 1
    if (!childSubreaper) problems.push("prctl(PR_SET_CHILD_SUBREAPER, 1) failed")
  } catch {
    problems.push("prctl(PR_SET_CHILD_SUBREAPER, 1) failed")
  }
  return { environScrubbed, inspectionBlocked, childSubreaper }
}

/** Length of the NUL-terminated byte string at `p` (bounded). */
const cstrlen = (n: Native, p: number, max: number): number => {
  for (let i = 0; i < max; i++) if (n.ffi.read.u8(p, i) === 0) return i
  return -1
}

/**
 * macOS: this process's arguments area as other processes see it
 * (`sysctl({CTL_KERN, KERN_PROCARGS2, pid})`): argc, the exec path, argv and
 * the environment strings. `undefined` when it cannot be read.
 */
const readProcArgs = (n: Extract<Native, { platform: "darwin" }>): Uint8Array | undefined => {
  const size = new BigUint64Array(1)
  const argmax = new Int32Array(1)
  size[0] = 4n
  const mibMax = new Int32Array([CTL_KERN, KERN_ARGMAX])
  if (n.libc.sysctl(n.ffi.ptr(mibMax), 2, n.ffi.ptr(argmax), n.ffi.ptr(size), null, 0n) !== 0)
    return undefined
  const max = argmax[0] ?? 0
  if (max <= 0 || max > 64 * 1024 * 1024) return undefined
  const buf = new Uint8Array(max)
  size[0] = BigInt(max)
  const mib = new Int32Array([CTL_KERN, KERN_PROCARGS2, process.pid])
  if (n.libc.sysctl(n.ffi.ptr(mib), 3, n.ffi.ptr(buf), n.ffi.ptr(size), null, 0n) !== 0)
    return undefined
  return buf.subarray(0, Number(size[0]))
}

/**
 * Whether any NUL-separated string in a KERN_PROCARGS2 block (after argc) is
 * a provider variable's assignment with a non-empty value. Exported for unit
 * tests.
 */
export const procArgsHoldProviderValue = (
  block: Uint8Array,
  variables: ProviderVariables,
): boolean => {
  let start = 4 // int argc
  while (start < block.length) {
    let end = block.indexOf(0, start)
    if (end === -1) end = block.length
    if (end > start) {
      const eq = block.indexOf(0x3d, start)
      if (eq !== -1 && eq < end - 1) {
        const name = Buffer.from(block.subarray(start, eq)).toString("latin1")
        if (variables.isVariable(name)) return true
      }
    }
    start = end + 1
  }
  return false
}

const hardenDarwin = (
  n: Extract<Native, { platform: "darwin" }>,
  variables: ProviderVariables,
  problems: Array<string>,
) => {
  let environScrubbed = false
  try {
    // char ***_NSGetEnviron(void): walk the live environ array and zero every
    // provider variable's value in place, measuring raw bytes up to the NUL (a value need
    // not be valid UTF-8). Not run by the test suite (Linux only).
    const environpp = n.libc._NSGetEnviron()
    const environ = environpp === null ? 0 : n.ffi.read.ptr(environpp, 0)
    if (environ === 0) {
      problems.push("cannot locate the environment block")
    } else {
      const MAX_ENTRY = 1024 * 1024
      for (let i = 0; i < 65536; i++) {
        const entry = n.ffi.read.ptr(environ, i * 8)
        if (entry === 0) break
        const length = cstrlen(n, entry, MAX_ENTRY)
        if (length < 0) continue
        let eq = -1
        for (let j = 0; j < length; j++) {
          if (n.ffi.read.u8(entry, j) === 0x3d) {
            eq = j
            break
          }
        }
        if (eq <= 0) continue
        const name = Buffer.from(new Uint8Array(n.ffi.toArrayBuffer(entry, 0, eq))).toString(
          "latin1",
        )
        if (!variables.isVariable(name) || length - eq - 1 <= 0) continue
        new Uint8Array(n.ffi.toArrayBuffer(entry, eq + 1, length - eq - 1)).fill(0)
      }
      // Verify through the kernel's view of our arguments area, which is what
      // `ps eww` and KERN_PROCARGS2 show other processes.
      const block = readProcArgs(n)
      if (block === undefined) {
        problems.push("cannot verify the environment block (KERN_PROCARGS2)")
      } else if (procArgsHoldProviderValue(block, variables)) {
        problems.push("environment block still holds provider variables")
      } else {
        environScrubbed = true
      }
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
  return { environScrubbed, inspectionBlocked, childSubreaper: false }
}

let applied: HardenReport | undefined

/** Apply hardening once; later calls return the first report. Never throws. */
export const hardenProcess = (variables: ProviderVariables): HardenReport => {
  if (applied !== undefined) return applied
  const problems: Array<string> = []
  const credentialsPresent = Object.entries(process.env).some(
    ([name, value]) => variables.isCredential(name) && value !== undefined && value !== "",
  )
  let result = { environScrubbed: false, inspectionBlocked: false, childSubreaper: false }
  try {
    const n = native()
    if (n === undefined) problems.push("no native hardening on this platform or runtime")
    else if (n.platform === "linux") result = hardenLinux(n, variables, problems)
    else result = hardenDarwin(n, variables, problems)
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
 *   could read resolved secrets from memory and hijack the MCP pipes), or
 *   could not become a child subreaper (escaped processes could not be
 *   found and killed).
 * macOS's PT_DENY_ATTACH is best effort: task_for_pid on another process
 * already needs privileges there, so its failure is only a warning.
 */
export const mustRefuse = (report: HardenReport): boolean =>
  (report.credentialsPresent && !report.environScrubbed) ||
  (report.platform === "linux" && (!report.inspectionBlocked || !report.childSubreaper))
