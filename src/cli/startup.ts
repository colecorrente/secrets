/**
 * The boot sequence. Runs first, before the CLI or any Effect code is loaded
 * (`bin.ts` imports it before `main.ts`), so it imports only modules that
 * load nothing else: `src/process/` and the pure list of 1Password's
 * variables. Order matters:
 *
 * 0. Refuse to start (exit 78) when a Bun runtime variable that opens a
 *    debugger, loads code or redirects module resolution is set
 *    (`process/runtimeEnv.ts`). The debugger is already listening by now, so
 *    exiting at once is the only safe answer.
 * 1. Fatal-error handlers: an uncaught exception or unhandled rejection is
 *    reported on stderr as fixed text (never its message, which could quote
 *    a value) and shuts the server down. Every catchable signal whose default
 *    action terminates the process shuts it down the same way (finalizers
 *    run, so a running command's process group is killed).
 * 2. For `secrets mcp`: refuse the interactive/printing flags that would use
 *    the protocol's stdin/stdout, then take stdout over for the protocol
 *    (`process/stdoutGuard.ts`) before anything can write to it.
 * 3. Process hardening (`process/harden.ts`) with 1Password's variables;
 *    refuse to start when it is incomplete in a way that exposes credentials
 *    (fail closed).
 * 4. For `secrets mcp`: open the per-user provider/run lock
 *    (`process/userLock.ts`); refuse to start without it.
 */
import { constants } from "node:os"
import { hardenProcess, mustRefuse } from "../process/harden.ts"
import { refusalMessage, refusedRuntimeVariables } from "../process/runtimeEnv.ts"
import { guardStdout } from "../process/stdoutGuard.ts"
import { initUserLock } from "../process/userLock.ts"
import { isOnePasswordCredential, isOnePasswordVariable } from "../provider/onepassword/env.ts"

/** Exit codes (sysexits.h). */
const EXIT_USAGE = 64
const EXIT_SOFTWARE = 70
export const EXIT_UNSAFE = 78

const say = (line: string): void => {
  process.stderr.write(`secrets: ${line}\n`)
}

// ---------------------------------------------------------------------------
// 0. Bun runtime variables
// ---------------------------------------------------------------------------

const refusedVariables = refusedRuntimeVariables(process.env)
if (refusedVariables.length > 0) {
  say(refusalMessage(refusedVariables))
  process.exit(EXIT_UNSAFE)
}

// ---------------------------------------------------------------------------
// 1. Fatal errors
// ---------------------------------------------------------------------------

/** `reason` is fixed text; `code` the exit code to use. */
type FatalHook = (reason: string, code: number) => void
let fatalHook: FatalHook | undefined
let fatalSeen = false

/**
 * Called by `secrets mcp` with a function that interrupts the server so its
 * finalizers run (children killed, listeners closed) and exits with `code`.
 * Used for fatal errors and for terminating signals. Returns an unregister
 * function.
 */
export const onFatal = (hook: FatalHook): (() => void) => {
  fatalHook = hook
  return () => {
    if (fatalHook === hook) fatalHook = undefined
  }
}

const safeName = (error: unknown): string => {
  const name =
    typeof error === "object" && error !== null ? (error as { name?: unknown }).name : undefined
  return typeof name === "string" && /^[A-Za-z][A-Za-z0-9]{0,39}$/.test(name) ? name : "unknown"
}

const shutDown = (reason: string, code: number): void => {
  if (fatalSeen) return
  fatalSeen = true
  process.exitCode = code
  const hook = fatalHook
  if (hook === undefined) process.exit(code)
  // Give finalizers a bounded time to kill children, then exit regardless.
  setTimeout(() => process.exit(code), 10_000).unref?.()
  hook(reason, code)
}

const fatal = (kind: string, error: unknown): void => {
  // Never print the error itself: its message or stack could quote a value.
  say(`internal error (${kind}: ${safeName(error)}); shutting down`)
  shutDown(kind, EXIT_SOFTWARE)
}

process.on("uncaughtException", (error) => fatal("uncaught exception", error))
process.on("unhandledRejection", (error) => fatal("unhandled rejection", error))

/**
 * Catchable signals whose default action terminates the process, other than
 * SIGINT/SIGTERM (runMain) and SIGHUP (`main.ts`). Without a handler they
 * would kill the server without finalizers, leaving a running command's
 * process group alive. Deliberately not here: SIGPIPE and SIGXFSZ (Bun
 * ignores them), SIGILL/SIGTRAP/SIGABRT/SIGBUS/SIGFPE/SIGSEGV/SIGSYS/SIGPWR
 * (Bun's own crash and thread-suspension handlers), real-time signals (no
 * JavaScript handler exists for them), SIGKILL and SIGSTOP (cannot be
 * caught). See "Process lifecycle" in docs/design.md.
 */
const SHUTDOWN_SIGNALS: ReadonlyArray<NodeJS.Signals> =
  process.platform === "linux"
    ? [
        "SIGQUIT",
        "SIGUSR1",
        "SIGUSR2",
        "SIGALRM",
        "SIGVTALRM",
        "SIGPROF",
        "SIGXCPU",
        "SIGIO",
        "SIGSTKFLT",
      ]
    : ["SIGQUIT", "SIGUSR1", "SIGUSR2", "SIGALRM", "SIGVTALRM", "SIGPROF", "SIGXCPU"]

for (const signal of SHUTDOWN_SIGNALS) {
  const number = (constants.signals as Record<string, number | undefined>)[signal]
  if (number === undefined) continue
  try {
    process.on(signal, () => {
      say(`received ${signal}; shutting down`)
      shutDown(signal, 128 + number)
    })
  } catch {
    // not supported by this runtime: the default action applies
  }
}

// ---------------------------------------------------------------------------
// 2. stdout for `secrets mcp`
// ---------------------------------------------------------------------------

const args = process.argv.slice(2)
/** `mcp` can only be selected by this literal token; over-matching is harmless. */
const mcpMode = args.includes("mcp")

if (mcpMode) {
  if (
    args.some((a) => a === "--wizard" || a === "--completions" || a.startsWith("--completions="))
  ) {
    say("--wizard and --completions cannot be used with `secrets mcp` (stdin and stdout carry MCP)")
    process.exit(EXIT_USAGE)
  }
  guardStdout()
}

// ---------------------------------------------------------------------------
// 3. Hardening
// ---------------------------------------------------------------------------

const hardening = hardenProcess({
  isVariable: isOnePasswordVariable,
  isCredential: isOnePasswordCredential,
})

if (mustRefuse(hardening)) {
  say(
    `refusing to start: process hardening failed (${hardening.problems.join("; ")}). ` +
      (hardening.credentialsPresent
        ? "1Password credentials are in the environment and would be readable by other processes."
        : "Commands run by this server could read its memory."),
  )
  process.exit(EXIT_UNSAFE)
}
if (hardening.problems.length > 0) {
  say(`warning: process hardening incomplete (${hardening.problems.join("; ")})`)
}

// ---------------------------------------------------------------------------
// 4. The per-user provider/run lock
// ---------------------------------------------------------------------------

if (mcpMode) {
  const lock = initUserLock()
  if ("problem" in lock) {
    say(
      `refusing to start: ${lock.problem}. Without it, a command approved in one secrets ` +
        "server could read the 1Password token of another server's op call.",
    )
    process.exit(EXIT_UNSAFE)
  }
}
