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
 * 4. For `secrets mcp` and the commands that use the stores (`add`, `list`,
 *    `remove`): open the per-user provider/run lock (`process/userLock.ts`);
 *    refuse to start without it.
 *
 * `secrets add`, `list` and `remove` (T9) differ from `secrets mcp` only in
 * step 2 and in how a fatal error ends: stdout is theirs to print to (the
 * terminal), so it is not taken over, and the interactive flags are not
 * refused; they register no shutdown hook, so a fatal error or a terminating
 * signal (SIGHUP included) exits at once with `process.exit`, which puts the
 * terminal back out of raw mode if a hidden prompt was open. Steps 0, 1, 3
 * and 4 are the same. `secrets add` also puts its terminal in raw mode at
 * the end of step 2, so input typed ahead of its first prompt is not echoed
 * (`process/terminal.ts`).
 */
import { constants } from "node:os"
import { hardenProcess, mustRefuse } from "../process/harden.ts"
import { refusalMessage, refusedRuntimeVariables } from "../process/runtimeEnv.ts"
import { beginShutdown } from "../process/shutdown.ts"
import { guardStdout } from "../process/stdoutGuard.ts"
import { discardTerminalInputAtExit, quietTerminalInput } from "../process/terminal.ts"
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
 * Used for fatal errors and for terminating signals. It stays: without it,
 * one of them that comes while the finalizers run would exit at once.
 */
export const onFatal = (hook: FatalHook): void => {
  fatalHook = hook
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
  beginShutdown()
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
/**
 * T9: a command that uses the stores (`secrets add`, `list`, `remove`). Like
 * `mcpMode`, a literal token; over-matching only opens the lock.
 */
const storeCommandMode = args.some((a) => a === "add" || a === "list" || a === "remove")

if (mcpMode) {
  if (
    args.some((a) => a === "--wizard" || a === "--completions" || a.startsWith("--completions="))
  ) {
    say("--wizard and --completions cannot be used with `secrets mcp` (stdin and stdout carry MCP)")
    process.exit(EXIT_USAGE)
  }
  guardStdout()
}

// SIGHUP: `secrets mcp` handles it in `main.ts` (with finalizers). A store
// command exits through `shutDown`: Bun's default action for SIGHUP kills
// the process without restoring the terminal, which `process.exit` does (a
// hidden prompt may have it in raw mode, without echo).
if (storeCommandMode && !mcpMode) {
  process.on("SIGHUP", () => shutDown("SIGHUP", 129))
}

// T9: `secrets add` stops the terminal echoing what is typed ahead of its
// first prompt as early as it can (raw mode, signals kept); the command
// discards that input just before the prompt (`process/terminal.ts`). After
// the SIGHUP handler, so every way out restores the terminal.
if (storeCommandMode && !mcpMode && args.includes("add")) {
  quietTerminalInput()
}

// T9: when `secrets add` or `remove` ends, in any way that runs exit
// handlers, input still queued on the terminal (the rest of a paste, keys
// typed while it worked) is discarded, so the shell never reads it as a
// command (`process/terminal.ts`).
if (storeCommandMode && !mcpMode && (args.includes("add") || args.includes("remove"))) {
  discardTerminalInputAtExit()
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

if (mcpMode || storeCommandMode) {
  const lock = initUserLock()
  if ("problem" in lock) {
    say(
      mcpMode
        ? `refusing to start: ${lock.problem}. Without it, a command approved in one secrets ` +
            "server could read the 1Password token of another server's op call."
        : `refusing to start: ${lock.problem}. Without it, this command could overlap a ` +
            "command approved in a secrets server.",
    )
    process.exit(EXIT_UNSAFE)
  }
}
