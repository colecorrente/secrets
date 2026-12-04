/**
 * Runs first, before the CLI or any Effect code is loaded (bin.ts imports it
 * before main.ts). Order matters:
 *
 * 1. Fatal-error handlers: an uncaught exception or unhandled rejection is
 *    reported on stderr as fixed text (never its message, which could quote
 *    a value) and shuts the server down.
 * 2. For `secrets mcp`: refuse the interactive/printing flags that would use
 *    the protocol's stdin/stdout, then take stdout over for the protocol
 *    (stdout-guard.ts) before anything can write to it.
 * 3. Process hardening (harden.ts); refuse to start when it is incomplete in
 *    a way that exposes credentials (fail closed).
 */
import { hardenProcess, mustRefuse } from "./harden.ts"
import { guardStdout } from "./stdout-guard.ts"

/** Exit codes (sysexits.h). */
export const EXIT_USAGE = 64
export const EXIT_SOFTWARE = 70
export const EXIT_UNSAFE = 78

const say = (line: string): void => {
  process.stderr.write(`secrets: ${line}\n`)
}

// ---------------------------------------------------------------------------
// 1. Fatal errors
// ---------------------------------------------------------------------------

type FatalHook = (reason: string) => void
let fatalHook: FatalHook | undefined
let fatalSeen = false

/**
 * Called by `secrets mcp` with a function that interrupts the server so its
 * finalizers run (children killed, listeners closed). Returns an unregister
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

const fatal = (kind: string, error: unknown): void => {
  // Never print the error itself: its message or stack could quote a value.
  say(`internal error (${kind}: ${safeName(error)}); shutting down`)
  if (fatalSeen) return
  fatalSeen = true
  process.exitCode = EXIT_SOFTWARE
  const hook = fatalHook
  if (hook === undefined) process.exit(EXIT_SOFTWARE)
  // Give finalizers a bounded time to kill children, then exit regardless.
  setTimeout(() => process.exit(EXIT_SOFTWARE), 10_000)
  hook(kind)
}

process.on("uncaughtException", (error) => fatal("uncaught exception", error))
process.on("unhandledRejection", (error) => fatal("unhandled rejection", error))

// ---------------------------------------------------------------------------
// 2. stdout for `secrets mcp`
// ---------------------------------------------------------------------------

const args = process.argv.slice(2)
/** `mcp` can only be selected by this literal token; over-matching is harmless. */
export const mcpMode = args.includes("mcp")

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

export const hardening = hardenProcess()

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
