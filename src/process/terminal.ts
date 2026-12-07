/**
 * T9: keeping input typed ahead of `secrets add`'s first prompt out of the
 * terminal's output and out of the answers.
 *
 * Until a prompt puts the terminal in raw mode, it is in the mode the shell
 * left it in: canonical input with echo. Whatever the user types (or pastes)
 * while Bun and the module graph load is shown in clear by the kernel and
 * waits in the input queue, where the first prompt would read it as its
 * answer. So `startup.ts` calls `quietTerminalInput` as soon as it knows the
 * command is `secrets add`, and the command calls `discardTerminalInput`
 * just before it shows its first prompt.
 *
 * - `quietTerminalInput` puts stdin's terminal in raw mode through
 *   `process.stdin.setRawMode` (no echo, no line editing), so Bun records
 *   the terminal's original mode and puts it back when a prompt ends and when
 *   the process exits (also through `process.exit` and on SIGINT/SIGTERM).
 *   It then turns `ISIG` back on with `tcsetattr`, so Ctrl-C, Ctrl-\ and
 *   Ctrl-Z still signal while the command waits (for the per-user lock, say)
 *   rather than becoming bytes nobody reads. Without libc (not Bun) only the
 *   raw mode is set.
 * - `discardTerminalInput` drops what the terminal has received and nobody
 *   has read, and turns `ISIG` off again so the prompt gets the raw mode it
 *   set up itself (Ctrl-C a key it reads, not a signal): one
 *   `tcsetattr(TCSAFLUSH)`, or `tcflush(TCIFLUSH)` when `ISIG` was never
 *   turned back on. Nothing reads stdin before the first prompt, so no copy
 *   is buffered in the process either.
 *
 * What the kernel echoed before `quietTerminalInput` ran (the first tens of
 * milliseconds of the process's life) is already on the screen and cannot be
 * taken back; it is still discarded, never used as an answer.
 *
 * Also, for the end of `secrets add` and `remove`:
 *
 * - `keepTerminalSignals` turns `ISIG` back on while a prompt's raw mode is
 *   still held, so Ctrl-C signals again after the last prompt (while the
 *   command waits for the lock to store), and the terminal stays quiet.
 * - `discardTerminalInputAtExit` makes the process discard, as it exits,
 *   whatever is still queued on the terminal unread (`tcflush`): the rest
 *   of a paste, keys typed while the command worked. Without it the user's
 *   shell would read that input as a command line, and print it. It runs on
 *   every exit that runs `exit` handlers (`process.exit`, the end of the
 *   program, the signal handlers of `startup.ts`), not on SIGKILL. Input
 *   that reaches the terminal after the process is gone (the end of a slow
 *   paste) is the shell's: nothing can discard it.
 *
 * Imports only `node:` builtins and `native.ts`: `startup.ts` loads it
 * before anything else.
 */
import { isatty } from "node:tty"
import {
  ISIG,
  native,
  TCIFLUSH,
  TCSAFLUSH,
  TCSANOW,
  TERMIOS_LFLAG_OFFSET,
  TERMIOS_SIZE,
} from "./native.ts"

/** `ISIG` was turned back on by `quietTerminalInput` and not off again yet. */
let signalsKept = false

/**
 * Set or clear `ISIG` on stdin's terminal, applied with `when` (`TCSANOW`,
 * or `TCSAFLUSH` to discard unread input too). False when libc or a call is
 * unavailable.
 */
const setSignals = (on: boolean, when: number): boolean => {
  const n = native()
  if (n === undefined) return false
  try {
    const termios = new Uint8Array(TERMIOS_SIZE)
    const view = new DataView(termios.buffer)
    if (n.libc.tcgetattr(0, n.ffi.ptr(termios)) !== 0) return false
    if (n.platform === "darwin") {
      const lflag = view.getBigUint64(TERMIOS_LFLAG_OFFSET, true)
      const bit = BigInt(ISIG)
      view.setBigUint64(TERMIOS_LFLAG_OFFSET, on ? lflag | bit : lflag & ~bit, true)
    } else {
      const lflag = view.getUint32(TERMIOS_LFLAG_OFFSET, true)
      view.setUint32(TERMIOS_LFLAG_OFFSET, (on ? lflag | ISIG : lflag & ~ISIG) >>> 0, true)
    }
    return n.libc.tcsetattr(0, when, n.ffi.ptr(termios)) === 0
  } catch {
    return false
  }
}

/**
 * Stop stdin's terminal from echoing and editing lines (raw mode, signals
 * kept). Does nothing unless stdin is a terminal. Returns whether raw mode
 * was set.
 */
export const quietTerminalInput = (): boolean => {
  if (!isatty(0)) return false
  // Load libc first, so `ISIG` is back on microseconds after raw mode, not
  // after a `dlopen`: a Ctrl-C typed in between would be a plain byte.
  native()
  try {
    const stdin = process.stdin
    if (!stdin.isTTY) return false
    stdin.setRawMode(true)
  } catch {
    return false
  }
  signalsKept = setSignals(true, TCSANOW)
  return true
}

/**
 * Discard input stdin's terminal has received but nobody has read, and
 * clear the `ISIG` that `quietTerminalInput` set. Does nothing unless stdin
 * is a terminal; returns whether input was discarded.
 */
export const discardTerminalInput = (): boolean => {
  if (!isatty(0)) return false
  if (signalsKept && setSignals(false, TCSAFLUSH)) {
    signalsKept = false
    return true
  }
  const n = native()
  if (n === undefined) return false
  try {
    return n.libc.tcflush(0, TCIFLUSH) === 0
  } catch {
    return false
  }
}

/**
 * Turn `ISIG` back on for stdin's terminal while it is in raw mode, so
 * Ctrl-C, Ctrl-\ and Ctrl-Z signal again. Does nothing unless stdin is a
 * terminal; returns whether it was done.
 */
export const keepTerminalSignals = (): boolean => {
  if (!isatty(0)) return false
  if (!setSignals(true, TCSANOW)) return false
  signalsKept = true
  return true
}

/** Discard what stdin's terminal has received and nobody has read; nothing else. */
const flushTerminalInput = (): void => {
  if (!isatty(0)) return
  const n = native()
  if (n === undefined) return
  try {
    n.libc.tcflush(0, TCIFLUSH)
  } catch {
    // nothing to do: the process is exiting
  }
}

let discardAtExit = false

/**
 * Discard input still queued on stdin's terminal when the process exits, so
 * none of it reaches the shell. Registered once; does nothing unless stdin
 * is a terminal.
 */
export const discardTerminalInputAtExit = (): void => {
  if (discardAtExit || !isatty(0)) return
  discardAtExit = true
  // Load libc now: an exit handler must not fail on a `dlopen`.
  native()
  process.on("exit", flushTerminalInput)
}
