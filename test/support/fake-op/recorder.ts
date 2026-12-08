/**
 * Argv recorder for the live contract run (`SECRETS_LIVE_OP=1`): runs the
 * real `op` (`OP_RECORDER_TARGET`) with inherited stdio and appends one
 * `LogRecord` per invocation to `FAKE_OP_LOG`. Stdin is passed through, not
 * recorded (it holds real template JSON), so `stdin` is always null here.
 *
 * Plain TypeScript with `node:` imports only; run by the shim that
 * `setupOpRecorder()` writes.
 */
import { spawnSync } from "node:child_process"
import { appendFileSync } from "node:fs"

const target = process.env.OP_RECORDER_TARGET
const log = process.env.FAKE_OP_LOG
const argv = process.argv.slice(2)
if (target === undefined || target === "") {
  process.stderr.write("op recorder: OP_RECORDER_TARGET is not set\n")
  process.exit(99)
}
// The target does not inherit the log: a fake `op` would otherwise append to it too.
const { FAKE_OP_LOG: _log, ...targetEnv } = process.env
const result = spawnSync(target, argv, { stdio: "inherit", env: targetEnv })
const exitCode = result.status ?? 98
if (log !== undefined && log !== "") {
  const opEnv = Object.keys(process.env)
    .filter((k) => k.startsWith("OP_") && k !== "OP_RECORDER_TARGET")
    .sort()
  appendFileSync(log, `${JSON.stringify({ argv, stdin: null, opEnv, exitCode })}\n`)
}
process.exit(exitCode)
