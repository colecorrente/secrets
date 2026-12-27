/**
 * For tests that need `python3`: a pseudo-terminal (`e2e/pty-driver.py`), a
 * probe, or a process that behaves badly. Where it is missing they are skipped
 * and their titles say so, by ending with `ifNoPython` or `ifNoPty`. In CI the
 * file that needs it fails instead: a run there must not pass without them.
 */
import { spawnSync } from "node:child_process"

export const hasPython = spawnSync("python3", ["-c", "pass"]).status === 0
if (!hasPython && (process.env.CI ?? "") !== "") {
  throw new Error("python3 is missing: in CI the tests that need it are not skipped")
}

/** Linux and `python3`: what a pseudo-terminal and the `/proc` probes need. */
export const hasPty = process.platform === "linux" && hasPython

/** Ends the title of a test under `it.runIf(hasPython)`. */
export const ifNoPython = hasPython ? "" : " [SKIPPED: no python3]"

/** Ends the title of a test under `it.runIf(hasPty)`. */
export const ifNoPty = process.platform === "linux" ? ifNoPython : " [SKIPPED: Linux only]"
