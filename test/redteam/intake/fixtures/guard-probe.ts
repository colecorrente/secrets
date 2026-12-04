/**
 * Runs under Bun or Node: installs the CLI's stdout guard, then calls every
 * console method a dependency (or Effect's `Console` service) might use.
 * The test asserts that nothing reached stdout.
 */
import { guardStdout } from "../../../../src/process/stdoutGuard.ts"

guardStdout()
const c = console as unknown as Record<string, (...args: Array<unknown>) => void>
c.count?.("PROBE-count")
c.countReset?.("PROBE-count")
c.group?.("PROBE-group")
c.groupEnd?.()
c.groupCollapsed?.("PROBE-groupCollapsed")
c.groupEnd?.()
c.dirxml?.("PROBE-dirxml")
c.assert?.(false, "PROBE-assert")
c.time?.("PROBE-time")
c.timeLog?.("PROBE-time", "PROBE-timeLog")
c.timeEnd?.("PROBE-time")
c.table?.(["PROBE-table"])
c.trace?.("PROBE-trace")
c.log?.("PROBE-log")
c.info?.("PROBE-info")
c.debug?.("PROBE-debug")
c.warn?.("PROBE-warn")
c.dir?.("PROBE-dir")
