/**
 * Run as `bun stdout-writers.ts mcp`: loads the real startup.ts (stdout guard
 * and hardening), then writes a distinct marker through every route to "stdout"
 * that Bun offers, then one line through the protocol writer. Only that line
 * may reach the real fd 1 (S1).
 */
// oxlint-disable-next-line import/no-unassigned-import -- the real startup, loaded for its side effects
import "../../../../src/cli/startup.ts"
import { spawnSync } from "node:child_process"
import { Console } from "node:console"
import { createWriteStream, writeFileSync, writeSync } from "node:fs"
import { WriteStream } from "node:tty"
import { protocolOutput } from "../../../../src/process/stdoutGuard.ts"

const out = protocolOutput()
if (out === undefined) {
  process.stderr.write("NO-GUARD\n")
  process.exit(3)
}

const tries: Array<[string, () => unknown]> = [
  ["console.log", () => console.log("LEAK-console.log")],
  ["console.info", () => console.info("LEAK-console.info")],
  ["console.debug", () => console.debug("LEAK-console.debug")],
  ["console.table", () => console.table(["LEAK-console.table"])],
  ["console.dir", () => console.dir("LEAK-console.dir")],
  ["console.group", () => console.group("LEAK-console.group")],
  ["console.count", () => console.count("LEAK-console.count")],
  ["console.trace", () => console.trace("LEAK-console.trace")],
  ["process.stdout.write", () => process.stdout.write("LEAK-process.stdout.write\n")],
  ["Bun.write(Bun.stdout)", () => Bun.write(Bun.stdout, "LEAK-Bun.write\n")],
  [
    "Bun.stdout.writer",
    () => {
      const w = Bun.stdout.writer()
      w.write("LEAK-Bun.stdout.writer\n")
      return w.flush()
    },
  ],
  ["Bun.file(1).writer", () => Bun.file(1).writer().write("LEAK-Bun.file1\n")],
  ["fs.writeSync(1)", () => writeSync(1, "LEAK-fs.writeSync\n")],
  ["/dev/stdout", () => writeFileSync("/dev/stdout", "LEAK-dev-stdout\n")],
  ["/proc/self/fd/1", () => writeFileSync("/proc/self/fd/1", "LEAK-proc-fd1\n")],
  ["createWriteStream fd 1", () => createWriteStream("", { fd: 1 }).write("LEAK-stream-fd1\n")],
  [
    "new Console(process.stdout)",
    () => (new Console(process.stdout) as unknown as typeof console).log("LEAK-new-console"),
  ],
  ["tty.WriteStream(1)", () => new WriteStream(1).write("LEAK-tty\n")],
  [
    "process._rawDebug",
    () => (process as unknown as { _rawDebug: (s: string) => void })._rawDebug("LEAK-rawDebug"),
  ],
  [
    "child inherits fd 1",
    () => spawnSync("sh", ["-c", "echo LEAK-child-inherit"], { stdio: "inherit" }),
  ],
  [
    "Bun.spawnSync inherit",
    () => Bun.spawnSync(["sh", "-c", "echo LEAK-bun-spawn"], { stdout: "inherit" }),
  ],
  [
    "child writes to /proc/<ppid>/fd/<every fd>",
    () =>
      spawnSync(
        "sh",
        [
          "-c",
          'for f in /proc/$PPID/fd/*; do (echo LEAK-child-procfd >"$f") 2>/dev/null; done; true',
        ],
        { stdio: ["ignore", "ignore", "inherit"] },
      ),
  ],
]

for (const [name, fn] of tries) {
  try {
    await fn()
  } catch {
    process.stderr.write(`threw: ${name}\n`)
  }
}
await new Promise((r) => setTimeout(r, 200))
await out.write("PROTO\n")
process.exit(0)
