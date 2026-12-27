/**
 * Bun runtime variables that must not be set when the server starts (X8).
 * Each of these is read by the Bun runtime itself, in the compiled
 * binary too, before or outside our code:
 *
 * - `BUN_OPTIONS`: extra command-line options for the runtime. `--preload`
 *   runs foreign code inside the server before hardening; `--inspect*` opens
 *   a debugger; `--define`, `--env-file`, `--config` and others change what
 *   the server runs or reads.
 * - `BUN_INSPECT`, `BUN_INSPECT_CONNECT_TO`, `BUN_INSPECT_NOTIFY`,
 *   `BUN_INSPECT_PRELOAD` (prefix `BUN_INSPECT`): a WebSocket debugger is
 *   listening (or connecting out) before any of our code runs. Anything that
 *   reaches it evaluates code inside the server.
 * - `BUN_JSC_*`: JavaScriptCore VM options (JIT, GC, `useDollarVM`, dumps of
 *   compiled code and options to stdio before the stdout guard is in place).
 * - `BUN_RUNTIME_TRANSPILER_CACHE_PATH`: where Bun reads cached transpiled
 *   modules from (source entrypoint); a planted cache entry is code.
 * - `NODE_PATH`: extra module search path. The compiled binary resolves a
 *   `require` of a module it does not embed through it (tested), so it
 *   redirects module resolution to a directory someone else may control.
 *
 * Checked and ignored by the compiled binary, so not refused: `.env*`,
 * `bunfig.toml` (cwd, home, XDG config), `tsconfig.json`, `package.json`,
 * `node_modules/` (built with the `--no-compile-autoload-*` flags),
 * `NODE_OPTIONS` and `NODE_COMPILE_CACHE` (Bun keeps compiled code there only
 * when it runs from source). Not refusable: `BUN_BE_BUN=1` makes the binary act as the
 * `bun` CLI, so our code never runs at all (it then serves no MCP either).
 *
 * The debugger is already listening when this check runs, so the only safe
 * response is to exit at once. A variable set to the empty string is
 * ignored by Bun and allowed here, so a user can clear an inherited value in
 * an MCP client's configuration (`"env": { "NODE_PATH": "" }`).
 */

/** Exact names refused when set to a non-empty value. */
export const REFUSED_NAMES: ReadonlyArray<string> = [
  "BUN_OPTIONS",
  "BUN_RUNTIME_TRANSPILER_CACHE_PATH",
  "NODE_PATH",
]

/** Name prefixes refused when set to a non-empty value. */
export const REFUSED_PREFIXES: ReadonlyArray<string> = ["BUN_INSPECT", "BUN_JSC_"]

const refusedLabel = (name: string): string | undefined => {
  if (REFUSED_NAMES.includes(name)) return name
  for (const prefix of REFUSED_PREFIXES) {
    if (name.startsWith(prefix)) return prefix === "BUN_JSC_" ? "BUN_JSC_*" : "BUN_INSPECT*"
  }
  return undefined
}

/**
 * The refused variables present in `env`, as fixed labels (a prefix family
 * is reported as `BUN_JSC_*`/`BUN_INSPECT*`, never with the actual name,
 * which is not ours to print). Sorted, without duplicates.
 */
export const refusedRuntimeVariables = (
  env: Readonly<Record<string, string | undefined>>,
): ReadonlyArray<string> => {
  const found = new Set<string>()
  for (const [name, value] of Object.entries(env)) {
    if (value === undefined || value === "") continue
    const label = refusedLabel(name)
    if (label !== undefined) found.add(label)
  }
  return [...found].sort()
}

/** The fixed stderr text for a refusal. */
export const refusalMessage = (labels: ReadonlyArray<string>): string =>
  `refusing to start: ${labels.join(", ")} ${labels.length === 1 ? "is" : "are"} set. ` +
  "These Bun runtime variables can open a debugger, load code into the server or change " +
  "where it loads modules from. Unset them (or set them to an empty value) in the " +
  "environment that starts secrets, for example the MCP client's server configuration."
