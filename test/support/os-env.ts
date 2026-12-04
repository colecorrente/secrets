/**
 * Environment variables that the operating system's own libraries add to a
 * process after `execve`, so a child that lists `process.env` sees them even
 * though the runner did not pass them (X3/X7).
 *
 * Kept deliberately short and per platform, so the environment checks stay
 * exact everywhere else:
 *
 * - macOS: `__CF_USER_TEXT_ENCODING` (the user's default text encoding and
 *   uid, e.g. `0x1F5:0x0:0x0`). CoreFoundation sets it in its own process
 *   when it initialises and it is missing; Node and Bun link CoreFoundation
 *   on macOS, so every Node or Bun child reports it. Observed on the
 *   GitHub `macos-latest` runner (run 47288142811).
 * - Linux: nothing. Node and Bun started with an empty environment report an
 *   empty `process.env` (checked with `env -i node -e ...`).
 *
 * Not listed: what a shell adds (`PWD`, and with bash `SHLVL` and `_`). The
 * exact-name checks run Node directly, never through a shell; a check that
 * runs a shell must list those itself.
 */
export const OS_INJECTED_ENV: Readonly<Partial<Record<NodeJS.Platform, ReadonlyArray<string>>>> = {
  darwin: ["__CF_USER_TEXT_ENCODING"],
}

/** The names on this platform that the OS may add to a child's environment. */
export const osInjectedEnv = (
  platform: NodeJS.Platform = process.platform,
): ReadonlyArray<string> => OS_INJECTED_ENV[platform] ?? []

/**
 * `names` (a child's `Object.keys(process.env)`) without the names this
 * platform's OS adds by itself. `serverEnv` is the environment the server
 * (or the runner under test) had: an OS-injected name that is also set there
 * is NOT removed, so it cannot hide a value the server passed on.
 */
export const withoutOsInjected = (
  names: ReadonlyArray<string>,
  serverEnv: Readonly<Record<string, string | undefined>>,
  platform: NodeJS.Platform = process.platform,
): Array<string> => {
  const injected = osInjectedEnv(platform)
  return names.filter((n) => !(injected.includes(n) && serverEnv[n] === undefined))
}
