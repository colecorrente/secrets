/**
 * In MCP stdio mode stdout belongs to the protocol. Route every `console`
 * method to stderr so a stray log call (ours or a dependency's) cannot
 * corrupt the stream. The MCP transport writes to `process.stdout` directly
 * and is unaffected.
 */
export const guardStdout = (): void => {
  const c = globalThis.console
  const toStderr = c.error.bind(c)
  c.log = toStderr
  c.info = toStderr
  c.debug = toStderr
  c.warn = toStderr
  c.trace = toStderr
  c.dir = toStderr
  c.table = toStderr
}
