/**
 * Red-team support for the intake suites: an attacker's web page on another
 * loopback port. The real intake server itself comes from
 * `startTarget(runtime, { page: "real" })` in test/support/intake/harness.ts.
 */
import { createServer, type Server } from "node:http"
import type { AddressInfo } from "node:net"

/** A plain HTTP server on 127.0.0.1 serving one attacker page (another port: same-site, cross-origin). */
export const startAttackerSite = async (
  html: string,
): Promise<{ readonly url: string; readonly close: () => Promise<void> }> => {
  const server: Server = createServer((request, response) => {
    if (request.url === "/") {
      response.writeHead(200, { "Content-Type": "text/html; charset=utf-8" })
      response.end(html)
    } else {
      response.writeHead(204)
      response.end()
    }
  })
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve))
  const { port } = server.address() as AddressInfo
  return {
    url: `http://127.0.0.1:${port}/`,
    close: () =>
      new Promise((resolve) => {
        server.closeAllConnections()
        server.close(() => resolve())
      }),
  }
}
