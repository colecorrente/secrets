/**
 * The platform port for the localhost server. Intake code stays
 * platform-neutral; the CLI provides the Bun implementation (`cli/layers.ts`) and
 * tests provide Node's (`test/support/intake/node-listener.ts`).
 *
 * `listen` must bind `127.0.0.1` on an ephemeral port for the lifetime of the
 * current scope. `IntakeServer` re-checks the bound address and refuses to
 * serve on anything but loopback (fail closed).
 */
import { Context, type Effect, type Scope } from "effect"
import type { HttpServer, HttpServerError } from "effect/http"
import { MAX_INTAKE_HEADER_BYTES } from "../domain/limits.ts"

/** What every implementation must pass to its platform server. */
export const LISTEN = {
  hostname: "127.0.0.1",
  port: 0,
  /** Seconds an idle connection is kept (slow-loris bound). */
  idleTimeoutSeconds: 30,
  /** Bytes; the handler enforces 1 MiB itself, this is the platform's backstop. */
  maxRequestBodyBytes: 2 * 1024 * 1024,
  /**
   * Bytes of request line plus headers. Node: `maxHeaderSize`. Bun has no
   * per-server option; its process-wide limit (`--max-http-header-size`)
   * defaults to exactly this, and the Bun black-box suite asserts that a
   * larger header is refused with 431 (so a Bun upgrade that changes the
   * default fails a test rather than silently widening it).
   */
  maxHeaderBytes: MAX_INTAKE_HEADER_BYTES,
} as const

export interface IntakeListenerService {
  readonly listen: Effect.Effect<
    HttpServer.HttpServer["Service"],
    HttpServerError.ServeError,
    Scope.Scope
  >
}

export class IntakeListener extends Context.Service<IntakeListener, IntakeListenerService>()(
  "secrets/intake/IntakeListener",
) {}
