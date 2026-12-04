/**
 * The Bun implementation of `IntakeListener`, for the shipped binary.
 *
 * Kept out of `index.ts` so that code running under Node (Vitest) never loads
 * `@effect/platform-bun`. The CLI provides `layerBun`.
 */
import { BunHttpServer } from "@effect/platform-bun"
import { Layer } from "effect"
import { IntakeListener, LISTEN } from "./IntakeListener.ts"

export const layerBun: Layer.Layer<IntakeListener> = Layer.succeed(
  IntakeListener,
  IntakeListener.of({
    listen: BunHttpServer.make({
      hostname: LISTEN.hostname,
      port: LISTEN.port,
      // Bun's own defaults are 0 (no idle timeout, via Effect) and 128 MiB.
      idleTimeout: LISTEN.idleTimeoutSeconds,
      maxRequestBodySize: LISTEN.maxRequestBodyBytes,
      // The server stops only after the latest expiry of every URL it handed
      // out (or when the process exits); a request still in flight then has
      // nothing left to do. LISTEN.maxHeaderBytes cannot be passed here: see
      // its comment (Bun's process-wide default is the same 16 KiB).
      gracefulShutdownTimeout: "1 second",
    }),
  }),
)
