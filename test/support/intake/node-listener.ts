/**
 * The Node implementation of `IntakeListener`, for tests (Vitest runs on
 * Node). The shipped binary uses `intakeListenerBun` in `src/cli/layers.ts`.
 */
import { createServer } from "node:http"
import { NodeHttpServer } from "@effect/platform-node"
import { Layer } from "effect"
import { IntakeListener, LISTEN } from "../../../src/intake/IntakeListener.ts"

export const layerNode: Layer.Layer<IntakeListener> = Layer.succeed(
  IntakeListener,
  IntakeListener.of({
    listen: NodeHttpServer.make(
      () =>
        createServer({
          maxHeaderSize: LISTEN.maxHeaderBytes,
          requestTimeout: LISTEN.idleTimeoutSeconds * 1000,
          headersTimeout: 10_000,
          keepAliveTimeout: 5_000,
        }),
      { host: LISTEN.hostname, port: LISTEN.port, gracefulShutdownTimeout: "1 second" },
    ),
  }),
)
