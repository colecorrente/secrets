/**
 * Which channel a client gets for a secret form, from the capabilities it
 * declared (I5, I8). Fails closed: anything not declared exactly as expected
 * counts as not supported.
 *
 * - `app`: the client declared the MCP Apps extension
 *   (`capabilities.extensions["io.modelcontextprotocol/ui"].mimeTypes`
 *   includes `text/html;profile=mcp-app`);
 * - `url`: otherwise, the client declared URL-mode elicitation;
 * - `none`: neither. The caller tells the user how to add the item in their
 *   password manager themselves and creates nothing.
 */
import { isPlainObject } from "../../domain/guards.ts"
import { INTAKE_APP_MIME_TYPE } from "../../ui/index.ts"

/** The MCP Apps extension identifier (ext-apps, stable 2026-01-26). */
export const MCP_APPS_EXTENSION = "io.modelcontextprotocol/ui"

/** The client declared the MCP Apps extension with our MIME type. */
export const supportsMcpApps = (capabilities: unknown): boolean => {
  if (!isPlainObject(capabilities)) return false
  const extensions = capabilities.extensions
  if (!isPlainObject(extensions)) return false
  const ui = extensions[MCP_APPS_EXTENSION]
  if (!isPlainObject(ui)) return false
  const mimeTypes = ui.mimeTypes
  return Array.isArray(mimeTypes) && mimeTypes.includes(INTAKE_APP_MIME_TYPE)
}

/** The client declared URL-mode elicitation (MCP 2025-11-25). */
export const supportsUrlElicitation = (capabilities: unknown): boolean => {
  if (!isPlainObject(capabilities)) return false
  const elicitation = capabilities.elicitation
  return isPlainObject(elicitation) && isPlainObject(elicitation.url)
}

export type Channel = "app" | "url" | "none"

export const channelFor = (capabilities: unknown): Channel =>
  supportsMcpApps(capabilities) ? "app" : supportsUrlElicitation(capabilities) ? "url" : "none"
