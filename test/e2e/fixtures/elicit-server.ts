/**
 * TEST-ONLY MCP server that asks the client for input, used to test the
 * harness's elicitation scripting before any real tool elicits.
 *
 * Tool `ask` sends one form elicitation per call and returns what came back
 * (or the error) as text. With ELICIT_TWICE=1 it asks twice per call.
 */
import { Server } from "@modelcontextprotocol/sdk/server/index.js"
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js"
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js"

const server = new Server({ name: "elicit", version: "0.0.0" }, { capabilities: { tools: {} } })

server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [{ name: "ask", inputSchema: { type: "object" } }],
}))

const askOnce = async (): Promise<string> => {
  try {
    const result = await server.elicitInput({
      message: "Run `echo hi`?",
      requestedSchema: {
        type: "object",
        properties: { confirm: { type: "boolean" } },
        required: ["confirm"],
      },
    })
    return JSON.stringify(result)
  } catch (error) {
    return `error: ${error instanceof Error ? error.message : String(error)}`
  }
}

server.setRequestHandler(CallToolRequestSchema, async () => {
  const answers = [await askOnce()]
  if (process.env.ELICIT_TWICE === "1") answers.push(await askOnce())
  return { content: [{ type: "text", text: answers.join("\n") }] }
})

await server.connect(new StdioServerTransport())
