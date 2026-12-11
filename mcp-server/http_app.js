import { randomUUID } from "node:crypto";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { createMcpExpressApp } from "@modelcontextprotocol/sdk/server/express.js";
import { isInitializeRequest } from "@modelcontextprotocol/sdk/types.js";
import { createMcpServer } from "./server_core.js";
import { remoteLedgerOptions } from "./ledger_tools.js";

export const MCP_PATH = "/mcp";
const sessionHeader = (value) => (Array.isArray(value) ? value[0] : value);

/** ALLOWED_HOSTS (comma separated) or the local hosts. */
export function allowedHostsFromEnv(env = process.env) {
  return env.ALLOWED_HOSTS
    ? env.ALLOWED_HOSTS.split(",").map((s) => s.trim()).filter(Boolean)
    : ["localhost", "127.0.0.1", "[::1]"];
}

/**
 * The Streamable HTTP app (one MCP server and transport per session). The Ledger tools read the API key and the
 * activation from the headers of each request (`remoteLedgerOptions`): no key is kept by the app or a session.
 * `serverOptions` is passed to createMcpServer (tests inject a fake fetch there).
 */
export function createHttpApp({ allowedHosts = allowedHostsFromEnv(), serverOptions } = {}) {
  const transports = {};
  const options = serverOptions ?? { ledger: remoteLedgerOptions(process.env) };
  const app = createMcpExpressApp({ host: "0.0.0.0", allowedHosts });

  app.post(MCP_PATH, async (req, res) => {
    try {
      const sessionId = sessionHeader(req.headers["mcp-session-id"]);
      let transport;

      if (sessionId && transports[sessionId]) {
        transport = transports[sessionId];
      } else if (!sessionId && isInitializeRequest(req.body)) {
        transport = new StreamableHTTPServerTransport({
          sessionIdGenerator: () => randomUUID(),
          onsessioninitialized: (sid) => {
            transports[sid] = transport;
          },
          enableDnsRebindingProtection: false
        });
        transport.onclose = async () => {
          if (transport?.sessionId) delete transports[transport.sessionId];
        };
        const server = createMcpServer(options);
        await server.connect(transport);
        await transport.handleRequest(req, res, req.body);
        return;
      } else {
        res.status(400).json({
          jsonrpc: "2.0",
          error: { code: -32000, message: "Bad Request: No valid session ID provided" },
          id: null
        });
        return;
      }

      await transport.handleRequest(req, res, req.body);
    } catch (error) {
      if (!res.headersSent) {
        res.status(500).json({
          jsonrpc: "2.0",
          error: { code: -32603, message: "Internal server error" },
          id: null
        });
      }
    }
  });

  app.get(MCP_PATH, async (req, res) => {
    const sessionId = sessionHeader(req.headers["mcp-session-id"]);
    if (!sessionId || !transports[sessionId]) {
      res.status(400).send("Invalid or missing session ID");
      return;
    }
    await transports[sessionId].handleRequest(req, res);
  });

  app.delete(MCP_PATH, async (req, res) => {
    const sessionId = sessionHeader(req.headers["mcp-session-id"]);
    if (!sessionId || !transports[sessionId]) {
      res.status(400).send("Invalid or missing session ID");
      return;
    }
    await transports[sessionId].handleRequest(req, res);
  });

  return { app, transports };
}
