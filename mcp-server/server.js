import { allowedHostsFromEnv, createHttpApp, MCP_PATH } from "./http_app.js";
import { remoteLedgerOptions } from "./ledger_tools.js";

const PORT = Number(process.env.PORT || 3001);

const { app } = createHttpApp({
  allowedHosts: allowedHostsFromEnv(process.env),
  serverOptions: { ledger: remoteLedgerOptions(process.env) }
});

const httpServer = app.listen(PORT, (error) => {
  if (error) {
    console.error("Failed to start Streamable HTTP MCP server:", error);
    process.exit(1);
  }
  console.log(`MCP Streamable HTTP server listening on :${httpServer.address().port}${MCP_PATH}`);
});
