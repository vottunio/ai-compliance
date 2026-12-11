#!/usr/bin/env node
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createMcpServer } from "./server_core.js";
import { stdioLedgerOptions } from "./ledger_tools.js";

// AI Ledger tools: VOTTUN_LEDGER_API_KEY, VOTTUN_ACTIVATION_ID and optional VOTTUN_LEDGER_BASE_URL (read once here).
const server = createMcpServer({ ledger: stdioLedgerOptions(process.env) });
const transport = new StdioServerTransport();
await server.connect(transport);
console.error("MCP stdio server is running...");
