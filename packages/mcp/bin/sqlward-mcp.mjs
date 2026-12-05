#!/usr/bin/env node
import { startStdioServer } from "../src/server.mjs";

startStdioServer().catch((err) => {
  process.stderr.write(`sqlward-mcp fatal error: ${err?.message || err}\n`);
  process.exit(1);
});
