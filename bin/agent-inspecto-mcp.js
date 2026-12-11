#!/usr/bin/env node
// Agent Inspecto MCP server launcher (stdio). The server itself is
// mcp/server.py (Python 3, zero dependencies); this wrapper only
// forwards to it so MCP clients can run `npx -y agent-inspecto-mcp`
// or `npx -y -p agent-inspecto agent-inspecto-mcp`.
"use strict";
const { spawn } = require("child_process");
const path = require("path");

const script = path.join(__dirname, "..", "mcp", "server.py");
const child = spawn("python3", [script, ...process.argv.slice(2)], {
  stdio: "inherit",
  env: process.env,
});
child.on("error", (err) => {
  console.error(
    "agent-inspecto-mcp: could not start python3 (" + err.message + ").\n" +
      "Agent Inspecto needs Python 3 on PATH. Install it, then retry.\n" +
      "Docs: https://github.com/dankezo/agent-inspecto"
  );
  process.exit(2);
});
child.on("close", (code, signal) => {
  if (signal) process.kill(process.pid, signal);
  else process.exit(code === null ? 1 : code);
});
