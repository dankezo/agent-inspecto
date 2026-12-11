# MCP registry submission

`server.json` at the repository root is the MCP registry metadata
for Agent Inspecto:

- Name: `io.github.dankezo/agent-inspecto` (GitHub-namespace name;
  ownership is proven by the `mcpName` field in `package.json` of
  the published npm package `agent-inspecto`).
- Package: npm `agent-inspecto`, stdio transport, launched with
  `npx -y -p agent-inspecto agent-inspecto-mcp`.
- Environment: `BRIDGE_TOKEN` (required, secret), `BRIDGE_URL`
  (default `http://127.0.0.1:8791`).

## Remaining submit steps (maintainer)

The registry publish flow needs the maintainer's own GitHub auth, so
it is not automated from CI or an agent session:

1. Install the publisher CLI from the MCP registry project
   (`mcp-publisher`, see https://github.com/modelcontextprotocol/registry).
2. From the repository root: `mcp-publisher login github` and
   complete the device-code login as `dankezo`.
3. `mcp-publisher publish` - it reads `./server.json`, validates it
   against the schema, checks the npm package carries the matching
   `mcpName`, and registers the server.
4. Verify the listing appears in the registry search for
   `agent-inspecto`, then link it from the README.

Bump `version` in both `package.json` and `server.json` together on
every release, and publish npm before re-running `mcp-publisher
publish`, or validation will reject the version mismatch.
