# Agent Inspecto v3.2.6 - F12 for agents

First public release. Agent Inspecto gives any AI agent - Codex,
Claude Code, or any other harness - DevTools-grade eyes and hands
inside your real, logged-in browser: open tabs, live sessions,
network capture, console, cookies, storage, request replay.

Live console demo: https://dankezo.github.io/agent-inspecto/
Repository: https://github.com/dankezo/agent-inspecto

## Highlights

- **pack** - one-shot evidence pack for a tab: netlog with bodies,
  WebSocket frames, console, storage, cookies, snapshot, egress.
- **scan** - quick recon of a tab: stack hints, storage, cookies,
  capture counts.
- **replay** - re-issue a request with fetch() in the page context,
  riding the page's live session.
- **rules + intercept** - persistent and one-shot request
  interception (modify, block, pass).
- **tabs / tabs_create** - see and open tabs; target by origin, tab
  id, or URL substring.
- **cookies / storage / har / snapshot** - the DevTools panels, as
  data your agent can read.
- **One named token per agent**, optionally origin-scoped, with an
  audit log and a global pause switch in the extension popup.
- **Agent-agnostic**: MCP stdio server (22 tools), CLI, or plain
  HTTP. `AGENTS.md` and `skills/agent-inspecto/SKILL.md` teach any
  agent the contract and the safety rules.
- **Zero dependencies**: relay, CLI, and MCP server are Python 3
  standard library only. Extension is plain MV3.

## Install

Extension + relay (the part that lives in your browser):

1. Download `agent-inspecto-chrome.zip` (or `-edge.zip`; Firefox is
   experimental, `-firefox.zip`) from this release, unzip it.
2. `chrome://extensions` -> Developer mode -> Load unpacked -> the
   unzipped folder.
3. Run the relay from a clone:

   ```bash
   git clone https://github.com/dankezo/agent-inspecto
   cd agent-inspecto/relay
   BRIDGE_TOKEN=$(openssl rand -hex 24) python3 server.py
   ```

4. Click the Inspecto icon, set the relay URL
   (`http://127.0.0.1:8791`) and paste your token.

Agent side, no clone needed:

```bash
export BRIDGE_URL="http://127.0.0.1:8791"
export BRIDGE_TOKEN="YOUR_TOKEN"
npx -y agent-inspecto tabs
npx -y agent-inspecto pack --origin example.com
```

MCP clients:

```json
{
  "mcpServers": {
    "agent-inspecto": {
      "command": "npx",
      "args": ["-y", "-p", "agent-inspecto", "agent-inspecto-mcp"],
      "env": {
        "BRIDGE_URL": "http://127.0.0.1:8791",
        "BRIDGE_TOKEN": "YOUR_TOKEN"
      }
    }
  }
}
```

npm: https://www.npmjs.com/package/agent-inspecto

## Security, plainly

A valid token is full control of your browser. `eval` runs arbitrary
JavaScript in any open tab with that tab's logged-in session. Only
install Inspecto on your own machine, one token per agent, scope
tokens to the origins they need, never expose the relay to the
internet without authentication in front of it, and use the pause
switch whenever agents should not act. Full notes in `SECURITY.md`.

## Known limits in 3.2.6

- Firefox package is experimental, not yet live-proven.
- The relay is effectively single-threaded; heavy parallel command
  bursts queue up.
- No remote tab-close command yet; agents should close tabs they
  open through the page or leave them for the owner.
- The browser and extension must be awake; a sleeping browser means
  commands time out until it wakes.

## Roadmap

- Remote tab close and full tab lifecycle
- Heartbeat self-healing
- Multi-instance routing (two logged-in roles, one agent)
- Firefox live support

MIT licensed. Fork it, ship it, tell us what broke.
