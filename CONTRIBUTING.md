# Contributing to Agent Inspecto

Thanks for helping. Inspecto is deliberately small: Python standard
library only, no build step, no dependencies. Keep it that way.

## Ground rules

- **Zero dependencies.** Relay, CLI and MCP server run on a stock
  Python 3. Extension code is plain JS, no bundler.
- **Security first.** A token is full browser control. Any change that
  widens what a token can do, weakens origin scoping, or logs payloads
  needs a clear justification in the PR description.
- **Fail safe.** Features that can break the owner's browsing (proxy,
  intercept rules) must default off and recover on their own.
- **Honest capability reporting.** If a feature does not work on a
  browser, `sysinfo` must say so instead of failing silently.

## Development

```bash
# run the relay locally
cd relay && BRIDGE_TOKEN=dev-token python3 server.py

# load extension/ unpacked in Chrome/Edge, point it at
# http://127.0.0.1:8791 with token dev-token

# drive it
BRIDGE_TOKEN=dev-token python3 client/bridge.py tabs
```

## Tests

Every change ships with tests. The suite is fast and dependency-free:

```bash
tests/run_all.sh
```

- Relay behavior: `tests/relay/test_relay.py`
- Extension behavior: `tests/ext/test_extension.js` (harness in
  `tests/ext/harness.js`)
- `tests/mutation_check.py` verifies the tests actually catch
  regressions - if your change makes a mutation survive, add a test.
- `tools/qa_gate.py` is the release gate; it must pass before a
  version bump.

Bug fixes should include a failing test first, then the fix. Read
`tests/FINDINGS.md` for the failure modes already paid for.

## Pull requests

- One logical change per PR, small and self-contained.
- Describe what changed, why, and how you verified it (test output,
  manual browser check - say which browser and version).
- Update `AGENT_GUIDE.md` and `AGENTS.md` when the command contract
  changes; agents read those files as their manual.
- Plain hyphens only in docs and code comments, no em-dashes.

## Reporting security issues

If you find a way for a scoped token to escape its allowlist, or for
anything without a token to reach the extension, please open a GitHub
issue with the details marked as security-sensitive in the title, or
contact the maintainer directly if you prefer not to post publicly.
Do not include real tokens or personal browsing data in reports.
