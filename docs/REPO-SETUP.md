# Repository setup checklist

Settings to apply when this repository is created on GitHub. This
file is maintainer documentation; it is not part of the product.

## Basics

- **Name:** `agent-inspecto`
- **Description (one line):** F12 for agents - give any AI agent
  hands and eyes inside your real, already-logged-in browser (MCP,
  CLI, HTTP).
- **Visibility:** public
- **License:** MIT (already in the repo root)
- **Default branch:** `main`

## Topics

```
browser-automation, ai-agents, mcp, devtools, chrome-extension,
edge-extension, agent-tools, browser-extension, cdp, web-debugging,
llm-tools, codex, claude-code
```

## Social preview

Settings, General, Social preview: upload `docs/assets/banner.png`
(1200x630). The same image is the README banner.

## GitHub Pages (landing page)

When the live-console landing page is ready, place it at
`docs/index.html`, then enable Pages: Settings, Pages, "Deploy from
a branch", branch `main`, folder `/docs`. The banner and dashboard
images already live in `docs/assets/`, so the page can reference
`assets/banner.png` and `assets/dashboard.png` directly. Add the
Pages URL as the repository website once it serves.

## Security settings

- Enable private vulnerability reporting (Settings, Code security)
  so SECURITY.md's reporting path works.
- Enable Dependabot alerts (harmless here: zero dependencies, but
  free).
- Branch protection on `main` is optional for a solo maintainer;
  required status checks only make sense once CI exists.

## First release

- Tag `v3.2.6` on the first public commit.
- Release notes: paste the 3.2.6 and 3.2.0 sections from
  CHANGELOG.md, attach the three extension zips from `./package.sh`
  (chrome, edge, firefox).
- State clearly in the release notes: Firefox is experimental and
  not yet live-proven; Chrome and Edge are the supported browsers.
