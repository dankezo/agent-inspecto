#!/usr/bin/env bash
# Agent Inspecto v3 packaging. Builds three deliverables in the project root:
#   agent-inspecto-chrome.zip    (Chrome, MV3 service worker manifest)
#   agent-inspecto-edge.zip      (Microsoft Edge - identical Chromium package)
#   agent-inspecto-firefox.zip   (Firefox - manifest.firefox.json swapped in
#                                 as manifest.json; background scripts form,
#                                 gecko id; CDP-only features self-report as
#                                 unavailable through sysinfo)
set -euo pipefail
cd "$(dirname "$0")"
rm -f agent-inspecto-chrome.zip agent-inspecto-edge.zip agent-inspecto-firefox.zip \
      agent-inspecto-extension.zip agent-devtools-bridge-extension.zip agent-devtools-bridge-edge.zip
python3 - <<'EOF'
import os, zipfile

def build(out, firefox=False):
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for root, dirs, files in os.walk("extension"):
            for name in files:
                if name == ".DS_Store":
                    continue
                path = os.path.join(root, name)
                arc = os.path.relpath(path, "extension")
                if firefox:
                    if arc == "manifest.json":
                        continue  # replaced below
                    if arc == "manifest.firefox.json":
                        z.write(path, "manifest.json")
                        continue
                z.write(path, arc)

build("agent-inspecto-chrome.zip")
build("agent-inspecto-edge.zip")
build("agent-inspecto-firefox.zip", firefox=True)
print("built chrome, edge, firefox zips")
EOF
echo "Wrote agent-inspecto-chrome.zip, agent-inspecto-edge.zip, agent-inspecto-firefox.zip"
