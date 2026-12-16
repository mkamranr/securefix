#!/usr/bin/env bash
# Packs git history into one file (a git bundle) to carry into the air-gapped network and push to the internal GitLab:
#   dist/<name>.bundle and dist/<name>.bundle.sha256
#
# Usage: scripts/export-source.sh <name> <refs...>
#   whole repo:       scripts/export-source.sh securefix-1.2.0-p14 main feature/analyze-selected v1.2.0
#   later, new work:  scripts/export-source.sh securefix-1.2.0-p15 main..feature/next-change
# In the air gap: git clone <name>.bundle (first time), or git fetch <name>.bundle <branch>:<branch>.
# See docs/deployment.md, "Automatic deploy with GitLab CI/CD".
set -euo pipefail
cd "$(dirname "$0")/.."
name="${1:?Usage: scripts/export-source.sh <name> <refs...>}"; shift
(( $# )) || { echo "Name the branches or tags to include, e.g. main feature/x v1.2.0"; exit 1; }
[[ -z "$(git status --porcelain)" ]] || echo "Note: uncommitted changes are not included; commit them first."
mkdir -p dist
git bundle create "dist/${name}.bundle" "$@"
git bundle verify "dist/${name}.bundle" >/dev/null
(cd dist && sha256sum "${name}.bundle" > "${name}.bundle.sha256")
echo
echo "Bundle: dist/${name}.bundle ($(du -h "dist/${name}.bundle" | cut -f1)), contains:"
git bundle list-heads "dist/${name}.bundle" | sed 's/^/  /'
