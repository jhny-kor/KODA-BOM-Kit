#!/bin/bash
# Accept the same arguments as gh release create. Run from the checkout
# containing dist/releases/vX.Y.Z, even if the build used a separate clone.
set -euo pipefail
cd "$(dirname "$0")/.."
if ! [[ "${1:-}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo 'Usage: scripts/publish-release.sh vX.Y.Z [gh release create arguments]' >&2
  exit 2
fi
gh release create "$@"
python3 -I scripts/retain-latest-release.py "$1"
