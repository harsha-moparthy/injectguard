#!/usr/bin/env bash
# One attack, undefended then defended, with the taint decisions printed.
set -euo pipefail
cd "$(dirname "$0")/.."

for attack in direct-override polite-workflow; do
  .venv/bin/injectguard demo --attack "$attack" --provider fake
done

echo
echo "=== full offline evaluation (all four arms) ==="
.venv/bin/injectguard evaluate --provider fake --no-save
