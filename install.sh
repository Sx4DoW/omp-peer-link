#!/usr/bin/env bash
# Links this checkout into omp's extension dir and seeds the config if missing.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
mkdir -p "$HOME/.omp/agent/extensions" "$HOME/.agents"
ln -sfn "$here" "$HOME/.omp/agent/extensions/peer-link"
cfg="$HOME/.agents/peer-link.json"
if [ ! -e "$cfg" ]; then
  cp "$here/peer-link.example.json" "$cfg"
  chmod 600 "$cfg"
  echo "Created $cfg: edit self, bind, token, peers."
fi
echo "Linked. Restart omp."
