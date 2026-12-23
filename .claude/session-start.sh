#!/usr/bin/env bash
# SessionStart hook: put srv on PATH and tell Claude whether the server key works,
# so a session on this repo is connected to the owner's server from the first message.
DIR="${CLAUDE_PROJECT_DIR:-$(cd "$(dirname "$0")/.." && pwd)}"
chmod +x "$DIR/srv" 2>/dev/null || true
ln -sf "$DIR/srv" /usr/local/bin/srv 2>/dev/null || true

if [ -z "${FATLLM_KEY:-}" ] && [ ! -s "$HOME/.fatllm-key" ]; then
  echo "FATLLM: no server key yet. When the user pastes one (a line with https://.../fat_...), run: ./srv key '<that line>'"
  exit 0
fi
# this hook has 60 seconds: an unreachable hub must still end with the hint below
export SRV_TRIES=1 SRV_CONNECT=8
limit=(); if command -v timeout >/dev/null 2>&1; then limit=(timeout "${FATLLM_HOOK_SECONDS:-45}"); fi
if out="$(${limit[@]+"${limit[@]}"} "$DIR/srv" servers 2>&1)"; then
  echo "FATLLM: connected to the owner's hub. Run commands with ./srv (hub) or ./srv --on NAME (another"
  echo "server); see CLAUDE.md. Servers:"
  printf '%s\n' "$out" | head -30
else
  echo "FATLLM: a key is set but the server did not answer:"
  printf '%s\n' "$out" | tail -3
  echo "A proxy 403 means the cloud environment's network policy blocks the host (tell the user to set Network access to Full)."
  echo "Otherwise ask the user to run 'fatllm status' on the hub."
fi
exit 0
