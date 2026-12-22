#!/usr/bin/env bash
# Launches the native Discord "Phoenix" client with drover.so preloaded,
# so its TCP goes through your configured proxy and its voice UDP gets
# the discovery-packet decoy trick. Linux equivalent of running
# discord.exe through the Windows drover shim.
#
# Usage:
#   ./launch-drover.sh                     # auto-detect install, launch
#   ./launch-drover.sh /path/to/executable # launch a specific binary
#   DISCORD_ROOT=/opt/discord ./launch-drover.sh
#
# Config lives in ~/.config/drover/drover.ini (same [drover] proxy= key
# as the Windows version) or env vars DROVER_PROXY / DROVER_PACKET.
# Set DROVER_DEBUG=1 for diagnostic logging on stderr.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SO_PATH="$SCRIPT_DIR/drover.so"

if [[ ! -f "$SO_PATH" ]]; then
  echo "drover.so not found next to this script - run 'make' first." >&2
  exit 1
fi

find_phoenix_executable() {
  local root="$1"
  [[ -d "$root" ]] || return 1

  local phoenix_dir
  phoenix_dir="$(find "$root" -maxdepth 2 -type d -name 'phoenix-*' 2>/dev/null | sort -V | tail -n1)"
  [[ -n "$phoenix_dir" ]] || return 1

  # Prefer an executable whose name matches the known Discord binary names,
  # falling back to the largest executable file in the folder (Electron/
  # app- folders use a similarly-named native binary as their main entry
  # point; Phoenix folders are expected to follow the same convention).
  local candidate
  candidate="$(find "$phoenix_dir" -maxdepth 1 -type f \( -iname 'discord' -o -iname 'discordcanary' \
    -o -iname 'discordptb' -o -iname 'discord-phoenix' \) -perm -u+x 2>/dev/null | head -n1)"
  if [[ -z "$candidate" ]]; then
    candidate="$(find "$phoenix_dir" -maxdepth 1 -type f -perm -u+x -printf '%s %p\n' 2>/dev/null \
      | sort -rn | head -n1 | cut -d' ' -f2-)"
  fi
  [[ -n "$candidate" ]] && echo "$candidate"
}

TARGET="${1:-}"

if [[ -z "$TARGET" ]]; then
  CANDIDATE_ROOTS=(
    "${DISCORD_ROOT:-}"
    "$HOME/.config/discord"
    "$HOME/.config/discordcanary"
    "$HOME/.config/discordptb"
    "$HOME/.var/app/com.discordapp.Discord/config/discord"
    "/usr/share/discord"
    "/opt/discord"
    "/opt/Discord"
  )
  for root in "${CANDIDATE_ROOTS[@]}"; do
    [[ -n "$root" ]] || continue
    if found="$(find_phoenix_executable "$root")"; then
      TARGET="$found"
      break
    fi
  done
fi

if [[ -z "$TARGET" ]]; then
  echo "Could not auto-detect a phoenix-* Discord install." >&2
  echo "Pass the executable path directly: $0 /path/to/phoenix-x.y.z/discord" >&2
  exit 1
fi

echo "Launching: $TARGET"
echo "Preloading: $SO_PATH"

export LD_PRELOAD="$SO_PATH${LD_PRELOAD:+:$LD_PRELOAD}"
exec "$TARGET" "${@:2}"
