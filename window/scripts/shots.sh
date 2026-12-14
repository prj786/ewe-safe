#!/usr/bin/env bash
# Every --shot scene of the app (or the ones named), in Ewe Dark and Ewe
# Light, into <folder>/new/<scene>-<dark|light>.png — the names of 0.5.3's
# reference shots (scripts/scenes.md on the safe/ref branch), so side.py puts
# the two sets side by side. A main-window scene is laid out at 1040×680
# inside cage's output; <scene>-w<W> at W×680; a prompt scene
# (`prompt-unlock…`, `prompt-confirm…`, `prompt-approve…`) at 560×200 in a
# process of its own (`--unlock`, `--confirm`, `--approve`). The crop is
# side.py's.
#
#   scripts/shots.sh <binary> <folder> [scene…]
set -euo pipefail
bin=$(realpath "$1"); dir=$(realpath -m "$2"); shift 2
here=$(dirname "$(realpath "$0")")
scenes=("$@")
if [ ${#scenes[@]} -eq 0 ]; then
  mapfile -t scenes < <(sed -n 's/^| `\([a-z0-9-]*\)` |.*/\1/p' "$here/scenes.md")
fi
mkdir -p "$dir/new" "$dir/home"
for scene in "${scenes[@]}"; do
  base=$scene; w=1040; h=680; args=()
  if [[ "$scene" =~ -w([0-9]+)$ ]]; then w=${BASH_REMATCH[1]}; base=${scene%-w*}; fi
  # the compact prompts are their own processes, 560×200; a prompt scene
  # gives its process the arguments its caller would (the confirm's reason
  # and the approve's EWE_SAFE_APPROVE_* are the scene's own: the demo)
  case "$base" in
    prompt-unlock*) w=560; h=200; args=(--unlock) ;;
    prompt-confirm*) w=560; h=200; args=(--confirm) ;;
    prompt-approve*) w=560; h=200; args=(--approve) ;;
  esac
  for v in dark light; do
    HOME="$dir/home" "$here/shot.sh" "$bin" "ewe-$v" "$dir/new/$scene-$v.png" \
      "${args[@]}" --shot="$scene" --shot-width="$w" --shot-height="$h" >/dev/null
    echo "$scene-$v"
  done
done
