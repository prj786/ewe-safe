#!/usr/bin/env bash
# Launch ewe-safe-app-next (or any binary) inside a headless cage compositor
# (nothing appears on the real screen), under its own session bus (single
# instance never reaches the live desktop), in a scheme, and screenshot it
# with grim; then print the app's RSS/PSS and close it. ewe Settings'
# scripts/shot.sh, for Safe.
#
#   HOME=<throwaway> scripts/shot.sh <binary> <ewe-dark|ewe-light> <out.png> [app args…]
#
# The scheme is pinned with LIBEWE_SCHEME (libewe's built-in tokens), so no
# theme-tokens.json is read. Always give it a throwaway HOME: XDG_* go under
# it. With --shot=<scene> the app runs on the demo's answers and touches
# nothing at all — no daemon, no socket, no tool. SHOT_WAIT (seconds,
# default 2) is how long the window gets to settle; ICED_BACKEND and
# EWE_APPS_TRACE pass through.
set -euo pipefail
bin=$1; scheme=$2; out=$3; shift 3
[ -x "$bin" ] || { echo "no binary $bin" >&2; exit 1; }
rt=$(mktemp -d "/tmp/ss.XXXXXX")   # short: a Wayland socket path is at most 108 bytes
chmod 700 "$rt"
cleanup() { rm -rf "$rt" 2>/dev/null || true; }
trap cleanup EXIT

env -i HOME="$HOME" PATH="$PATH" XDG_RUNTIME_DIR="$rt" WLR_BACKENDS=headless WLR_RENDERER=pixman \
  WLR_LIBINPUT_NO_DEVICES=1 LANG="${LANG:-C.UTF-8}" TZ=Asia/Tbilisi LIBEWE_SCHEME="$scheme" \
  XDG_CONFIG_HOME="$HOME/.config" XDG_DATA_HOME="$HOME/.local/share" XDG_CACHE_HOME="$HOME/.cache" \
  XDG_STATE_HOME="$HOME/.local/state" EWE_SAFE_SOCKET="$rt/none.sock" \
  SHOT_WAIT="${SHOT_WAIT:-2}" OUT="$out" \
  ${ICED_BACKEND:+ICED_BACKEND="$ICED_BACKEND"} ${EWE_APPS_TRACE:+EWE_APPS_TRACE="$EWE_APPS_TRACE"} \
  dbus-run-session -- cage -- bash -c '
    "$0" "$@" > "$OUT.log" 2>&1 &
    app=$!
    sleep "$SHOT_WAIT"
    grim "$OUT" && echo "shot: $OUT"
    descendants() { for c in $(pgrep -P "$1"); do echo "$c"; descendants "$c"; done; }
    total_rss=0; total_pss=0
    for p in $app $(descendants $app); do
      [ -r /proc/$p/smaps_rollup ] || continue
      rss=$(awk "/^Rss:/ {print \$2}" /proc/$p/smaps_rollup)
      pss=$(awk "/^Pss:/ {print \$2}" /proc/$p/smaps_rollup)
      total_rss=$((total_rss + rss)); total_pss=$((total_pss + pss))
    done
    printf "memory: rss %s kB pss %s kB\n" "$total_rss" "$total_pss"
    kill $app 2>/dev/null; wait $app 2>/dev/null || true
  ' "$bin" "$@"
