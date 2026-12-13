#!/usr/bin/env bash
# The compact prompt's contract, end to end on a real process: launch
# `<binary> --unlock` (or `--approve`) in a headless cage against a stand-in
# daemon (Python, on a throwaway socket: a set-up LOCKED safe whose master
# password is "mock"), type with wtype, and check the exit code and stdout.
#
#   window/scripts/prompt-check.sh <binary>
#
# Cases: the right password + Enter → 0 (stdout empty); a wrong one, then
# Esc → 1; Esc at once → 1; `--approve`, Esc → 1 and nothing printed. Every
# run: `env -i`, a throwaway HOME and runtime dir, its own session bus,
# nothing of this computer's Safe, daemon, clipboard or desktop reachable.
set -euo pipefail
bin=$(realpath "$1")
command -v wtype >/dev/null || { echo "needs wtype" >&2; exit 1; }
work=$(mktemp -d /tmp/pc.XXXXXX)
trap '[ -n "${PC_KEEP:-}" ] || rm -rf "$work"' EXIT
cat > "$work/safed.py" <<'PY'
import json, os, socket, sys, threading
path = sys.argv[1]
state = {"locked": True}
def status():
    return {"ok": True, "set_up": True, "locked": state["locked"], "read_only": False,
            "place": {"kind": "local", "location": "/x/passwords.kdbx"},
            "unlock_methods": ["password"], "items": None, "version": "check",
            "sync": {"state": "local"}}
def answer(req):
    verb, args = req.get("verb"), req.get("args") or {}
    if verb == "status": return status()
    if verb == "subscribe": return {"ok": True}
    if verb == "unlock":
        if args.get("password") == "mock":
            state["locked"] = False
            return {"ok": True, "items": 0}
        return {"ok": False, "error": "wrong-key", "message": "That password doesn't open the safe."}
    return {"ok": False, "error": "locked", "message": "Safe is locked."}
def serve(conn):
    with conn, conn.makefile("rwb") as f:
        for line in f:
            req = json.loads(line)
            f.write((json.dumps(dict(answer(req), v=1, id=req.get("id"))) + "\n").encode()); f.flush()
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
os.umask(0o177); s.bind(path); s.listen(8)
while True:
    c, _ = s.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
PY
# one case: <name> <expected code> <app args> -- <wtype steps…>
case_run() {
  local name=$1 want=$2; shift 2
  local args=() steps=()
  while [ $# -gt 0 ] && [ "$1" != "--" ]; do args+=("$1"); shift; done
  shift
  steps=("$@")
  local rt="$work/rt-$name"; mkdir -p "$rt" "$work/home"; chmod 700 "$rt"
  env -i HOME="$work/home" PATH=/usr/bin:/bin XDG_RUNTIME_DIR="$rt" WLR_BACKENDS=headless \
    WLR_RENDERER=pixman WLR_LIBINPUT_NO_DEVICES=1 LANG=C.UTF-8 LIBEWE_SCHEME=ewe-dark \
    XDG_CONFIG_HOME="$work/home/.config" XDG_STATE_HOME="$work/home/.state" \
    EWE_SAFE_APPROVE_APP="ssh (from git)" EWE_SAFE_APPROVE_KEY="Test key" \
    WTYPE="$(command -v wtype)" BIN="$bin" SAFED="$work/safed.py" OUT="$work/$name" \
    STEPS="$(IFS='|'; echo "${steps[*]}")" \
    dbus-run-session -- cage -- bash -c '
      python3 -I "$SAFED" "$XDG_RUNTIME_DIR/ewe-safe.sock" & d=$!
      for _ in $(seq 50); do [ -S "$XDG_RUNTIME_DIR/ewe-safe.sock" ] && break; sleep 0.02; done
      "$BIN" "$@" > "$OUT.stdout" 2> "$OUT.stderr" & app=$!
      sleep 1.2
      # a new virtual keyboard loses its first keys while the compositor
      # takes its keymap: a Shift first, which types nothing
      "$WTYPE" -k Shift_L; sleep 0.3
      IFS="|" read -ra steps <<< "$STEPS"
      for s in "${steps[@]}"; do
        case "$s" in key:*) "$WTYPE" -k "${s#key:}" ;; *) "$WTYPE" "$s" ;; esac
        sleep 0.4
      done
      for _ in $(seq 50); do kill -0 $app 2>/dev/null || break; sleep 0.1; done
      if kill -0 $app 2>/dev/null; then echo still > "$OUT.code"; kill $app; else wait $app; echo $? > "$OUT.code"; fi
      kill $d 2>/dev/null || true
    ' prompt-check "${args[@]}" > "$work/$name.cage" 2>&1 || true
  local got; got=$(cat "$work/$name.code" 2>/dev/null || echo none)
  local out; out=$(cat "$work/$name.stdout" 2>/dev/null || true)
  if [ "$got" = "$want" ]; then echo "ok    $name: exit $got, stdout '${out}'"; else echo "FAIL  $name: exit $got (want $want), stdout '${out}'"; fi
}
case_run unlock-right 0 --unlock -- mock key:Return
case_run unlock-wrong-then-esc 1 --unlock -- nope key:Return key:Escape
case_run unlock-esc 1 --unlock -- key:Escape
case_run approve-esc 1 --approve -- key:Escape
