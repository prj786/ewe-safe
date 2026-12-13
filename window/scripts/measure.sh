#!/usr/bin/env bash
# How fast a build of Safe's window paints, how much memory it holds once it
# has, and — for a compact prompt — how soon typing lands in its password
# field. Works for any build that takes Safe's flags (the Tauri app,
# /usr/bin/ewe-safe-app, or the libewe one): it only looks at the screen and
# at /proc. ewe Settings' scripts/measure.sh (ewe-settings, tag tauri-final),
# with Safe's back end fenced off and a stand-in daemon.
#
#   window/scripts/measure.sh <binary> <xdg-config-dir> [app args…]
#   e.g. measure.sh /usr/bin/ewe-safe-app "$S/theme-dark"              the main window
#        PERF_TYPE=1 measure.sh /usr/bin/ewe-safe-app "$S/theme-dark" --unlock
#
# <xdg-config-dir> is an XDG_CONFIG_HOME holding quickshell/theme-tokens.json
# (make one with `ewe/bin/ewe-theme build --conf /nonexistent --scheme
# ewe-dark --json <dir>/quickshell/theme-tokens.json --css /dev/null`). It is
# COPIED into the fixture home and never written; when it has no ewe/ewe.conf
# the copy gets one naming the tokens' scheme, so a build that asks
# `ewe-theme show` (the Tauri app) wears the same theme as one that reads the
# tokens file.
#
# Every run is the app launched in a headless cage (nothing on the screen;
# cage gives the window the whole 1280×720 output, a compact prompt too)
# under its own session bus (the single instance never reaches the desktop's
# Safe), with `env -i` and a throwaway home: HOME=$PERF_HOME,
# XDG_CONFIG_HOME, _DATA_, _CACHE_ and _STATE_HOME inside it, a fresh short
# XDG_RUNTIME_DIR, no HYPRLAND_INSTANCE_SIGNATURE, no EWE_SAFE_SOCKET.
# Nothing the app runs can reach this computer's Safe or desktop:
#   - the daemon is a stand-in (.measure-safed.py, Python): it listens on
#     <runtime dir>/ewe-safe.sock — the throwaway dir, never the real
#     socket — and answers `status` as a set-up, LOCKED safe in the ewe
#     account (so the main window shows its Unlock screen and `--unlock` its
#     field), `subscribe` with a quiet stream, `summary`, `ping`, `version`,
#     and every other verb `locked` (`unlock` and `confirm`: `wrong-key`).
#     It holds no safe and no secret. PERF_NO_DAEMON=1 runs without it (the
#     "isn't running" states);
#   - stand-ins first on PATH print "refused in a measurement run" and exit 1:
#     pkexec sudo qs hyprctl systemctl systemd-run busctl notify-send
#     xdg-open ewe-browser kitty ewe-sync ewe-safe ewe-safed op wl-copy
#     wl-paste unix_chkpwd curl ssh ssh-keygen ssh-add git komble (no
#     password check, no clipboard, no 1Password, no poke at the live shell
#     or Hyprland);
#   - the ewe tools the window runs (ewe-theme, ewe-conf, ewe-plugin,
#     ewe-cloud, ewe-remote) are Python stand-ins in the fixture's
#     ~/.local/share/ewe/bin (the Tauri window looks there before /usr/bin)
#     and first on PATH: ewe-theme passes `show` (read-only) to the real
#     one, ewe-conf passes `get` (it reads the fixture's ewe.conf), the rest
#     is refused.
# Both builds see the same stand-ins, which is what makes the numbers
# comparable. Click nothing in a real build — it is the real app.
#
# What a run measures, in ms from the moment the binary is started:
#   first    the first frame that is not one flat colour (something drawn);
#   painted  the first frame that already looks like the settled window: it
#            differs from the frame at +PERF_SETTLE s in at most 2 % of its
#            pixels;
#   typed    (PERF_TYPE=1) the first frame in which typed keys have landed in
#            the focused field. From the moment the binary starts, `wtype x`
#            is sent every 40 ms; keys sent before the field has the focus go
#            nowhere. The first warm-up run types nothing: its settled frame
#            is the field empty and its frames after `painted` give the noise
#            (the caret's blink). `typed` is then the first frame that looks
#            painted and differs from that empty frame by more than the noise
#            and 40 pixels (a few dots). It includes up to ~3 keystrokes of
#            latency; both builds pay the same;
# and at +PERF_SETTLE s the RSS and PSS (kB, /proc/<pid>/smaps_rollup) of the
# app and every process under it (WebKitWebProcess, WebKitNetworkProcess, …),
# each and in total. A frame is grim's grab of the whole output, taken back
# to back as fast as grim goes; its time is when grim returned (the frame was
# on screen by then), so a mark can be late by one grab (the median grab
# time is printed).
#
# Env: PERF_RUNS (default 7) measured runs after PERF_WARMUP (default 1)
# unmeasured ones; PERF_HOME (default: a new temp dir, printed) the fixture
# home — keep it between invocations to measure warm; PERF_SETTLE (default 5)
# seconds; PERF_TYPE=1 types (above; needs wtype: PERF_WTYPE names it, else
# the one on your PATH); PERF_NO_DAEMON=1; PERF_KEEP=<dir> keeps each run's
# app log and its first/painted/typed/settled frames as PNGs there;
# PERF_STUBS=<dir> goes on PATH right after the stand-ins (logging stubs of
# your own); PERF_SCREENS=1 visits every screen (below).
#
# PERF_SCREENS=1 (with PERF_SETTLE ≥ 14): the stand-in answers as an OPEN
# safe with a few made-up items (a login, a note, a card, an SSH key; no
# secret: `reveal` answers `locked`), and once the window is up, second
# launches hand it `--show <login>`, `--new`, `--import`, `--ssh` and
# `--show <card>`, 2 s apart (the single instance on the run's own session
# bus): the PSS at +PERF_SETTLE is then "after every screen".
set -euo pipefail
[ $# -ge 2 ] || { echo "usage: $0 <binary> <xdg-config-dir> [app args…]" >&2; exit 1; }
bin=$(command -v "$1" || true); cfg_src=$2; shift 2
[ -n "$bin" ] && [ -x "$bin" ] || { echo "no binary $1" >&2; exit 1; }
[ -d "$cfg_src" ] || { echo "no config dir $cfg_src" >&2; exit 1; }
runs=${PERF_RUNS:-7}
warmup=${PERF_WARMUP:-1}
settle=${PERF_SETTLE:-5}
type=${PERF_TYPE:-}
wtype=""
if [ -n "$type" ]; then
  wtype=${PERF_WTYPE:-$(command -v wtype || true)}
  [ -n "$wtype" ] && [ -x "$wtype" ] || { echo "PERF_TYPE needs wtype (PERF_WTYPE=…)" >&2; exit 1; }
  [ "$warmup" -ge 1 ] || { echo "PERF_TYPE needs a warm-up run (it types nothing: the empty field)" >&2; exit 1; }
fi
home=${PERF_HOME:-}
if [ -z "$home" ]; then home=$(mktemp -d /tmp/perf-home.XXXXXX); echo "fixture home: $home" >&2; fi
mkdir -p "$home"
home=$(realpath "$home")
keep=${PERF_KEEP:-}
[ -z "$keep" ] || { mkdir -p "$keep"; keep=$(realpath "$keep"); }

# ── the fixture home ──
mkdir -p "$home/.local/share/ewe/bin" "$home/.cache" "$home/.local/state"
cfg="$home/.config"
rm -rf "$cfg"
cp -a "$(realpath "$cfg_src")" "$cfg"
mkdir -p "$cfg/quickshell"
if [ ! -e "$cfg/ewe/ewe.conf" ] && [ -f "$cfg/quickshell/theme-tokens.json" ]; then
  slug=$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["input"]["scheme_slug"])' \
    "$cfg/quickshell/theme-tokens.json" 2>/dev/null || true)
  if [ -n "$slug" ]; then
    mkdir -p "$cfg/ewe"
    printf '[desktop.theme]\nscheme = "%s"\n' "$slug" > "$cfg/ewe/ewe.conf"
  fi
fi
shims="$home/.measure-shims"
mkdir -p "$shims"
for t in pkexec sudo qs hyprctl systemctl systemd-run busctl notify-send xdg-open ewe-browser kitty \
         ewe-sync ewe-safe ewe-safed op wl-copy wl-paste unix_chkpwd curl ssh ssh-keygen ssh-add git komble; do
  printf '#!/bin/sh\necho "%s: refused in a measurement run" >&2\nexit 1\n' "$t" > "$shims/$t"
  chmod +x "$shims/$t"
done
# the ewe tools (Python: the Tauri window runs `python3 <tool>`); a verb not
# on the read-only list is refused
for t in ewe-theme ewe-conf ewe-plugin ewe-cloud ewe-remote; do
  cat > "$home/.local/share/ewe/bin/$t" <<PY
#!/usr/bin/env python3
import os, sys
tool, args = "$t", sys.argv[1:]
ok = (tool == "ewe-theme" and args[:1] == ["show"]) or (tool == "ewe-conf" and args[:1] == ["get"])
if not ok:
    print(f"{tool} {' '.join(args)}: refused in a measurement run", file=sys.stderr)
    sys.exit(1)
real = "/usr/bin/" + tool
os.execv(sys.executable, [sys.executable, "-I", real, *args])
PY
  chmod +x "$home/.local/share/ewe/bin/$t"
  ln -sf "$home/.local/share/ewe/bin/$t" "$shims/$t"
done

# the stand-in daemon: docs/PROTOCOL.md's socket, a set-up LOCKED safe (an
# OPEN one with made-up items under PERF_SCREENS)
cat > "$home/.measure-safed.py" <<'PY'
import json, os, socket, sys, threading
path = sys.argv[1]
OPEN = os.environ.get("SCREENS") == "1"
STATUS = {"ok": True, "set_up": True, "locked": not OPEN, "read_only": False,
          "place": {"kind": "nextcloud", "location": "ewe/safe/passwords.kdbx", "guarded": True},
          "unlock_methods": ["password"], "login": {"enabled": False, "session_open": False},
          "items": 4 if OPEN else None, "version": "measure",
          "sync": {"state": "in-sync", "last": None, "by_machine": None, "pending": False, "warning": None}}
def item(i, kind, title, **kw):
    v = {"id": "00000000-0000-4000-8000-00000000000%d" % i, "kind": kind, "title": title, "username": "",
         "urls": [], "apps": [], "tags": [], "folder": "", "has_password": False, "has_otp": False,
         "modified": "2026-12-13T06:00:00Z", "passkey": None, "ssh": None, "card": None, "address": None}
    v.update(kw)
    return v
ITEMS = [
    item(1, "login", "Example", username="sam", urls=["https://example.org"], has_password=True),
    item(2, "note", "A note"),
    item(3, "card", "Visa •• 4242", card={"brand": "visa", "last4": "4242", "expiry": "2029-08",
         "holder": "Sam", "has_number": True, "has_security_code": True, "has_pin": False}),
    item(4, "ssh-key", "A key", ssh={"public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAImeasure measure",
         "fingerprint": "SHA256:measure", "key_type": "ed25519", "agent": True,
         "file": "~/.ssh/ewe-safe/key.pub", "last_used": None}),
]
def answer(verb, args=None):
    args = args or {}
    if OPEN:
        if verb == "list": return {"ok": True, "items": [] if args.get("deleted") else ITEMS}
        if verb == "show":
            i = next((x for x in ITEMS if x["id"] == args.get("id")), None)
            return {"ok": True, "item": i, "notes": ""} if i else {"ok": False, "error": "not-found", "message": "No item."}
        if verb == "ssh-status": return {"ok": True, "enabled": False, "confirm": "once", "listening": False, "keys": 1, "locked": False, "points_here": False}
        if verb == "ssh-hosts": return {"ok": True, "hosts": []}
        if verb == "ssh-services": return {"ok": True, "services": []}
    if verb == "status": return STATUS
    if verb == "summary": return {"ok": True, "locked": True, "items": None, "sync_state": "in-sync"}
    if verb == "ping": return {"ok": True, "pong": True}
    if verb == "version": return {"ok": True, "version": "measure", "protocol": 1}
    if verb == "subscribe": return {"ok": True}
    if verb in ("unlock", "confirm"): return {"ok": False, "error": "wrong-key", "message": "That password doesn't open the safe."}
    return {"ok": False, "error": "locked", "message": "Safe is locked.", "hint": "ewe-safe unlock"}
def serve(conn):
    with conn, conn.makefile("rwb") as f:
        for line in f:
            try:
                req = json.loads(line)
            except ValueError:
                continue
            rep = dict(answer(req.get("verb"), req.get("args")), v=1, id=req.get("id"))
            f.write((json.dumps(rep) + "\n").encode()); f.flush()
try:
    os.unlink(path)
except FileNotFoundError:
    pass
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
old = os.umask(0o177)
s.bind(path)
os.umask(old)
s.listen(32)
while True:
    c, _ = s.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
PY

# ── one run: the daemon, launch (typing if asked), grab frames until
#    +settle, read memory, close (runs inside cage; $FRAMES is a tmpfs dir) ──
driver='
set -u
mkdir -p "$FRAMES"
if [ -z "$NO_DAEMON" ]; then
  python3 -I "$HOME/.measure-safed.py" "$XDG_RUNTIME_DIR/ewe-safe.sock" 2>/dev/null &
  safed=$!
  for _ in $(seq 50); do [ -S "$XDG_RUNTIME_DIR/ewe-safe.sock" ] && break; sleep 0.02; done
fi
start=${EPOCHREALTIME/./}
"$0" "$@" > "$FRAMES/app.log" 2>&1 &
app=$!
if [ -n "$SCREENS" ]; then
  ( for a in "--show 00000000-0000-4000-8000-000000000001" --new --import --ssh \
             "--show 00000000-0000-4000-8000-000000000003"; do
      sleep 2; "$0" $a >> "$FRAMES/app.log" 2>&1
    done ) &
fi
if [ -n "$TYPER" ]; then ( while :; do "$TYPER" x 2>/dev/null; sleep 0.04; done ) & typer=$!; fi
end=$((start + SETTLE * 1000000))
i=0
while :; do
  ts=${EPOCHREALTIME/./}
  grim -t ppm "$FRAMES/$i.ppm" 2>/dev/null || rm -f "$FRAMES/$i.ppm"
  te=${EPOCHREALTIME/./}
  [ -e "$FRAMES/$i.ppm" ] && echo "$i $((ts - start)) $((te - start))" >> "$FRAMES/index"
  [ "$te" -ge "$end" ] && break
  i=$((i + 1))
done
[ -z "${typer:-}" ] || kill $typer 2>/dev/null
descendants() { for c in $(pgrep -P "$1"); do echo "$c"; descendants "$c"; done; }
for p in $app $(descendants $app); do
  [ -r /proc/$p/smaps_rollup ] || continue
  rss=$(awk "/^Rss:/ {print \$2}" /proc/$p/smaps_rollup)
  pss=$(awk "/^Pss:/ {print \$2}" /proc/$p/smaps_rollup)
  name=$(tr "\0" " " < /proc/$p/cmdline | cut -c1-90)
  printf "%s\t%s\t%s\t%s\t%s\n" "$p" "$(cat /proc/$p/comm)" "$rss" "$pss" "$name" >> "$FRAMES/memory"
done
kids=$(descendants $app)
kill $app 2>/dev/null
for _ in 1 2 3 4 5 6 7 8 9 10; do kill -0 $app 2>/dev/null || break; sleep 0.2; done
kill -9 $app 2>/dev/null
wait $app 2>/dev/null
for k in $kids; do kill $k 2>/dev/null; done
[ -z "${safed:-}" ] || kill $safed 2>/dev/null
true
'

# reads a run's frames: prints one JSON line {first, painted, typed, grab, frames, memory}
cat > "$home/.measure-analyse.py" <<'PY'
import json, os, shutil, sys
from PIL import Image, ImageChops
d, keep, tag, calib = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
frames = [(int(i), int(ts) / 1000, int(te) / 1000) for i, ts, te in (l.split() for l in open(os.path.join(d, "index")))]
load = lambda i: Image.open(os.path.join(d, f"{i}.ppm")).convert("RGB")
def changed_px(a, b):
    return ImageChops.difference(a, b).convert("L").point(lambda v: 255 if v else 0).histogram()[255]
last = frames[-1]
settled = load(last[0])
area = settled.width * settled.height
first = painted = None
for i, ts, te in frames:
    im = load(i)
    if first is None:
        lo, hi = zip(*im.getextrema())
        if lo != hi:
            first = (i, te)
    if first is not None and changed_px(im, settled) <= 0.02 * area:
        painted = (i, te)
        break
typed = None
if calib == "make" and painted:
    # the warm-up types nothing: its settled frame is the empty field, the
    # noise is the most any frame after `painted` differs from it (the caret)
    noise = max(changed_px(load(i), settled) for i, _, te in frames if te >= painted[1])
    settled.save(os.path.join(d, "..", "calib.png"))
    open(os.path.join(d, "..", "calib.noise"), "w").write(str(noise))
elif calib not in ("", "make") and os.path.exists(calib):
    empty = Image.open(calib).convert("RGB")
    noise = int(open(calib[:-4] + ".noise").read())
    for i, ts, te in frames:
        n = changed_px(load(i), empty)
        if n <= 0.02 * area and n > noise + 40:
            typed = (i, te)
            break
grabs = sorted(te - ts for _, ts, te in frames)
mem = []
p = os.path.join(d, "memory")
if os.path.exists(p):
    for l in open(p):
        pid, comm, rss, pss, cmd = l.rstrip("\n").split("\t")
        mem.append({"pid": int(pid), "comm": comm, "rss": int(rss), "pss": int(pss), "cmd": cmd})
if keep:
    for name, f in (("first", first), ("painted", painted), ("typed", typed), ("settled", (last[0], last[2]))):
        if f:
            load(f[0]).save(os.path.join(keep, f"{tag}-{name}.png"))
    shutil.copy(os.path.join(d, "app.log"), os.path.join(keep, f"{tag}-app.log"))
print(json.dumps({"first": round(first[1]) if first else None,
                  "painted": round(painted[1]) if painted else None,
                  "typed": round(typed[1]) if typed else None,
                  "settled_at": round(last[2]), "frames": len(frames),
                  "grab": round(grabs[len(grabs) // 2]), "memory": mem}))
PY
# prints a run (one JSON line of the results file), or with --medians all of them
cat > "$home/.measure-report.py" <<'PY'
import json, statistics, sys
mb = lambda kb: f"{kb / 1024:.1f} MB"
tot = lambda m, k: sum(p[k] for p in m)
if sys.argv[1] != "--medians":
    r = json.loads(sys.argv[1]); d = r["data"]
    if "error" in d:
        print(f"{r['run']:8} {d['error']}"); sys.exit()
    m = d["memory"]
    print(f"{r['run']:8} first {d['first']} ms  painted {d['painted']} ms"
          + (f"  typed {d['typed']} ms" if d.get("typed") is not None else "")
          + f"  pss {mb(tot(m, 'pss'))}  rss {mb(tot(m, 'rss'))}  ({d['frames']} frames, a grab {d['grab']} ms)")
    for p in m:
        print(f"           pid {p['pid']:<8} {p['comm']:<16} rss {p['rss']:>8} kB  pss {p['pss']:>8} kB  {p['cmd'][:70]}")
    sys.exit()
rows = [json.loads(l) for l in open(sys.argv[2])]
rows = [r["data"] for r in rows if r["run"].startswith("run") and "error" not in r["data"]]
if not rows:
    print("no measured run"); sys.exit(1)
med = lambda xs: statistics.median(xs) if xs else None
print(f"\n{len(rows)} runs of {sys.argv[3]}")
for k in ("first", "painted", "typed"):
    xs = [r[k] for r in rows if r.get(k) is not None]
    if xs or k != "typed":
        print(f"  {k:<7} {xs} -> median {med(xs)} ms")
print(f"  total   pss median {mb(med([tot(r['memory'], 'pss') for r in rows]))}, "
      f"rss median {mb(med([tot(r['memory'], 'rss') for r in rows]))}")
comms = {}
for r in rows:
    per = {}
    for p in r["memory"]:
        o = per.setdefault(p["comm"], {"rss": 0, "pss": 0})
        o["rss"] += p["rss"]; o["pss"] += p["pss"]
    for c, v in per.items():
        comms.setdefault(c, []).append(v)
for c, vs in comms.items():
    print(f"    {c:<16} in {len(vs)}/{len(rows)} runs: pss median {mb(med([v['pss'] for v in vs]))}, "
          f"rss median {mb(med([v['rss'] for v in vs]))}")
print(f"  a grab  median {med([r['grab'] for r in rows])} ms (the marks' resolution)")
PY

results="$home/.measure-results.jsonl"; : > "$results"
rm -f "$home/calib.png" "$home/calib.noise"
total=$((warmup + runs))
for n in $(seq 1 "$total"); do
  rt=$(mktemp -d /tmp/pm.XXXXXX); chmod 700 "$rt"
  if [ "$n" -le "$warmup" ]; then tag="warmup$n"; else tag="run$((n - warmup))"; fi
  # with PERF_TYPE: the first warm-up types nothing (the empty field), the rest type
  typer="" calib=""
  if [ -n "$type" ]; then
    if [ "$n" -eq 1 ]; then calib="make"; else typer=$wtype; calib="$home/calib.png"; fi
  fi
  env -i HOME="$home" PATH="$shims${PERF_STUBS:+:$PERF_STUBS}:/usr/bin:/bin" LANG="${LANG:-C.UTF-8}" \
    XDG_RUNTIME_DIR="$rt" XDG_CONFIG_HOME="$cfg" XDG_DATA_HOME="$home/.local/share" \
    XDG_CACHE_HOME="$home/.cache" XDG_STATE_HOME="$home/.local/state" \
    WLR_BACKENDS=headless WLR_RENDERER=pixman WLR_LIBINPUT_NO_DEVICES=1 \
    FRAMES="$rt/frames" SETTLE="$settle" TYPER="$typer" NO_DAEMON="${PERF_NO_DAEMON:-}" \
    SCREENS="${PERF_SCREENS:-}" \
    dbus-run-session -- cage -- bash -c "$driver" "$bin" "$@" > "$rt/cage.log" 2>&1 || true
  if [ -s "$rt/frames/index" ]; then
    # the calibration frame is written beside the frames dir: keep it in the home
    line=$(python3 -I "$home/.measure-analyse.py" "$rt/frames" "$keep" "$tag" "$calib")
    [ "$calib" != make ] || { mv -f "$rt/calib.png" "$home/calib.png" 2>/dev/null || true; mv -f "$rt/calib.noise" "$home/calib.noise" 2>/dev/null || true; }
  else
    line='{"error": "no frames"}'
    [ -z "$keep" ] || cp "$rt/cage.log" "$keep/$tag-cage.log"
  fi
  # the document portal and gvfs mount fuse dirs inside the run's runtime dir
  for m in "$rt/doc" "$rt/gvfs"; do fusermount3 -uz "$m" 2>/dev/null || true; done
  rm -rf "$rt"
  echo "{\"run\": \"$tag\", \"data\": $line}" >> "$results"
  python3 -I "$home/.measure-report.py" "$(tail -1 "$results")"
done

# ── the medians of the measured runs ──
python3 -I "$home/.measure-report.py" --medians "$results" "$bin"
echo "every run: $results" >&2
