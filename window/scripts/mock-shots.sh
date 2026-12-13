#!/usr/bin/env bash
# Every screen and state of Safe's window 0.5.3 (app/, Tauri + Svelte), as the
# dev mock shows it (app/src/lib/devmock.js: the page at /?mock=1), screenshot
# in both themes at the window's size (1040×680), the compact prompts at
# theirs (560×200: --unlock, --confirm, --approve), and narrow windows (the
# rail turns to icons at 900 px, the item column stacks its labels under
# 440 px of its own width, one column at 640 px). These are the reference
# shots: the libewe window's `--shot=<scene>` of the same scene is compared
# with them side by side (window/scripts/side.py).
#
#   window/scripts/mock-shots.sh <out-dir> [dark|light …]
#   window/scripts/mock-shots.sh --list        the scene list as Markdown (scenes.md)
#
# Files: <out-dir>/<scene>-<theme>.png and <out-dir>/shots.log (one JSON line
# per shot: settled = the page stopped changing in time). Every scene says
# what must be on the page (`expect`); a shot whose state did not come is
# taken once more in a fresh session, and the run fails if it still did not.
#
# MOCK_SCENES="main item-login" shoots only those scenes (and adds to
# shots.log instead of starting it again). MOCK_STILL_FOR (seconds, default 2)
# is how long a page must not change before its shot; MOCK_SHOT_DEBUG=1 logs
# each change it waited out (.cage-<theme>-<pass>.log). MOCK_PORT (default
# 5196) is the Vite dev server's port: one already listening there is used as
# it is, else one is started for the run (vite.mock.config.mjs: app/ as the
# root, no file watching, no HMR) and stopped after it. The themes are shot
# side by side (one cage each); MOCK_SERIAL=1 shoots them one after the other.
#
# The theme replies (`ewe-theme show ewe` for Ewe Dark and Ewe Light, made
# from a throwaway XDG_CONFIG_HOME) are written to <out-dir>/.theme-<v>.json
# from the ewe checkout next to this repo (EWE_DIR names another); nothing is
# written into app/. The fonts are the page's own (app/src/assets).
#
# Needs: `npm ci` in app/ (Vite), cage, grim, dbus-run-session, python3 with
# GTK 3 + WebKit2 4.1 (gi) and PIL. Nothing appears on the screen: every theme
# is one headless cage session with its own session bus, a private runtime dir
# and a throwaway HOME, the clock is pinned (2026-12-13 10:30, Asia/Tbilisi)
# and the page is the mock — no Tauri, no daemon, nothing installed, read or
# changed anywhere. window/scripts/mock-shot.py is the shooter; its header
# says when a shot is taken and what it changes in the mock's answers.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
app="$repo/app"

# ── the scenes ──────────────────────────────────────────────────────────────
# scene <name> <query> <description> [js step …]     the main window, 1040×680
# compact <name> <query> <description> [js step …]   a compact prompt, 560×200
#   query: the dev mock's switches (devmock.js's header; mock=1 is added);
#   js:    run in order once the page is ready, 0.6 s apart; a step that
#          returns a Promise is awaited. Helpers on window.__shot
#          (mock-shot.py): clickText, press (a button by text or aria-label),
#          click, find, row, type, choose, submit, key, text, has, title,
#          item, sheet, dialog, scrollEnd, scrollTo, lib, ui, open, detail,
#          toast, mock/wrap (the mock's answers), freeze (timers of one length).
# pre <name> <js> …: run at document start, before the page (window.__shotOver,
#   __shotWrap, __shotFreeze, __shotHANG): answers the page needs from its
#   first call (a status that never comes, an interval frozen from mount).
# expect <name> <js expression>: what must be true before the shot.
# narrow <name> <width> [height]: the same scene in a window that size,
#   named <name>-w<width> (height 680, or the one given).
names=() queries=() descs=() scripts=() widths=() heights=()
declare -A expects=() pres=() index=()
scene() {
  local n=$1 q=$2 d=$3; shift 3
  index[$n]=${#names[@]}
  names+=("$n") queries+=("$q") descs+=("$d") widths+=(1040) heights+=(680)
  local js=""; for s in "$@"; do js+="$s"$'\x1f'; done
  scripts+=("$js")
}
compact() { scene "$@"; widths[-1]=560; heights[-1]=200; }
expect() { expects[$1]=$2; }
pre() { local n=$1; shift; local s; for s in "$@"; do pres[$n]+="$s"$'\x1f'; done; }
narrow() {
  local n=$1 w=$2 h=${3:-680} i=${index[$1]}
  local name="$n-w$w"
  index[$name]=${#names[@]}
  names+=("$name") queries+=("${queries[$i]}") scripts+=("${scripts[$i]}")
  descs+=("\`$n\` in a ${w}×${h} window") widths+=("$w") heights+=("$h")
  [ -z "${expects[$n]:-}" ] || expects[$name]=${expects[$n]}
  [ -z "${pres[$n]:-}" ] || pres[$name]=${pres[$n]}
}
# snippets
has() { echo "__shot.has(/$1/)"; }                      # the window's text
press() { echo "__shot.press(${2:-null}, /$1/)"; }      # a button by text or aria-label [in a scope]
ty() { echo "__shot.type($1, '$2')"; }                  # type into a field (a selector or an element)
ui() { echo "__shot.ui((u) => $1)"; }                   # change the page's view store
sec() { echo "__shot.scrollTo('.safe-section', /^$1/)"; }  # a page section at the top
hang() { echo "__shotOver['$1'] = () => __shotHANG"; }  # (pre) a command that never answers
over() { echo "__shotOver['$1'] = $2"; }                # (pre) a command's answer
wrap() { echo "__shotWrap['$1'] = $2"; }                # (pre) the mock's answer, changed
fail() { echo "({ ok: false, error: '$1', message: \"$2\" })"; }
freeze() { echo "__shotFreeze($1)"; }                   # (pre) timers of exactly N ms never fire
end='__shot.scrollEnd()'
detail='__shot.detail()'
U='locked=0'                                            # unlocked (the mock starts locked)
field0="document.querySelectorAll('.safe-form input')[0]"
field1="document.querySelectorAll('.safe-form input')[1]"
dlg0="document.querySelectorAll('.ewe-dialog input')[0]"
dlg1="document.querySelectorAll('.ewe-dialog input')[1]"
# a login with nothing in it (no username, password, code, site, tag or note)
blank="{ id: '0b6d2a1c-eeee-4c3d-8e9f-0a1b2c3d4e0e', kind: 'login', title: 'School portal', username: '', urls: [], apps: [], tags: [], folder: '', has_password: false, has_otp: false, modified: '2026-12-01T09:00:00Z', passkey: null, ssh: null, card: null, address: null }"

# ── the window: loading, the service down ──
scene loading "" "Before the first status answer: \"Opening ewe Safe…\", the frame with the bare rail"
pre loading "$(hang status)"
expect loading "$(has 'Opening ewe Safe…')"
scene daemon-unavailable "daemon=0" "ewe Safe's service doesn't answer: \"ewe Safe isn’t running\", Try again, Details (closed)"
expect daemon-unavailable "$(has 'ewe Safe isn’t running') && $(has 'Try again')"
scene daemon-unavailable-details "daemon=0" "The same with Details open: the service's message and hint" "__shot.click('.safe-details summary')"
expect daemon-unavailable-details "document.querySelector('.safe-details')?.open === true"

# ── setup (no safe on this computer: setup=0) ──
scene setup "setup=0" "Welcome: no safe yet, signed in to the ewe account — Create a new safe, Open a safe file…"
expect setup "$(has 'Your passwords in one file that only you can open') && $(has 'Open a safe file…')"
scene setup-known "setup=0&known=nextcloud" "Welcome on a computer restored from the account: \"Open your safe from your ewe account\" (Open), Create a new safe, Open a safe file…"
expect setup-known "$(has 'Open your safe from your ewe account')"
scene setup-known-local "setup=0&known=local" "Welcome when ewe.conf names a This-computer safe: the info alert \"Your other computer keeps its safe on that computer only\""
expect setup-known-local "$(has 'keeps its safe on that computer only')"
scene setup-place "setup=0&step=place" "Step 1 Place: Your ewe account (Recommended, chosen), This computer only, three Coming soon, More places…"
expect setup-place "$(has 'Where should ewe Safe keep the file') && __shot.text('.ewe-choice.is-selected', /Your ewe account/)"
scene setup-place-signedout "setup=0&step=place&signedin=0" "Place while not signed in: the account place disabled, This computer chosen, Open ewe Sync, Check again"
expect setup-place-signedout "$(has 'Sign in to your Nextcloud in ewe Sync first') && $(has 'Check again')"
scene setup-place-more "setup=0&step=place" "Place with More places open (Dropbox, Google Drive, Coming soon), scrolled to its end" "$(press 'More places' "'.safe-stage'")" "$end"
expect setup-place-more "$(has 'Needs your own Google client file')"
scene setup-password "setup=0&step=password" "Step 2 Master password, empty: Create safe disabled, the no-reset warning"
expect setup-password "$(has 'Choose a master password') && __shot.find('.safe-stage button[type=submit]', /Create safe/)?.disabled"
scene setup-password-typed "setup=0&step=password" "Master password typed twice (dots): the Strength meter (Strong), the check in the second field, Create safe on" "$(ty "$field0" amble-crisp-lantern-oyster-velvet)" "$(ty "$field1" amble-crisp-lantern-oyster-velvet)"
expect setup-password-typed "$(has 'Strength') && !__shot.find('.safe-stage button[type=submit]', /Create safe/)?.disabled"
scene setup-password-weak "setup=0&step=password" "A weak master password in the first field: the meter says Weak (danger)" "$(ty "$field0" sam1984)"
expect setup-password-weak "$(has 'Weak')"
scene setup-password-suggested "setup=0&step=password" "Suggest a passphrase: five words in both fields, shown" "$(press 'Suggest a passphrase')"
expect setup-password-suggested "$field0?.value === 'amble-crisp-lantern-oyster-velvet' && $field0?.type === 'text'"
scene setup-password-busy "setup=0&step=password" "Create safe pressed, the daemon still working: \"Creating…\"" "$(ty "$field0" amble-crisp-lantern-oyster-velvet)" "$(ty "$field1" amble-crisp-lantern-oyster-velvet)" "$(press '^Create safe$')"
pre setup-password-busy "$(hang init)"
expect setup-password-busy "$(has 'Creating…')"
scene setup-password-error "setup=0&step=password" "Create safe failed: the daemon's message under the form" "$(ty "$field0" amble-crisp-lantern-oyster-velvet)" "$(ty "$field1" amble-crisp-lantern-oyster-velvet)" "$(press '^Create safe$')"
pre setup-password-error "$(over init "() => $(fail place-error 'This computer already has a safe.')")"
expect setup-password-error "$(has 'This computer already has a safe.')"
scene setup-kit "setup=0&step=password" "Step 3 Emergency Kit after Create safe: the paper (place, server, account, file, the blank line), Print…, I’ve kept it safe" "$(ty "$field0" amble-crisp-lantern-oyster-velvet)" "$(ty "$field1" amble-crisp-lantern-oyster-velvet)" "$(press '^Create safe$')"
expect setup-kit "$(has 'Print your Emergency Kit') && $(has 'Made 13 December 2026 for Sam')"
scene setup-kit-end "setup=0&step=password" "The Emergency Kit step scrolled to its end" "$(ty "$field0" amble-crisp-lantern-oyster-velvet)" "$(ty "$field1" amble-crisp-lantern-oyster-velvet)" "$(press '^Create safe$')" "$end"
expect setup-kit-end "$(has 'I’ve kept it safe')"
scene setup-open "setup=0&known=nextcloud" "Open the account's safe: \"Open your safe\", the place, the master password field" "$(press '^Open$' "'.safe-stage'")"
expect setup-open "$(has 'Open your safe') && $(has 'Your ewe account · ewe\/safe\/passwords.kdbx')"
scene setup-open-file "setup=0" "Open a safe file… picked a .kdbx: its full path under \"Open your safe\"" "$(press 'Open a safe file…')"
expect setup-open-file "$(has 'Open your safe') && $(has '1PasswordExport.kdbx')"
scene setup-open-wrong "setup=0&known=nextcloud" "Open your safe with a wrong password: the error under the field" "$(press '^Open$' "'.safe-stage'")" "$(ty "'.safe-stage input'" nope)" "__shot.submit('.safe-stage input')"
expect setup-open-wrong "$(has 'Wrong password. Check Caps Lock and try again.')"
scene setup-open-busy "setup=0&known=nextcloud" "Open safe pressed, the daemon still working: \"Opening…\"" "$(press '^Open$' "'.safe-stage'")" "$(ty "'.safe-stage input'" mock)" "__shot.submit('.safe-stage input')"
pre setup-open-busy "$(hang open)"
expect setup-open-busy "$(has 'Opening…')"

# ── unlock, in the window (the mock starts locked; the password is "mock") ──
scene unlock "" "Locked: \"ewe Safe is locked\", the place, the master password field (focused), Unlock, the lock line; the rail's sections closed, \"Locked\" at its foot"
expect unlock "$(has 'ewe Safe is locked') && $(has 'stays open until this computer turns off')"
scene unlock-typed "" "A password typed (dots)" "$(ty "'.safe-stage input'" correct-horse)"
expect unlock-typed "document.querySelector('.safe-stage input')?.value === 'correct-horse'"
scene unlock-shown "" "A password typed and shown (the eye)" "$(ty "'.safe-stage input'" correct-horse)" "$(press 'Show password' "'.safe-stage'")"
expect unlock-shown "document.querySelector('.safe-stage input')?.type === 'text'"
scene unlock-wrong "" "A wrong password: the field in error, \"Wrong password. Check Caps Lock and try again.\"" "$(ty "'.safe-stage input'" nope)" "__shot.submit('.safe-stage input')"
expect unlock-wrong "$(has 'Wrong password. Check Caps Lock and try again.')"
scene unlock-busy "" "Unlock pressed, the daemon still deriving the key: \"Unlocking…\"" "$(ty "'.safe-stage input'" mock)" "__shot.submit('.safe-stage input')"
pre unlock-busy "$(hang unlock)"
expect unlock-busy "$(has 'Unlocking…')"
scene unlock-error "" "Unlock failed for another reason (the place can't be reached): the daemon's sentence" "$(ty "'.safe-stage input'" mock)" "__shot.submit('.safe-stage input')"
pre unlock-error "$(over unlock "() => $(fail offline "The place can't be reached: no route.")")"
expect unlock-error "$(has "The place can't be reached: no route.")"
scene unlock-login "login=1" "Login unlock on: \"Your login password\", Use master password instead"
expect unlock-login "$(has 'Your login password') && $(has 'Use master password instead')"
scene unlock-login-master "login=1" "Login unlock on, switched to the master password: Use your login password instead" "$(press 'Use master password instead')"
expect unlock-login-master "$(has 'Use your login password instead')"
scene unlock-too-many "login=1" "Five wrong login passwords: back to the master password with the daemon's sentence" "$(ty "'.safe-stage input'" nope)" "__shot.submit('.safe-stage input')"
pre unlock-too-many "$(over unlock_login "() => $(fail too-many-tries 'Too many wrong login passwords. Unlock with your master password once.')")"
expect unlock-too-many "$(has 'Too many wrong login passwords') && $(has 'Use your login password instead')"
scene unlock-key-changed "keychanged=1" "The master password was changed on another computer: the dialog asking for the new one (Later, Unlock)" "$(ty "'.safe-stage input'" mock)" "__shot.submit('.safe-stage input')"
expect unlock-key-changed "__shot.dialog(/The master password was changed/)"
scene unlock-lock-line "" "The lock line with every lock setting on: \"ewe Safe locks when the screen locks, before sleep, after 15 min without use.\""
pre unlock-lock-line "$(wrap settings_get "(r) => ({ ...r, settings: { ...r.settings, lock_on_screen_lock: true, lock_on_sleep: true, lock_after_minutes: 15 } })")"
expect unlock-lock-line "$(has 'locks when the screen locks, before sleep, after 15 min without use')"
scene unlock-upgrade "" "An older file: \"This file is KDBX 3.1. ewe Safe saves it as KDBX 4.1…\""
pre unlock-upgrade "$(wrap status "(r) => ({ ...r, upgrade_from: 'KDBX 3.1' })")"
expect unlock-upgrade "$(has 'This file is KDBX 3.1')"

# ── the compact unlock prompt: ewe-safe-app --unlock (560×200) ──
compact prompt-unlock "mode=unlock" "--unlock: \"Unlock ewe Safe\", the place, the focused field (placeholder Master password), Unlock, \"Esc closes this…\""
expect prompt-unlock "$(has 'Unlock ewe Safe') && document.activeElement?.tagName === 'INPUT'"
compact prompt-unlock-typed "mode=unlock" "--unlock with a password typed (dots)" "$(ty "'.safe-compact input'" correct-horse)"
expect prompt-unlock-typed "document.querySelector('.safe-compact input')?.value === 'correct-horse'"
compact prompt-unlock-wrong "mode=unlock" "--unlock, a wrong password: the field in error and the line under it" "$(ty "'.safe-compact input'" nope)" "__shot.submit('.safe-compact input')"
expect prompt-unlock-wrong "$(has 'Wrong password. Check Caps Lock and try again.')"
compact prompt-unlock-busy "mode=unlock" "--unlock, Unlock pressed: \"Unlocking…\"" "$(ty "'.safe-compact input'" mock)" "__shot.submit('.safe-compact input')"
pre prompt-unlock-busy "$(hang unlock)"
expect prompt-unlock-busy "$(has 'Unlocking…')"
compact prompt-unlock-error "mode=unlock" "--unlock failed for another reason: the daemon's sentence" "$(ty "'.safe-compact input'" mock)" "__shot.submit('.safe-compact input')"
pre prompt-unlock-error "$(over unlock "() => $(fail offline "The place can't be reached: no route.")")"
expect prompt-unlock-error "$(has "The place can't be reached: no route.")"
compact prompt-unlock-login "mode=unlock&login=1" "--unlock with login unlock on: \"Type your login password.\", Use master password instead"
expect prompt-unlock-login "$(has 'Type your login password.') && $(has 'Use master password instead')"
compact prompt-unlock-key-changed "mode=unlock&keychanged=1" "--unlock after the master password changed elsewhere: \"The master password was changed\", \"Type the new one…\"" "$(ty "'.safe-compact input'" mock)" "__shot.submit('.safe-compact input')"
expect prompt-unlock-key-changed "$(has 'The master password was changed') && $(has 'Type the new one')"
compact prompt-unlock-offer "mode=unlock&setup=0" "--unlock on a computer that isn't set up while ewe.conf offers the account's safe: \"Open your safe from your ewe account\""
pre prompt-unlock-offer "$(wrap status "(r) => ({ ...r, offer: { place: 'nextcloud', location: 'ewe/safe/passwords.kdbx' } })")"
expect prompt-unlock-offer "$(has 'Open your safe from your ewe account')"
compact prompt-unlock-no-safe "mode=unlock&setup=0" "--unlock with no safe on this computer: \"There’s no safe on this computer yet\", Close"
expect prompt-unlock-no-safe "$(has 'There’s no safe on this computer yet') && $(has 'Close')"
compact prompt-unlock-down "mode=unlock&daemon=0" "--unlock while the service doesn't answer: \"ewe Safe isn’t running\", Close"
expect prompt-unlock-down "$(has 'ewe Safe isn’t running') && $(has 'Close')"
compact prompt-unlock-local "mode=unlock&sync=local" "--unlock of a This-computer safe: \"This computer only · passwords.kdbx\""
expect prompt-unlock-local "$(has 'This computer only')"

# ── the compact confirm prompt: ewe-safe-app --confirm --reason TEXT ──
compact prompt-confirm "mode=confirm&$U" "--confirm: the reason as the title (\"Type your password to fill Visa •• 4242 on shop.com\"), the field (placeholder \"Your ewe Safe master password\"), Confirm, \"Esc cancels.\""
expect prompt-confirm "$(has 'fill Visa •• 4242 on shop.com') && document.querySelector('.safe-compact input')?.placeholder === 'Your ewe Safe master password'"
compact prompt-confirm-login "mode=confirm&$U&login=1" "--confirm with login unlock on: placeholder \"Your login password\""
expect prompt-confirm-login "document.querySelector('.safe-compact input')?.placeholder === 'Your login password'"
compact prompt-confirm-typed "mode=confirm&$U" "--confirm with a password typed (dots)" "$(ty "'.safe-compact input'" correct-horse)"
expect prompt-confirm-typed "document.querySelector('.safe-compact input')?.value === 'correct-horse'"
compact prompt-confirm-wrong "mode=confirm&$U" "--confirm, a wrong password: the field in error and the line under it" "$(ty "'.safe-compact input'" nope)" "__shot.submit('.safe-compact input')"
expect prompt-confirm-wrong "$(has 'Wrong password. Check Caps Lock and try again.')"
compact prompt-confirm-busy "mode=confirm&$U" "--confirm, Confirm pressed: \"Checking…\"" "$(ty "'.safe-compact input'" mock)" "__shot.submit('.safe-compact input')"
pre prompt-confirm-busy "$(hang confirm)"
expect prompt-confirm-busy "$(has 'Checking…')"
compact prompt-confirm-error "mode=confirm" "--confirm while the safe is locked: the daemon's sentence (\"Safe is locked.\")" "$(ty "'.safe-compact input'" mock)" "__shot.submit('.safe-compact input')"
expect prompt-confirm-error "$(has 'Safe is locked.')"
compact prompt-confirm-generic "mode=confirm&$U" "--confirm without --reason: \"Type your password to continue\""
pre prompt-confirm-generic "$(wrap launch_args "(r) => ({ ...r, reason: '' })")"
expect prompt-confirm-generic "$(has 'Type your password to continue')"

# ── the compact approve prompt: ewe-safe-app --approve (EWE_SAFE_APPROVE_*) ──
# the 60 s countdown is held at 60
compact prompt-approve "mode=approve" "--approve, ssh_confirm = once: \"Allow SSH keys until this computer turns off?\", the program's paths, \"No answer is a Deny, in 60 s.\", Deny (focused), Allow"
pre prompt-approve "$(freeze 1000)"
expect prompt-approve "$(has 'Allow SSH keys until this computer turns off\?') && $(has 'in 60 s')"
compact prompt-approve-app "mode=approve&once=0" "--approve per app: \"Allow ssh (from git) to use GitHub key?\""
pre prompt-approve-app "$(freeze 1000)"
expect prompt-approve-app "$(has 'Allow ssh \(from git\) to use GitHub key\?')"
compact prompt-approve-host "mode=approve&once=0&host=github.com" "--approve naming the server (session-bind): \"… to use GitHub key for github.com?\""
pre prompt-approve-host "$(freeze 1000)"
expect prompt-approve-host "$(has 'for github.com\?')"
compact prompt-approve-not-system "mode=approve&once=0&system=0" "--approve for a program outside /usr and /opt: \"Not a system app. Allow it only if you started it yourself.\""
pre prompt-approve-not-system "$(freeze 1000)"
expect prompt-approve-not-system "$(has 'Not a system app')"
compact prompt-approve-forwarded "mode=approve&once=0&forwarded=1&host=github.com" "--approve through a forwarded connection: the warning line"
pre prompt-approve-forwarded "$(freeze 1000)"
expect prompt-approve-forwarded "$(has 'Through a forwarded connection')"
compact prompt-approve-all "mode=approve&once=0&system=0&forwarded=1&host=github.com" "--approve with every warning at once (a forwarded connection, not a system app, the server): what 0.5.3 does with too much text for 200 px"
pre prompt-approve-all "$(freeze 1000)"
expect prompt-approve-all "$(has 'Through a forwarded connection') && $(has 'Not a system app')"

# ── the items (unlocked) ──
scene main "$U" "All items: the full rail (kinds, Tags, Folders, Trash, Settings, \"Up to date · 2 min ago\", the version), the list (19), the first item (Azure DevOps, an SSH key)"
expect main "__shot.title(/^All items\$/) && $(has '19 items')"
scene main-logins "$U" "Logins (9)" "$(ui "u.pick({ kind: 'login' })")"
expect main-logins "__shot.title(/^Logins\$/)"
scene main-notes "$U" "Notes (2)" "$(ui "u.pick({ kind: 'note' })")"
expect main-notes "__shot.title(/^Notes\$/)"
scene main-cards "$U&view=cards" "Cards (3): Visa •• 4242, Work Amex, Old Mastercard (Expired)"
expect main-cards "__shot.title(/^Cards\$/) && $(has 'Expired')"
scene main-addresses "$U&view=addresses" "Addresses (2): Home, Work"
expect main-addresses "__shot.title(/^Addresses\$/)"
scene main-tag "$U" "The tag work" "$(ui "u.pick({ tag: 'work' })")"
expect main-tag "__shot.title(/^work\$/)"
scene main-folder "$U" "The folder From KeePass" "$(ui "u.pick({ folder: 'From KeePass' })")"
expect main-folder "__shot.title(/^From KeePass\$/)"
scene main-trash "$U&view=trash" "Trash: Old forum, Old Wi-Fi, the note under the list, Restore on the item; New disabled"
expect main-trash "__shot.title(/^Trash\$/) && $(has 'Items stay in Trash until you restore them.')"
scene main-search "$U" "Search \"git\": the matches best first, \"N of 19 items\", the clear button" "$(ty "'.safe-search input'" git)"
expect main-search "$(has 'of 19 items')"
scene main-search-empty "$U" "A search that finds nothing: \"Nothing matches “zzqx”\", Clear the search" "$(ty "'.safe-search input'" zzqx)"
expect main-search-empty "$(has 'Nothing matches “zzqx”')"
scene main-search-empty-narrowed "$U" "Nothing found among Logins: \"Only Logins were searched…\", Search all items" "$(ui "u.pick({ kind: 'login' })")" "$(ty "'.safe-search input'" zzqx)"
expect main-search-empty-narrowed "$(has 'Only Logins were searched') && $(has 'Search all items')"
scene main-new-menu "$U" "New on All items: the menu (Login, Note, Card, Address, SSH key)" "$(press '^New$' "'.safe-appbar'")"
expect main-new-menu "__shot.text('.safe-appbar .ewe-menu', /SSH key/)"
scene main-empty "$U&empty=1" "An empty safe: \"Your safe is empty\", Add a login, Import…"
expect main-empty "$(has 'Your safe is empty')"
scene main-empty-logins "$U&empty=1" "No logins: \"No logins yet\", New login, Import…" "$(ui "u.pick({ kind: 'login' })")"
expect main-empty-logins "$(has 'No logins yet')"
scene main-empty-cards "$U&empty=1" "No cards: \"No cards yet\", New card" "$(ui "u.pick({ kind: 'card' })")"
expect main-empty-cards "$(has 'No cards yet')"
scene main-trash-empty "$U&empty=1&view=trash" "Trash is empty, Show all items"
expect main-trash-empty "$(has 'Trash is empty')"
scene main-readonly "$U&readonly=1" "A read-only safe: the warning banner with the daemon's reasons, New and Edit disabled, \"· read-only\""
expect main-readonly "$(has 'Read-only: saving would lose data another app added')"
scene main-sync-pending "$U&sync=pending" "The rail's foot: \"Waiting to upload\" (info)"
expect main-sync-pending "__shot.text('.safe-state', /Waiting to upload/)"
scene main-sync-offline "$U&sync=offline" "The rail's foot: \"Offline\" (warning)"
expect main-sync-offline "__shot.text('.safe-state', /Offline/)"
scene main-sync-error "$U&sync=error" "The rail's foot: \"Couldn’t sync\" (warning)"
expect main-sync-error "__shot.text('.safe-state', /Couldn’t sync/)"
scene main-sync-local "$U&sync=local" "The rail's foot for a This-computer safe: \"On this computer only\""
expect main-sync-local "__shot.text('.safe-state', /On this computer only/)"
scene main-sync-attention "$U&sync=rollback" "The rail's foot: \"Needs attention\" (the place gave an older copy)"
expect main-sync-attention "__shot.text('.safe-state', /Needs attention/)"
scene main-ssh-keys-empty "$U&empty=1&view=sshkeys" "SSH keys with none yet: the empty list and \"Add an SSH key\" in the item column"
expect main-ssh-keys-empty "$(has 'Add an SSH key')"

# ── one item of each kind (the one-time code's countdown held at 21 s) ──
scene item-login "$U&select=github" "A login (GitHub): username, password hidden, one-time code (284 957, 21 s), passkey, two websites, an app, tags, notes, the foot" "$detail"
pre item-login "$(freeze 1000)"
expect item-login "__shot.item(/^GitHub\$/) && $(has '284 957')"
scene item-login-revealed "$U&select=github" "The password shown (the eye; it hides itself after 30 s)" "$detail" "$(press 'Show the password' "'.safe-kv'")"
pre item-login-revealed "$(freeze 1000)"
expect item-login-revealed "!document.querySelector('.safe-secret.is-hidden')"
scene item-login-end "$U&select=github" "The login scrolled to its end (notes, \"Changed 12 Sep · Up to date in your ewe account\")" "$detail" "$end"
pre item-login-end "$(freeze 1000)"
expect item-login-end "$(has 'Changed 12 Sep')"
scene item-login-plain "$U&select=discord" "A plain login (Discord): username, password, website, app, tag" "$detail"
expect item-login-plain "__shot.item(/^Discord\$/)"
scene item-login-empty "$U" "A login with nothing in it: \"Nothing saved in this login yet.\", Add details" "__shot.open('School portal')"
pre item-login-empty "$(wrap list "(r, a) => (a.deleted || a.kind || a.tag) ? r : { ...r, items: [...r.items, $blank].sort((x, y) => x.title.localeCompare(y.title)) }")" "$(over show "(a) => a.id === '0b6d2a1c-eeee-4c3d-8e9f-0a1b2c3d4e0e' ? { ok: true, item: { ...$blank, notes: '' } } : undefined")"
expect item-login-empty "$(has 'Nothing saved in this login yet.')"
scene item-note "$U&select=home%20wi-fi" "A note (Home Wi-Fi): its text in plain view, Copy, tags" "$detail"
expect item-note "__shot.item(/^Home Wi-Fi\$/) && $(has 'shepherd-5g')"
scene item-note-lines "$U&select=github%20recovery%20codes" "A note of several lines (GitHub recovery codes)" "$detail"
expect item-note-lines "__shot.item(/^GitHub recovery codes\$/)"
scene item-card "$U&select=card" "A card (Visa •• 4242): number •••• 4242, security code, PIN hidden, expiry 08/29, name on card, tags, notes" "$detail"
expect item-card "__shot.item(/^Visa •• 4242\$/)"
scene item-card-revealed "$U&select=card" "The card number shown (grouped: 4242 4242 4242 4242)" "$detail" "$(press 'Show the card number' "'.safe-kv'")"
expect item-card-revealed "$(has '4242 4242 4242 4242')"
scene item-card-expired "$U" "An expired card (Old Mastercard): the Expired badge on the expiry" "__shot.open('Old Mastercard')"
expect item-card-expired "__shot.item(/^Old Mastercard\$/) && __shot.text('.safe-kv', /Expired/)"
scene item-address "$U&select=address" "An address (Home): every part to copy, the country by name" "$detail"
expect item-address "__shot.item(/^Home\$/) && $(has '12 Rustaveli Ave')"
scene item-ssh-key "$U&select=key" "An SSH key (GitHub key) in SSH keys: public key, fingerprint, type, \"ewe Safe’s SSH agent is off…\" (Open SSH), used by github.com, last used 2 min ago, Connect…" "$detail"
expect item-ssh-key "__shot.item(/^GitHub key\$/) && $(has 'SSH agent is off')"
scene item-ssh-key-agent "$U&select=key&gate=good" "An SSH key with the agent on: \"ssh and git can use it through ewe Safe.\"" "$detail"
expect item-ssh-key-agent "$(has 'ssh and git can use it through ewe Safe.')"
scene item-passkey-remove "$U&select=github" "Remove the passkey? — the danger dialog (Keep it, Remove passkey)" "$detail" "$(press '^Remove…$' "'.safe-kv'")"
pre item-passkey-remove "$(freeze 1000)"
expect item-passkey-remove "__shot.dialog(/Remove the passkey\?/)"
scene item-menu "$U&select=github" "The item's ⋯ menu: Move to Trash" "$detail" "$(press 'More for GitHub' "'.safe-dhead'")"
pre item-menu "$(freeze 1000)"
expect item-menu "__shot.text('.safe-detail .ewe-menu', /Move to Trash/)"
scene item-trash "$U&view=trash" "An item in Trash (Old forum): \"· in Trash\", Restore" "__shot.open('Old forum')"
expect item-trash "__shot.item(/^Old forum\$/) && $(has 'Restore')"
scene toast-copied "$U&select=github" "Copy the password: the toast \"Copied the password. It clears in 30 s.\" with its timer bar (held)" "$detail" "__shot.freeze(30000)" "$(press 'Copy the password' "'.safe-kv'")"
pre toast-copied "$(freeze 1000)"
expect toast-copied "$(has 'Copied the password. It clears in 30 s.')"
scene toast-error "$U&select=discord" "A copy that failed: the toast with the daemon's sentence" "$detail" "__shot.freeze(4000)" "__shot.mock('copy', () => $(fail locked 'Safe is locked.'))" "$(press 'Copy the password' "'.safe-kv'")"
expect toast-error "__shot.text('.ewe-toast', /Safe is locked./)"
scene toast-trash "$U&select=discord" "Move to Trash: the toast \"Moved “Discord” to Trash.\"" "$detail" "__shot.freeze(4000)" "$(press 'More for Discord' "'.safe-dhead'")" "$(press 'Move to Trash' "'.safe-detail .ewe-menu'")"
expect toast-trash "__shot.text('.ewe-toast', /Moved “Discord” to Trash./)"

# ── the editor (the generator's strings follow mock-shot.py's fixed rule) ──
scene edit-new-login "$U&edit=new" "New login: the generator open under the password (Characters, 20, digits and symbols)"
expect edit-new-login "__shot.item(/^New login\$/) && document.querySelector('.safe-gen')"
scene edit-new-login-end "$U&edit=new" "New login scrolled to its end: websites, apps, tags, notes, Cancel / Save" "$end"
expect edit-new-login-end "__shot.item(/^New login\$/)"
scene edit-new-login-error "$U&edit=new" "Save with no title: \"A title is needed.\" (scrolled to it)" "$(press 'Close the generator')" "__shot.submit('.safe-editor')" "$end"
expect edit-new-login-error "$(has 'A title is needed.')"
scene edit-login "$U&edit=github" "Edit login (GitHub): the password loaded (dots), websites and apps as chips, tags"
expect edit-login "__shot.item(/^Edit login\$/) && document.querySelector('.safe-pwrow input')?.value.length > 0"
scene edit-login-shown "$U&edit=github" "Edit login with the password shown" "$(press 'Show password' "'.safe-pwrow'")"
expect edit-login-shown "document.querySelector('.safe-pwrow input')?.type === 'text' && document.querySelector('.safe-pwrow input')?.value.length > 0"
scene edit-login-end "$U&edit=github" "Edit login scrolled to its end" "$end"
expect edit-login-end "__shot.item(/^Edit login\$/)"
scene edit-login-picker "$U&edit=github" "Pick a window…: the open windows' classes (Super+P fills into them)" "$(press 'Pick a window…')"
expect edit-login-picker "__shot.text('.safe-pick', /kitty/)"
scene edit-new-note "$U" "New note" "$(ui "u.editing = { mode: 'new', kind: 'note' }")"
expect edit-new-note "__shot.item(/^New note\$/)"
scene edit-new-card "$U&new=card" "New card: number and code shown while typed, expiry MM/YY, name, PIN, brand from the number, the encryption note"
expect edit-new-card "__shot.item(/^New card\$/)"
scene edit-new-card-typed "$U&new=card" "New card typed: the number in groups, the Visa badge, the check-digit warning (\"… ewe Safe saves it anyway.\")" "$(ty "'#safe-card-number'" '4242 4242 4242 4241')" "$(ty "'.safe-form input[placeholder=\"MM/YY\"]'" 08/29)" "$(ty "document.querySelectorAll('.safe-pair')[1].querySelector('input')" 'Sam Shepherd')"
expect edit-new-card-typed "$(has 'ewe Safe saves it anyway') && __shot.text('.ewe-field__label .ewe-badge', /Visa/)"
scene edit-new-card-error "$U&new=card" "Save with a half expiry: \"The expiry is a month and a year: MM/YY.\"" "$(ty "'.safe-form input[placeholder=\"MM/YY\"]'" 1)" "__shot.submit('.safe-editor')" "$end"
expect edit-new-card-error "$(has 'The expiry is a month and a year: MM\/YY.')"
scene edit-card "$U&edit=card" "Edit card (Visa •• 4242): number, code and PIN loaded hidden"
expect edit-card "__shot.item(/^Edit card\$/) && document.querySelector('#safe-card-number')?.value.length > 0"
scene edit-card-end "$U&edit=card" "Edit card scrolled to its end: brand, tags, notes, the encryption note, Cancel / Save" "$end"
expect edit-card-end "__shot.item(/^Edit card\$/)"
scene edit-new-address "$U&new=address" "New address: every part, the country list"
expect edit-new-address "__shot.item(/^New address\$/)"
scene edit-address "$U&edit=address" "Edit address (Home): the parts loaded"
expect edit-address "__shot.item(/^Edit address\$/) && [...document.querySelectorAll('.safe-form input')].some((i) => i.value === '12 Rustaveli Ave')"
scene edit-address-end "$U&edit=address" "Edit address scrolled to its end" "$end"
expect edit-address-end "__shot.item(/^Edit address\$/)"
scene edit-saving "$U&edit=github" "Save pressed, the daemon still saving: \"Saving…\"" "$(ty "document.querySelectorAll('.safe-form input')[0]" 'GitHub (work)')" "__shot.submit('.safe-editor')" "$end"
pre edit-saving "$(hang edit)"
expect edit-saving "$(has 'Saving…')"

# ── the generator ──
scene generator "$U&edit=new" "The generator: Characters, length 20, digits and symbols on, \"Very strong · about 120 bits\", Use this password"
expect generator "__shot.text('.safe-gen', /about 120 bits/)"
scene generator-words "$U&edit=new" "Words: five words, \"Good · about 65 bits\"" "$(press '^Words$' "'.safe-gen'")"
expect generator-words "__shot.text('.safe-gen', /amble-crisp-lantern-oyster-velvet/)"
scene generator-no-symbols "$U&edit=new" "Characters without symbols (about 116 bits)" "$(press '^Symbols$' "'.safe-gen'")"
expect generator-no-symbols "__shot.text('.safe-gen', /about 116 bits/)"
scene generator-short "$U&edit=new" "Length 8: \"Fair · about 48 bits\"" "$(ty "'.safe-gen input[type=range]'" 8)"
expect generator-short "__shot.text('.safe-gen', /about 48 bits/)"
scene generator-edit "$U&edit=github&gen=1" "The generator open in Edit login"
expect generator-edit "__shot.item(/^Edit login\$/) && document.querySelector('.safe-gen')"

# ── a new SSH key from the SSH keys list (inline in the item column) ──
scene ssh-key-new "$U&view=sshkeys" "SSH keys → New: \"Add an SSH key\", Make a new key (Ed25519, ECDSA P-256, RSA 3072)" "$(press '^New$' "'.safe-appbar'")"
expect ssh-key-new "$(has 'Add an SSH key') && $(has 'RSA 3072')"
scene ssh-key-new-file "$U&view=sshkeys" "Add a key file: the private key path, Choose…, title optional" "$(press '^New$' "'.safe-appbar'")" "$(press '^Add a key file$' "'.safe-detail'")"
expect ssh-key-new-file "$(has 'Private key') && $(has 'OpenSSH or PEM')"
scene ssh-key-new-file-chosen "$U&view=sshkeys" "Add a key file with a file chosen (~/.ssh/id_ed25519)" "$(press '^New$' "'.safe-appbar'")" "$(press '^Add a key file$' "'.safe-detail'")" "$(press '^Choose…$' "'.safe-detail'")"
expect ssh-key-new-file-chosen "document.querySelector('.safe-detail input.mono')?.value === '/home/sam/.ssh/id_ed25519'"
scene ssh-key-new-passphrase "$U&view=sshkeys" "A key file with a passphrase: the daemon's sentence and the Passphrase field" "$(press '^New$' "'.safe-appbar'")" "$(press '^Add a key file$' "'.safe-detail'")" "$(press '^Choose…$' "'.safe-detail'")" "__shot.submit('.safe-detail .safe-editor')"
pre ssh-key-new-passphrase "$(over ssh_add "() => $(fail bad-request 'This key has a passphrase: give it too.')")"
expect ssh-key-new-passphrase "$(has 'This key has a passphrase: give it too.') && $(has 'Passphrase')"
scene ssh-key-new-error "$U&view=sshkeys" "Make the key with no title: \"A title is needed.\"" "$(press '^New$' "'.safe-appbar'")" "__shot.submit('.safe-detail .safe-editor')"
expect ssh-key-new-error "$(has 'A title is needed.')"
scene ssh-key-new-busy "$U&view=sshkeys" "Make the key pressed: \"Making…\"" "$(press '^New$' "'.safe-appbar'")" "$(ty "'.safe-detail .safe-form input'" 'Laptop key')" "__shot.submit('.safe-detail .safe-editor')"
pre ssh-key-new-busy "$(hang ssh_new)"
expect ssh-key-new-busy "$(has 'Making…')"

# ── the SSH page (docs/GATE.md S28): the gate, Connect, keys, hosts, computers ──
scene ssh "$U&view=ssh" "SSH, the agent off: \"Make ewe Safe your SSH agent\" with Ask before a key is used (Once per start), Turn on; Connect's places below"
expect ssh "__shot.title(/^SSH\$/) && $(has 'Make ewe Safe your SSH agent') && $(has 'GitHub')"
scene ssh-keys "$U&view=ssh" "SSH scrolled to Keys: three keys (type, fingerprint, last used, used by), Copy, Connect…, ⋯" "$(sec Keys)"
expect ssh-keys "$(has 'Not used on this computer yet')"
scene ssh-hosts "$U&view=ssh" "SSH scrolled to Hosts: ewe.conf's hosts and two of your own (yours), their keys, Open, Check, ⋯" "$(sec Hosts)"
expect ssh-hosts "__shot.row('work-proxy') && __shot.row('home-pc')"
scene ssh-end "$U&view=ssh" "SSH scrolled to its end: Your ewe computers (online, offline, not paired), where this lives" "$end"
expect ssh-end "$(has 'Your ewe computers') && $(has 'not paired with this computer')"
scene ssh-approval-first-use "$U&view=ssh" "The agent's card with Once per app chosen: its own sentence" "$(press '^Once per app$' "'.safe-gatecard'")"
expect ssh-approval-first-use "$(has 'asks the first time each app uses a key')"
scene ssh-gate-old "$U&view=ssh&gate=old" "The agent on but ssh still asks 1Password: \"1Password still answers ssh for work and work-proxy\", Move SSH to ewe Safe, Import from 1Password"
expect ssh-gate-old "$(has 'still answers ssh for work and work-proxy')"
scene ssh-gate-1password "$U&view=ssh&gate=1password" "The gate on but not finished: \"Finish moving SSH to ewe Safe\", what is left, the agent's row (warning)"
expect ssh-gate-1password "$(has 'Finish moving SSH to ewe Safe')"
scene ssh-gate-good "$U&view=ssh&gate=good" "All good: the agent's row (success), Ask before a key is used, the note about your own lines (nas); Connect shows Connected"
expect ssh-gate-good "$(has 'On. Every ssh and git on this computer asks ewe Safe for keys.')"
scene ssh-gate-problem "$U&view=ssh&gate=problem" "The gate can't go on: the danger alert with the daemon's sentence (a symlinked ~/.ssh/ewe-safe)"
expect ssh-gate-problem "$(has 'can’t be your SSH agent yet')"
scene ssh-confirm-never "$U&view=ssh&gate=good" "Ask before a key is used = Never: its warning sentence"
pre ssh-confirm-never "$(wrap ssh_status "(r) => ({ ...r, confirm: 'never' })")"
expect ssh-confirm-never "$(has 'Any app can use your keys without a question')"
scene ssh-loading "$U&view=ssh" "SSH before the daemon answers: \"Looking at your SSH setup…\", \"Loading the places…\""
pre ssh-loading "$(hang ssh_status)" "$(hang ssh_services)"
expect ssh-loading "$(has 'Looking at your SSH setup…') && $(has 'Loading the places…')"
scene ssh-empty "$U&view=ssh&empty=1&hosts=0&remote=empty" "SSH with no keys, no hosts, no other computers (scrolled to its end): the three empty states" "$end"
expect ssh-empty "$(has 'No SSH keys yet') && $(has 'No hosts yet') && $(has 'No other ewe computers yet')"
scene ssh-remote-offline "$U&view=ssh&remote=offline" "Your ewe computers all offline (scrolled to its end)" "$end"
expect ssh-remote-offline "$(has 'Your ewe computers') && !$(has 'Online')"
scene ssh-no-remote "$U&view=ssh&remote=0" "Without ewe-remote: no \"Your ewe computers\" (scrolled to its end)" "$end"
expect ssh-no-remote "!$(has 'Your ewe computers') && $(has 'follow your ewe account')"
scene ssh-signing "$U&view=ssh&gate=good&signing=1" "Git signs commits with the GitHub key: the Signs commits badge" "$(sec Keys)"
expect ssh-signing "$(has 'Signs commits')"
scene ssh-key-menu "$U&view=ssh" "A key's ⋯ menu: Sign Git commits with this key, Show the item" "$(sec Keys)" "$(press 'More for GitHub key')"
expect ssh-key-menu "__shot.text('.safe-page .ewe-menu', /Sign Git commits with this key/)"
scene ssh-host-menu "$U&view=ssh" "A host's ⋯ menu: Edit, Remove…" "$(sec Hosts)" "$(press 'More for github.com')"
expect ssh-host-menu "__shot.text('.safe-page .ewe-menu', /Remove…/)"
scene ssh-gate-menu "$U&view=ssh&gate=good" "The agent's ⋯ menu: Turn off ewe Safe’s SSH agent…" "$(press 'More for the SSH agent')"
expect ssh-gate-menu "__shot.text('.safe-page .ewe-menu', /Turn off/)"
scene ssh-turn-off "$U&view=ssh&gate=good" "Turn off ewe Safe’s SSH agent? — the danger dialog" "$(press 'More for the SSH agent')" "$(press 'Turn off ewe Safe’s SSH agent…')"
expect ssh-turn-off "__shot.dialog(/Turn off ewe Safe’s SSH agent\?/)"
scene ssh-host-remove "$U&view=ssh" "Remove github.com? — the danger dialog" "$(sec Hosts)" "$(press 'More for github.com')" "$(press '^Remove…$' "'.safe-page .ewe-menu'")"
expect ssh-host-remove "__shot.dialog(/Remove github.com\?/)"
scene ssh-host-check-ok "$U&view=ssh" "Check on github.com: \"Connected to GitHub as sam.\"" "$(sec Hosts)" "__shot.press(__shot.row('github.com'), /^Check\$/)"
expect ssh-host-check-ok "$(has 'Connected to GitHub as sam.')"
scene ssh-host-check-fail "$U&view=ssh&test=fail" "Check fails: \"GitHub doesn't know this key yet…\"" "$(sec Hosts)" "__shot.press(__shot.row('github.com'), /^Check\$/)"
expect ssh-host-check-fail "$(has "GitHub doesn't know this key yet")"
scene ssh-host-check-changed "$U&view=ssh&test=changed" "Check finds the server's key changed: the danger line" "$(sec Hosts)" "__shot.press(__shot.row('github.com'), /^Check\$/)"
expect ssh-host-check-changed "$(has "The server's key changed")"
scene ssh-host-check-unreachable "$U&view=ssh" "Check on work-proxy: \"Safe couldn't reach proxy.example.com…\"" "$(sec Hosts)" "__shot.press(__shot.row('work-proxy'), /^Check\$/)"
expect ssh-host-check-unreachable "$(has "couldn't reach proxy.example.com")"
scene ssh-host-checking "$U&view=ssh" "Check running: \"Checking github.com…\"" "$(sec Hosts)" "__shot.press(__shot.row('github.com'), /^Check\$/)"
pre ssh-host-checking "$(hang ssh_test)"
expect ssh-host-checking "$(has 'Checking github.com…')"
scene ssh-sign-email "$U&view=ssh&email=0" "Sign Git commits when git has no user.email: the \"Your Git email\" dialog" "$(sec Keys)" "$(press 'More for GitHub key')" "$(press 'Sign Git commits with this key')"
expect ssh-sign-email "__shot.dialog(/Your Git email/)"
scene ssh-sign-email-error "$U&view=ssh&email=0" "Your Git email left empty: \"Type the email you use in Git.\" (a typed address without @ is stopped by WebKit's own email check first)" "$(sec Keys)" "$(press 'More for GitHub key')" "$(press 'Sign Git commits with this key')" "__shot.submit('.ewe-dialog input')"
expect ssh-sign-email-error "$(has 'Type the email you use in Git.')"
scene ssh-host-add "$U&view=ssh" "Add a host: the sheet (name, address, user, port, key)" "$(sec Hosts)" "$(press '^Add a host$' "'.safe-page'")"
expect ssh-host-add "__shot.sheet(/^Add a host\$/)"
scene ssh-host-add-error "$U&view=ssh" "Add a host saved empty: \"Give the host a name. You type it after ssh.\"" "$(sec Hosts)" "$(press '^Add a host$' "'.safe-page'")" "__shot.submit('#safe-host-form')"
expect ssh-host-add-error "$(has 'Give the host a name. You type it after ssh.')"
scene ssh-host-edit "$U&view=ssh" "Edit dev-vm: the name kept, its address, user and key (Work laptop)" "$(sec Hosts)" "$(press 'More for dev-vm')" "$(press '^Edit$' "'.safe-page .ewe-menu'")"
expect ssh-host-edit "__shot.sheet(/^Edit dev-vm\$/)"
scene ssh-key-new-sheet "$U&view=ssh" "New key, the sheet from the SSH page" "$(sec Keys)" "$(press '^New key$' "'.safe-page'")"
expect ssh-key-new-sheet "__shot.sheet(/^New key\$/)"
scene ssh-key-file-sheet "$U&view=ssh" "Add a key file, the sheet from the SSH page" "$(sec Keys)" "$(press '^Add a key file$' "'.safe-page'")"
expect ssh-key-file-sheet "__shot.sheet(/^Add a key file\$/)"

# ── Move SSH to ewe Safe (the takeover sheet) ──
scene ssh-takeover-checking "$U&takeover=1" "Move SSH to ewe Safe, the dry run still running: \"ewe Safe is looking at your SSH setup…\""
pre ssh-takeover-checking "$(hang ssh_takeover)"
expect ssh-takeover-checking "__shot.sheet(/Move SSH to ewe Safe/) && $(has 'is looking at your SSH setup')"
scene ssh-takeover "$U&takeover=1&gate=1password" "The plan: what moves, a passphrase field for the key file that has one, the keys only 1Password has (Import from 1Password)"
expect ssh-takeover "$(has 'Key files with a passphrase') && $(has 'only in 1Password')"
scene ssh-takeover-old "$U&takeover=1&gate=old" "The plan when ssh still asks 1Password: \"Every ssh on this computer asks ewe Safe first.\""
expect ssh-takeover-old "$(has 'Every ssh on this computer asks ewe Safe first.')"
scene ssh-takeover-nothing "$U&takeover=1&gate=good" "Nothing to move: \"ewe Safe already answers ssh here.\", Close"
expect ssh-takeover-nothing "$(has 'Nothing to move')"
scene ssh-takeover-moving "$U&takeover=1&gate=1password" "Move pressed: \"Moving…\"" "$(ty "'.ewe-sheet input[type=password]'" mock)" "$(press '^Move$' "'.ewe-sheet__foot'")"
pre ssh-takeover-moving "$(over ssh_takeover "(a) => a.dryRun ? undefined : __shotHANG")"
expect ssh-takeover-moving "$(has 'Moving…')"
scene ssh-takeover-done "$U&takeover=1&gate=1password" "Moved: \"ssh asks ewe Safe now\", what happened, the keys still only in 1Password, the key files you can delete" "$(ty "'.ewe-sheet input[type=password]'" mock)" "$(press '^Move$' "'.ewe-sheet__foot'")"
expect ssh-takeover-done "$(has 'ssh asks ewe Safe now')"
scene ssh-takeover-error "$U&takeover=1" "The dry run failed: the danger alert, Try again" ""
pre ssh-takeover-error "$(over ssh_takeover "() => $(fail internal "ewe-conf didn't answer.")")"
expect ssh-takeover-error "$(has "ewe-conf didn't answer.") && $(has 'Try again')"

# ── Connect (the sheet: pick a place, then Key → Add it there → Check) ──
scene connect-pick "$U&connect=pick" "Connect: pick a place (Git, Cloud, Server)"
expect connect-pick "__shot.sheet(/^Connect\$/) && $(has 'Where do you want to connect\? Pick a place.')"
scene connect-pick-key "$U&select=key" "Connect… from an SSH key: \"Where do you want to use GitHub key?\"" "$detail" "$(press '^Connect…$' "'.safe-dhead'")"
expect connect-pick-key "$(has 'Where do you want to use GitHub key\?')"
scene connect-github "$U&connect=github" "Connect to GitHub, step 1 Key: A new key (recommended, named GitHub), A key you have"
expect connect-github "__shot.sheet(/Connect to GitHub/) && $(has 'A new key \(recommended\)')"
scene connect-github-mine "$U&connect=github" "Step 1 with A key you have: the key list (GitHub key)" "$(press '^A key you have' "'.ewe-sheet'")"
expect connect-github-mine "document.querySelector('.ewe-sheet select')"
scene connect-github-conflict "$U&connect=github" "A new key for github.com, which uses another key: the warning with a second name (github-2), Use this name, Use this key instead" "$(press '^Continue$' "'.ewe-sheet__foot'")"
expect connect-github-conflict "$(has 'github.com already uses the key GitHub key')"
scene connect-github-step2 "$U&connect=github" "Step 2 Add it to GitHub: the public key with Copy, the steps, Open GitHub, Also sign my Git commits" "$(press '^A key you have' "'.ewe-sheet'")" "$(press '^Continue$' "'.ewe-sheet__foot'")"
expect connect-github-step2 "$(has 'Your public key · GitHub key') && $(has 'Open GitHub')"
scene connect-github-copied "$U&connect=github" "Step 2 after Copy: \"Copied\"" "$(press '^A key you have' "'.ewe-sheet'")" "$(press '^Continue$' "'.ewe-sheet__foot'")" "$(press '^Copy$' "'.safe-pubkey'")"
expect connect-github-copied "__shot.text('.safe-pubkey', /Copied/)"
scene connect-github-sign-email "$U&connect=github&email=0" "Step 2, sign commits when git has no user.email: Your Git email under the box" "$(press '^A key you have' "'.ewe-sheet'")" "$(press '^Continue$' "'.ewe-sheet__foot'")" "$(press 'Also sign my Git commits' "'.ewe-sheet'")"
expect connect-github-sign-email "$(has 'Your Git email')"
scene connect-github-step3 "$U&connect=github" "Step 3 Check: \"ewe Safe connects to github.com the way ssh does…\", Check" "$(press '^A key you have' "'.ewe-sheet'")" "$(press '^Continue$' "'.ewe-sheet__foot'")" "$(press '^Continue$' "'.ewe-sheet__foot'")"
expect connect-github-step3 "$(has 'the way ssh does, to see that the key works')"
scene connect-github-checked "$U&connect=github" "Step 3 checked: \"Connected to GitHub as sam.\", the git address to use" "$(press '^A key you have' "'.ewe-sheet'")" "$(press '^Continue$' "'.ewe-sheet__foot'")" "$(press '^Continue$' "'.ewe-sheet__foot'")" "$(press '^Check$' "'.ewe-sheet'")"
expect connect-github-checked "$(has 'Connected to GitHub as sam.') && $(has 'In git, use addresses like this')"
scene connect-github-check-fail "$U&connect=github&test=fail" "Step 3, the check failed: the warning, \"Did you add the key…\", What ssh said (open)" "$(press '^A key you have' "'.ewe-sheet'")" "$(press '^Continue$' "'.ewe-sheet__foot'")" "$(press '^Continue$' "'.ewe-sheet__foot'")" "$(press '^Check$' "'.ewe-sheet'")" "(document.querySelector('.ewe-sheet details').open = true)"
expect connect-github-check-fail "$(has 'Did you add the key on the GitHub page') && document.querySelector('.ewe-sheet details')?.open"
scene connect-azure "$U&connect=azure-devops" "Connect to Azure DevOps: an RSA key only, the Organization field"
expect connect-azure "$(has 'takes only RSA keys') && $(has 'Organization')"
scene connect-gitea-error "$U&connect=gitea" "Connect to Gitea or Forgejo without its server: \"Server: this is needed.\"" "$(press '^Continue$' "'.ewe-sheet__foot'")"
expect connect-gitea-error "$(has 'Server: this is needed.')"
scene connect-server "$U&connect=server" "Connect to a server, step 2: address, user, port, Open a terminal" "$(press '^Continue$' "'.ewe-sheet__foot'")"
expect connect-server "$(has 'Open a terminal') && $(has 'ewe Safe opens a terminal that puts your public key on the server')"
scene connect-server-error "$U&connect=server" "Open a terminal with no address: \"Type the server’s address and your user name on it.\"" "$(press '^Continue$' "'.ewe-sheet__foot'")" "$(press '^Open a terminal$' "'.ewe-sheet'")"
expect connect-server-error "$(has 'Type the server’s address and your user name on it.')"
scene connect-server-terminal "$U&connect=server" "The terminal opened: the key shown, \"A terminal opened. Type your password for the server there…\"" "$(press '^Continue$' "'.ewe-sheet__foot'")" "$(ty "document.querySelectorAll('.ewe-sheet .safe-fields input')[0]" server.example.org)" "$(ty "document.querySelectorAll('.ewe-sheet .safe-fields input')[1]" sam)" "$(press '^Open a terminal$' "'.ewe-sheet'")"
expect connect-server-terminal "$(has 'A terminal opened.')"
scene connect-cloud "$U&connect=aws" "Connect to AWS EC2, step 2: the key, the steps, Open AWS EC2, When your VM is ready (address, user, name)" "$(press '^Continue$' "'.ewe-sheet__foot'")"
expect connect-cloud "$(has 'When your VM is ready')"
scene connect-cloud-saved "$U&connect=aws" "The VM's address saved: \"Saved. Use it with: ssh 20.61.14.9\"" "$(press '^Continue$' "'.ewe-sheet__foot'")" "$(ty "document.querySelectorAll('.ewe-sheet .safe-fields input')[0]" 20.61.14.9)" "$(press '^Save the address$' "'.ewe-sheet'")"
expect connect-cloud-saved "$(has 'Saved. Use it with: ssh 20.61.14.9')"
scene connect-cloud-check-later "$U&connect=aws" "Step 3 with no address yet: \"Add your VM’s address first (step 2)…\"" "$(press '^Continue$' "'.ewe-sheet__foot'")" "$(press '^Continue$' "'.ewe-sheet__foot'")"
expect connect-cloud-check-later "$(has 'Add your VM’s address first')"
scene connect-busy "$U&connect=github" "Continue pressed, the key being made: \"Making the key…\"" "$(press '^Continue$' "'.ewe-sheet__foot'")"
pre connect-busy "$(hang ssh_connect)"
expect connect-busy "$(has 'Making the key…')"

# ── Import (from 1Password) ──
scene import "$U&view=import" "Import: From (1Password export file chosen), No file chosen, the passkeys line, the folder, Skip logins…, Check first (disabled)"
expect import "__shot.title(/^Import\$/) && $(has 'No file chosen')"
scene import-file "$U&view=import" "A .1pux file chosen (its name and full path)" "$(press '^Choose file…$')"
expect import-file "$(has '1PasswordExport.1pux')"
scene import-op "$U&view=import" "Straight from the 1Password app: the Vault field instead of a file" "$(press '^Straight from the 1Password app' "'.safe-page'")"
expect import-op "$(has 'Empty = every vault')"
scene import-csv "$U&view=import" "1Password CSV: \"A .csv file from 1Password\"" "$(press '^1Password CSV' "'.safe-page'")"
expect import-csv "$(has 'A .csv file from 1Password')"
scene import-checking "$U&view=import" "Check first pressed, the dry run still running: \"Checking…\"" "$(press '^Choose file…$')" "$(press '^Check first$')"
pre import-checking "$(hang import_items)"
expect import-checking "$(has 'Checking…')"
scene import-report "$U&view=import" "The dry run's report: What will come in (142 logins, 9 notes, 18 codes, 3 attachments, 4 duplicates kept, 2 skipped), the skipped items, Back, Import 151 items" "$(press '^Choose file…$')" "$(press '^Check first$')"
expect import-report "$(has 'What will come in') && $(has 'Import 151 items')"
scene import-report-end "$U&view=import" "The report scrolled to its end" "$(press '^Choose file…$')" "$(press '^Check first$')" "$end"
expect import-report-end "$(has 'Import 151 items')"
scene import-report-skip "$U&view=import" "The report with Skip logins ewe Safe already has: \"Duplicates, skipped\"" "$(press '^Choose file…$')" "__shot.click('label.ewe-check')" "$(press '^Check first$')"
expect import-report-skip "$(has 'Duplicates, skipped')"
scene import-importing "$U&view=import" "Import pressed: \"Importing…\"" "$(press '^Choose file…$')" "$(press '^Check first$')" "$(press '^Import 151 items$')"
pre import-importing "$(over import_items "(a) => a.dryRun ? undefined : __shotHANG")"
expect import-importing "$(has 'Importing…')"
scene import-done "$U&view=import" "Imported: \"Imported 151 items\", Delete the export file now (its path), \"Super+P still uses 1Password\" with Use ewe Safe for Super+P, Show my items" "$(press '^Choose file…$')" "$(press '^Check first$')" "$(press '^Import 151 items$')"
expect import-done "$(has 'Imported 151 items') && $(has 'Delete the export file now') && $(has 'Super\+P still uses 1Password')"
scene import-done-superp "$U&view=import" "After Use ewe Safe for Super+P: \"Super+P now fills from ewe Safe\"" "$(press '^Choose file…$')" "$(press '^Check first$')" "$(press '^Import 151 items$')" "$(press '^Use ewe Safe for Super\+P$')"
expect import-done-superp "$(has 'Super\+P now fills from ewe Safe')"
scene import-done-op "$U&view=import" "Imported straight from the 1Password app (no file to delete)" "$(press '^Straight from the 1Password app' "'.safe-page'")" "$(press '^Check first$')" "$(press '^Import 151 items$')"
expect import-done-op "$(has 'Imported 151 items') && !$(has 'Delete the export file now')"
scene import-error "$U&view=import" "A file Safe can't read: \"ewe Safe can’t read that file: …\" (danger)" "$(press '^1Password CSV' "'.safe-page'")" "$(press '^Choose file…$')" "$(press '^Check first$')"
pre import-error "$(over import_items "() => $(fail source-error "The CSV file isn't UTF-8 text.")")"
expect import-error "$(has 'ewe Safe can’t read that file')"
scene import-error-op "$U&view=import" "The 1Password app didn't answer: op's own words" "$(press '^Straight from the 1Password app' "'.safe-page'")" "$(press '^Check first$')"
pre import-error-op "$(over import_items "() => $(fail source-error "1Password's command-line tool (op) isn't installed.")")"
expect import-error-op "$(has 'The 1Password app didn’t answer')"
scene import-old "$U&view=import&import=old" "A daemon without the import verb: \"This version of ewe Safe’s service can’t import yet…\"" "$(press '^Choose file…$')" "$(press '^Check first$')"
expect import-old "$(has 'can’t import yet')"
scene import-op-busy "$U&view=import" "Checking straight from 1Password: \"If 1Password asks, approve ewe Safe there…\"" "$(press '^Straight from the 1Password app' "'.safe-page'")" "$(press '^Check first$')"
pre import-op-busy "$(hang import_items)"
expect import-op-busy "$(has 'If 1Password asks, approve ewe Safe there')"

# ── Settings ──
scene settings "$U&view=settings" "Settings at the top: Place (Your ewe account, Up to date), Security (lock switches, Lock after, Clear copied passwords after, login unlock, Master password, Emergency Kit)"
expect settings "__shot.title(/^Settings\$/) && $(has 'Lock when the screen locks')"
scene settings-cards "$U&view=settings" "Settings scrolled to Cards and addresses" "$(sec 'Cards and addresses')"
expect settings-cards "$(has 'Ask for my password before filling a card')"
scene settings-keyring "$U&view=settings" "Settings scrolled to Keyring: Kept by GNOME Keyring (Opens at sign-in), the app secrets (names and dates)" "$(sec Keyring)"
expect settings-keyring "$(has 'Kept by GNOME Keyring')"
scene settings-end "$U&view=settings" "Settings scrolled to its end: Import and export, About" "$end"
expect settings-end "$(has 'Passwords, passkeys and SSH keys, in a standard KeePass file')"
scene settings-login-on "$U&view=settings&login=1" "Login unlock on: the switch on and \"Unlock ewe Safe when I sign in\" under it"
expect settings-login-on "$(has 'Unlock ewe Safe when I sign in')"
scene settings-sync-pending "$U&view=settings&sync=pending" "Place: Waiting to upload"
expect settings-sync-pending "$(has 'Your changes are saved on this computer')"
scene settings-sync-offline "$U&view=settings&sync=offline" "Place: Offline (\"cloud.example.org can’t be reached…\")"
expect settings-sync-offline "$(has 'can’t be reached. You can still read and change your safe')"
scene settings-sync-error "$U&view=settings&sync=error" "Place: Couldn’t sync, Open ewe Sync"
expect settings-sync-error "$(has 'Couldn’t sync') && $(has 'Open ewe Sync')"
scene settings-sync-local "$U&view=settings&sync=local" "Place: This computer only, \"Nothing is uploaded. Back up the file yourself.\""
expect settings-sync-local "$(has 'Nothing is uploaded. Back up the file yourself.')"
scene settings-sync-rollback "$U&view=settings&sync=rollback" "Place: Needs attention (the server gave an older copy)"
expect settings-sync-rollback "$(has 'Your server gave an older copy')"
scene settings-sync-single-writer "$U&view=settings&sync=single-writer" "Place: Needs attention (a server that can't stop two saves at once)"
expect settings-sync-single-writer "$(has 'This server can’t stop two saves at once')"
scene settings-keyring-broken "$U&view=settings&keyring=broken" "Keyring asking at every start: the warning with Fix the keyring password prompt, Asks at start" "$(sec Keyring)"
expect settings-keyring-broken "$(has 'The keyring asks for a password at every start')"
scene settings-keyring-locked "$U&view=settings&keyring=locked" "A locked second keyring: its row (\"Locked · 2 passwords\")" "$(sec Keyring)"
expect settings-keyring-locked "$(has 'Locked · 2 passwords')"
scene settings-keyring-none "$U&view=settings&keyring=none" "No keyring runs: \"No keyring runs now\", \"It starts when an app needs it.\"" "$(sec Keyring)"
expect settings-keyring-none "$(has 'No keyring runs now')"
scene settings-keyring-safe "$U&view=settings&keyring=safe" "ewe Safe keeps the apps' passwords: \"Kept by ewe Safe\"" "$(sec Keyring)"
expect settings-keyring-safe "$(has 'Kept by ewe Safe')"
scene settings-keyring-fixing "$U&view=settings&keyring=broken" "Fix the keyring pressed: \"Fixing…\"" "$(sec Keyring)" "$(press 'Fix the keyring password prompt')"
pre settings-keyring-fixing "$(hang keyring_repair)"
expect settings-keyring-fixing "$(has 'Fixing…')"
scene settings-keyring-fixed "$U&view=settings&keyring=broken" "The keyring fixed: the toast \"Fixed. 2 passwords moved into your login keyring…\"" "$(sec Keyring)" "__shot.freeze(7000)" "$(press 'Fix the keyring password prompt')"
expect settings-keyring-fixed "__shot.text('.ewe-toast', /Fixed. 2 passwords moved/)"
scene settings-password "$U&view=settings" "Change the master password: the dialog, empty" "$(press '^Change…$' "'.safe-page'")"
expect settings-password "__shot.dialog(/Change the master password/)"
scene settings-password-typed "$U&view=settings" "Change the master password typed twice: the Strength meter" "$(press '^Change…$' "'.safe-page'")" "$(ty "$dlg0" amble-crisp-lantern-oyster)" "$(ty "$dlg1" amble-crisp-lantern-oyster)"
expect settings-password-typed "__shot.dialog(/Change the master password/) && $(has 'Strength')"
scene settings-password-mismatch "$U&view=settings" "Two different passwords: \"The two passwords are not the same.\"" "$(press '^Change…$' "'.safe-page'")" "$(ty "$dlg0" amble-crisp-lantern-oyster)" "$(ty "$dlg1" amble-crisp)" "__shot.submit('.ewe-dialog input')"
expect settings-password-mismatch "$(has 'The two passwords are not the same.')"
scene settings-password-busy "$U&view=settings" "Change password pressed: \"Changing…\"" "$(press '^Change…$' "'.safe-page'")" "$(ty "$dlg0" amble-crisp-lantern-oyster)" "$(ty "$dlg1" amble-crisp-lantern-oyster)" "__shot.submit('.ewe-dialog input')"
pre settings-password-busy "$(hang passwd)"
expect settings-password-busy "$(has 'Changing…')"
scene settings-login-dialog "$U&view=settings" "Unlock with my login password: the one-time dialog (Your login password, Turn on)" "__shot.click('button[role=switch][aria-label=\"Unlock with my login password\"]')"
expect settings-login-dialog "__shot.dialog(/Unlock with my login password/)"
scene settings-login-dialog-error "$U&view=settings" "The login password was wrong: the error in the dialog" "__shot.click('button[role=switch][aria-label=\"Unlock with my login password\"]')" "$(ty "$dlg0" nope)" "__shot.submit('.ewe-dialog input')"
expect settings-login-dialog-error "$(has "That isn't your login password.")"
scene settings-convert "$U&view=settings&convert=1" "Cards from an earlier import → Check…: \"Turn 2 notes into cards and addresses?\", what stays a note" "$(sec 'Cards and addresses')" "$(press '^Check…$' "'.safe-page'")"
expect settings-convert "__shot.dialog(/Turn 2 notes into cards and addresses\?/)"
scene settings-convert-none "$U&view=settings" "Check… finding nothing: \"Nothing to turn into cards\"" "$(sec 'Cards and addresses')" "$(press '^Check…$' "'.safe-page'")"
expect settings-convert-none "__shot.dialog(/Nothing to turn into cards/)"
scene settings-kit "$U&view=settings" "Emergency Kit → Print…: the kit in a dialog (Close, Print…)" "$(press '^Print…$' "'.safe-page'")"
expect settings-kit "__shot.dialog(/Emergency Kit/)"
scene settings-readonly "$U&view=settings&readonly=1" "Settings of a read-only safe: Change… and Import… disabled"
expect settings-readonly "__shot.find('.safe-page .ewe-btn', /^Change…\$/)?.disabled === true"

# ── narrow windows ──
# 900: the rail is icons only (and the list column narrower); 760: the item
# column under 440 px stacks each label over its value; 640: one column (the
# list, or the item with a back button), the header's actions wrap; 480: the
# smallest likely tile
for s in main item-login unlock setup setup-place settings ssh import edit-login; do narrow "$s" 900; done
for s in main item-login item-card item-ssh-key item-address edit-new-card; do narrow "$s" 760; done
for s in main main-search item-login item-card edit-login edit-new-card settings ssh import unlock setup \
         setup-place setup-password-typed connect-github-step2 ssh-takeover main-new-menu; do narrow "$s" 640; done
for s in main item-login item-address edit-new-address settings settings-password ssh ssh-host-add unlock \
         setup-password-typed connect-pick import-report; do narrow "$s" 480; done

# ── --list: the scene list as Markdown ──
if [ "${1:-}" = "--list" ]; then
  echo "| scene | size | what it shows |"
  echo "|---|---|---|"
  for i in "${!names[@]}"; do
    printf '| `%s` | %s×%s | %s |\n' "${names[$i]}" "${widths[$i]}" "${heights[$i]}" "${descs[$i]//|/\\|}"
  done
  exit 0
fi

[ $# -ge 1 ] || { echo "usage: $0 <out-dir> [dark|light …] | --list" >&2; exit 1; }
out=$(realpath -m "$1"); shift
themes=("$@"); [ ${#themes[@]} -gt 0 ] || themes=(dark light)
port=${MOCK_PORT:-5196}
mkdir -p "$out"
[ -f "$app/node_modules/vite/bin/vite.js" ] || { echo "run npm ci in app/ first" >&2; exit 1; }

# ── the theme replies: ewe-theme show ewe for Ewe Dark and Ewe Light ──
ewe=${EWE_DIR:-}
if [ -z "$ewe" ]; then
  for d in "$repo/../ewe" "$repo/../../ewe" "$repo/../../../ewe"; do [ -x "$d/bin/ewe-theme" ] && { ewe=$(realpath "$d"); break; }; done
fi
for v in "${themes[@]}"; do
  [ ! -s "$out/.theme-$v.json" ] || [ -n "${MOCK_REFRESH:-}" ] || continue
  [ -n "$ewe" ] && [ -x "$ewe/bin/ewe-theme" ] || { echo "no ewe checkout (EWE_DIR=…/ewe)" >&2; exit 1; }
  gen=$(mktemp -d "$out/.gen.XXXXXX")
  mkdir -p "$gen/ewe"
  printf '[desktop.theme]\nscheme = "ewe-%s"\n' "$v" > "$gen/ewe/ewe.conf"
  env -i HOME="$gen" XDG_CONFIG_HOME="$gen" PATH=/usr/bin:/bin LANG=C.UTF-8 \
    python3 -I "$ewe/bin/ewe-theme" show ewe > "$out/.theme-$v.json"
  rm -rf "$gen"
done

# ── the Vite dev server ──
vite_pid=""
stop() {
  if [ -n "$vite_pid" ]; then kill "$vite_pid" 2>/dev/null || true; wait "$vite_pid" 2>/dev/null || true; fi
}
trap stop EXIT
up() { curl -s -o /dev/null -f "http://127.0.0.1:$port/"; }
if ! up; then
  (cd "$app" && exec node node_modules/vite/bin/vite.js --config "$here/vite.mock.config.mjs" --port "$port" \
    --strictPort --host 127.0.0.1) > "$out/vite.log" 2>&1 &
  vite_pid=$!
  for _ in $(seq 100); do up && break; sleep 0.2; done
  up || { echo "Vite did not start (see $out/vite.log)" >&2; exit 1; }
  # the first request transforms every module; do it before the clock runs
  curl -s -o /dev/null "http://127.0.0.1:$port/src/main.js" || true
  curl -s -o /dev/null "http://127.0.0.1:$port/src/lib/devmock.js" || true
fi

# ── the jobs: one file per theme ──
want=" ${MOCK_SCENES:-} "
log="$out/shots.log"
[ -n "${MOCK_SCENES:-}" ] && touch "$log" || : > "$log"   # a partial run adds to the log
for theme in "${themes[@]}"; do
  jobs="$out/.jobs-$theme.jsonl"; : > "$jobs"
  for i in "${!names[@]}"; do
    [ -z "${MOCK_SCENES:-}" ] || [[ "$want" == *" ${names[$i]} "* ]] || continue
    url="http://127.0.0.1:$port/?mock=1${queries[$i]:+&${queries[$i]}}"
    python3 -I -c 'import json, sys
url, out, width, height, pre, js, expect = sys.argv[1:8]
split = lambda s: [x for x in s.split("\x1f") if x]
job = {"url": url, "out": out, "width": int(width), "height": int(height), "pre": split(pre), "js": split(js)}
if expect:
    job["expect"] = expect
print(json.dumps(job, ensure_ascii=False))' \
      "$url" "$out/${names[$i]}-$theme.png" "${widths[$i]}" "${heights[$i]}" "${pres[${names[$i]}]:-}" \
      "${scripts[$i]}" "${expects[${names[$i]}]:-}" >> "$jobs"
  done
done

# ── one cage session per theme (side by side unless MOCK_SERIAL) ──
shoot() {
  local theme=$1 jobs="$out/.jobs-$1.jsonl" pass rt
  rm -f "$out/.cage-$theme-1.log" "$out/.cage-$theme-2.log"   # an older run's passes
  [ -s "$jobs" ] || return 0
  # a shot whose state did not come (mock-shot.py says why) gets one more go
  # in a fresh session; the last word on each file is the one that counts
  for pass in 1 2; do
    rt=$(mktemp -d /tmp/ss.XXXXXX); chmod 700 "$rt"
    echo "shooting $(wc -l < "$jobs") scenes in $theme (pass $pass)…" >&2
    env -i HOME="$rt" PATH=/usr/bin:/bin XDG_RUNTIME_DIR="$rt" LANG=en_US.UTF-8 TZ=Asia/Tbilisi \
      NO_AT_BRIDGE=1 XDG_CONFIG_HOME="$rt/config" XDG_DATA_HOME="$rt/data" XDG_CACHE_HOME="$rt/cache" \
      WLR_BACKENDS=headless WLR_RENDERER=pixman WLR_LIBINPUT_NO_DEVICES=1 \
      MOCK_SHOT_DEBUG="${MOCK_SHOT_DEBUG:-}" \
      dbus-run-session -- cage -- python3 -I "$here/mock-shot.py" --jobs "$jobs" --theme "$out/.theme-$theme.json" \
      ${MOCK_STILL_FOR:+--still-for "$MOCK_STILL_FOR"} \
      > "$out/.cage-$theme-$pass.log" 2>&1 || true
    for m in "$rt/doc" "$rt/gvfs"; do fusermount3 -uz "$m" 2>/dev/null || true; done
    rm -rf "$rt"
    python3 -I -c 'import json, sys
failed = {json.loads(l)["out"] for l in open(sys.argv[2]) if l.startswith("{\"out\"") and not json.loads(l).get("ok")}
for l in open(sys.argv[1]):
    if json.loads(l)["out"] in failed: print(l, end="")' "$jobs" "$out/.cage-$theme-$pass.log" > "$jobs.again"
    mv "$jobs.again" "$jobs"
    [ -s "$jobs" ] || break
  done
  rm -f "$jobs"
}
pids=()
for theme in "${themes[@]}"; do
  if [ -n "${MOCK_SERIAL:-}" ]; then shoot "$theme"; else shoot "$theme" & pids+=($!); fi
done
for p in "${pids[@]}"; do wait "$p" || true; done
for theme in "${themes[@]}"; do
  for pass in 1 2; do
    [ ! -f "$out/.cage-$theme-$pass.log" ] || grep '^{"out"' "$out/.cage-$theme-$pass.log" >> "$log" || true
  done
done
python3 -I -c 'import json, sys
rows = list({r["out"]: r for r in (json.loads(l) for l in open(sys.argv[1]) if l.strip())}.values())
bad = [r for r in rows if not r.get("ok")]
loose = [r["out"] for r in rows if r.get("ok") and not r.get("settled")]
print(f"{len(rows) - len(bad)} shots in {sys.argv[2]}", file=sys.stderr)
for r in bad: print("FAILED", r["out"], r.get("error"), file=sys.stderr)
for o in loose: print("never still (last grab kept):", o, file=sys.stderr)
sys.exit(1 if bad else 0)' "$log" "$out"
