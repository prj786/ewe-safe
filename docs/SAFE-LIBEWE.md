# Safe's window on libewe — the port (2026-12-13)

Owner, 2026-12-13: "fix the hostname bug and start on Safe" — after ewe Settings 0.28.0-beta,
the fourth libewe app. RFC-014 §6 orders the ports "Settings, Komble, Safe, Mobile, then
Files/Viewer; Mail and Player last"; Files (ewe-apps 0.8), Sync (0.19), Komble (0.29) and
Settings (0.28) are done, so **Safe's window is the fifth**.

Safe's window (`ewe-safe-app`, 0.5.3-beta: `app/` = Tauri v2 + Svelte 5, its own Cargo project
outside the root workspace) becomes a native Rust app on **libewe** (`github.com/prj786/libewe`,
RFC-014). **Only the window moves.** `ewe-safed`, `ewe-safe`, the store, the protocol, the units,
the login/keyring pieces and the plugins do not change. The templates are the four finished
ports — read `ewe-settings/docs/SETTINGS-LIBEWE.md` first (the newest: phases, parts, parity
harness, review lessons) and `komble-arch/docs/KOMBLE-LIBEWE.md`.

## The four rules of this port

1. **The design does not change.** Same screens, sizes, spacing, colours (tokens), words, icons,
   states, keys and behaviour as Safe 0.5.3-beta. The old page is the spec: `app/src/` at
   `v0.5.3-beta` (= main `7027038`). English strings copied verbatim. Reference screenshots of
   0.5.3 (dark + light, every screen and state, the compact prompts, narrow widths) are made from
   the dev mock (`app/src/lib/devmock.js`); compare side by side before calling a screen done.
   Tokens only (house rule 8; `cargo ewe lint` clean).
2. **Secrets stay where they are today — or get safer, never looser.** The window asks
   `ewe-safed` for everything through `safe-client` (the CLI's client), off the UI thread, with
   the protocol's waits; a missing daemon is `daemon-unavailable`, shown as it is. Secrets typed
   in the window (`password`, `new_password`, `password_value`, `notes`) are moved into the
   request and wiped once it is sent (`safe_client::scrub`), held in the page in a type that
   never prints and is zeroed on drop. `reveal` is the only call that returns a secret, for one
   field the person asked to see, and the window forgets it when the field is hidden, the item
   changes or the safe locks. **Copying stays the daemon's** (`copy` verb: `wl-copy` past the
   clipboard history, cleared later only if the clipboard still holds it) — the window never
   puts a secret on the clipboard itself. Events carry no titles, usernames or values. Nothing
   secret in logs, panics, toasts, `--shot` output or test snapshots.
3. **Same contracts.** Binary `ewe-safe-app`; one instance, a second launch hands its arguments
   over (`--show <id>`, `--new`, `--import`, `--ssh`); the compact processes `--unlock`,
   `--confirm --reason TEXT` and `--approve` (app id **`ewe-safe-unlock`**, which ewe's
   `hyprland.lua` floats at 560×200; `EWE_SAFE_APPROVE_APP` / `EWE_SAFE_APPROVE_KEY`; **the exit
   code is the answer**: 0 unlocked/confirmed/allowed, 1 closed/denied) — not single-instance,
   one prompt per process; the desktop entry; the `[safe]` ewe-conf settings it reads; the
   protocol verbs and fields (`docs/PROTOCOL.md` is public API). Until the switch the main
   window's binary and app id are `ewe-safe-app-next`; the compact prompts keep
   `ewe-safe-unlock` (no bus name, harmless beside the installed one).
4. **Faster and sturdier, measured** against the installed `/usr/bin/ewe-safe-app` (first frame,
   PSS, and the compact prompt's time to a focused password field — the unlock prompt is on
   the path of every fill and every `git push`).

## Decisions taken for this port (lead, 2026-12-13)

| question | decision | why |
|---|---|---|
| where the window lives | a new Cargo project **`window/`** (own lock, outside the root workspace like `app/` today), `safe-client` by path | building and testing the daemon workspace never needs a UI toolkit (the reason `app/` sits outside); at the switch `app/` goes and `window/` stays |
| libewe rev | main **`0fa4886`**, pinned by rev (+ `[patch.crates-io] iced_tiny_skia` at the same rev, opt-level 3 for tiny-skia) | the rev ewe Settings 0.28 shipped on |
| renderer | tiny-skia | like the other four |
| `ewe.conf` | read as today (the `[safe]` table through `ewe-conf get`); the window writes nothing to it directly | one writer |
| words | English verbatim | parity |
| ewe-system | not used | apps migration only |

## Phases

| phase | what | who |
|---|---|---|
| 0 | this plan; the contract inventory (every caller, flag, verb, env var, file, exit code); reference shots of 0.5.3 from the dev mock (both themes, every screen and state, the compact prompts, narrow); `window/scripts/{mock-shots.sh,side.py,measure.sh,scenes.md}` — branch `safe/ref` | agent (Opus) |
| 1 | foundation (`feat/safe-libewe`): `window/` on libewe — the main window (side nav, the list, item detail with reveal/copy through the daemon, lock state and live daemon events), the in-window and compact Unlock (`--unlock` as its own process, exit codes), single instance + argument hand-over, `--version`, `--shot=` scenes on a demo back end (the dev mock's answers), the secret types and their tests, the daemon-unavailable state, live theme; a module per screen so phase 2 can split | agent (Opus) |
| 2 | in parallel off phase 1: **items** (ItemEdit, Generator, cards, `--confirm`, Confirm); **ssh** (Ssh page, SshConnect, SshKeyNew, SshTakeover, SshHostEdit, `--approve`); **setup** (Setup, Import, Settings) | agents (Opus) |
| 3 | merge, parity shots of every scene beside 0.5.3, a real sandboxed daemon run (testkit, low KDF, `EWE_SAFE_NO_LOGIND`, fake `op`), measurements, a **security review (Fable, read-only)** and its fixes, the switch checklist | lead + agents |
| 4 | the switch (`app/` removed, tag `tauri-final`, PKGBUILD/CI), release — **only when the owner says** | lead |

## The contract inventory (who calls Safe's window, what it reads, writes and runs)

Checked 2026-12-13 (phase 0) against `v0.5.3-beta` (`app/src/`, `app/src-tauri/src/`, and the
daemon and CLI in `crates/` at `9fe06c9`) and with `git grep` on HEAD of ewe (`92ffdeb`),
ewe-plugin-safe (`d87a948`), ewe-plugin-passwords (`a926405`), ewe-plugin-ssh (`a9d91ed`), ewe-web
(`5e76b38`), ewe-browser (`4c92978`), ewe-companion (`c13e451`), ewe-sync (`3846d3d`), ewe-settings
(`434b4cd`), ewe-mobile (`2789734`), ewe-os (`286872b`), ewe-repo (`426efd6`) and Komble (`main`,
`e0832ed`; it only names the package). Line numbers are those files at those commits. Tauri facts
are from the locked crates (tauri 2.12.3, tauri-runtime-wry 2.12.1, tao 0.37.1,
tauri-plugin-single-instance 2.5.3).

**The binary, its windows and app ids**

| contract | who relies on it | the libewe window |
|---|---|---|
| `/usr/bin/ewe-safe-app` (package `ewe-safe`, `PKGBUILD:70`; depends `webkit2gtk-4.1 gtk3`) | the CLI: beside itself, else on `PATH` (`crates/cli/src/main.rs:611` `unlock_window`); the daemon: on `PATH` (`agent.rs:1188`, `keyring.rs:130`); the `ewe.safe` plugin (`SafeState.qml:23`, probes `which ewe-safe-app` at `:124`); `ewe.ssh` (`Ssh.qml:108`); ewe-sync (`overview.rs:155`); ewe Web (`rust/crates/core/src/main.rs:325`, `$EWE_SAFE_APP` or `PATH`); ewe-browser (`service.ts:148`) | `ewe-safe-app-next` until the switch, then `ewe-safe-app`; the PKGBUILD drops `webkit2gtk-4.1` |
| the main window: app id **`ewe-safe`** (GTK prgname, `lib.rs:698-702`), title `ewe Safe`, 1040×680, centred, no decorations, **no minimum size** (`lib.rs:746-758`) | `StartupWMClass=ewe-safe`; **no** window rule in `hyprland.lua` matches it (it tiles at any size); `window_classes` leaves out every class starting `ewe-safe` (`tools.rs:230`) | app id `ewe-safe` at the switch (`ewe-safe-app-next` before: no rule depends on it) |
| the compact prompts: app id **`ewe-safe-unlock`** for `--unlock`, `--confirm` and `--approve` alike; titles `Unlock ewe Safe`, `Confirm it’s you — ewe Safe`, `Allow the SSH key? — ewe Safe`; 560×200, not resizable, no decorations, centred (`lib.rs:725-745`) | `hyprland.lua:842-851`, the only Safe rule: `match = { class = "ewe-safe-unlock" }` → float, centre, `size = {560, 200}`. The kitty fallbacks use the class too (`main.rs:666`, `git.rs:405`, `keyring.rs:138`) | keep `ewe-safe-unlock` and 560×200; everything must fit 200 px (`prompt-approve-all` is 0.5.3 at the limit) |
| desktop entry `packaging/ewe-safe.desktop`: `Name=ewe Safe`, `GenericName=Passwords, passkeys and SSH keys`, `Exec=ewe-safe-app`, `Icon=ewe-safe`, `Categories=Utility;Security;`, `Keywords=…`, `StartupWMClass=ewe-safe`, actions `new-login` (`--new`) and `import` (`--import`) | the launcher | unchanged file |
| icons: hicolor `ewe-safe.png` 32/64/128/256 from `app/src-tauri/icons/` + `packaging/ewe-safe.svg` (`PKGBUILD:78-82`; `app/scripts/gen-icons.sh` makes the PNGs) | the launcher; the approve notification fallback `--icon=ewe-safe` (`agent.rs:1206`) | move the PNGs and gen-icons.sh out of `app/` at the switch |
| one instance (the main window only): `tauri-plugin-single-instance` on the session bus — name `io.github.prj786.ewe-safe.SingleInstance`, path `/io/github/prj786/ewe_safe/SingleInstance`, `org.SingleInstance.DBus.ExecuteCallback(as argv, s cwd)`; a second launch calls it and exits 0; the first unminimizes, shows, focuses and emits `safe-args` = `Launch::parse(argv).json()` (`lib.rs:705-716`). The page follows only `show`, `new`, `import`, `ssh` (`App.svelte:26-39`): a handed-over `--unlock` does nothing | the plugins exec `ewe-safe-app [--show ID\|--new\|--import\|--ssh]` without looking for a window | libewe's single instance with the argv |
| the compact processes are **not** single-instance: one prompt per process (`lib.rs:705`) | the daemon (one question per request), the CLI | same |
| panics: `journalctl -t ewe-safe-app -p crit` (`crash.rs`, a native journal datagram, `PRIORITY=2`, one line) | the owner's debugging | keep the identifier |
| `--version` | nobody (the Tauri build has none) | new (libewe's JSON line, house rule 5) |
| `pointer.rs` (WebKit kept a row lit after the pointer left) | — | nothing to port |

**Launch flags** (`Launch::parse`, `lib.rs:435-468`: unknown arguments are ignored; `--show` takes
an id of at most 64 bytes, `--reason` at most 200, else it is dropped)

| flag | what | callers |
|---|---|---|
| (none) | the main window | the launcher; the `ewe.safe` tile's menu and panel ("Open ewe Safe", `logic.js:208-214`); ewe-sync's Overview (`overview.rs:155`); ewe Web `safe.open_app` (`main.rs:323-331`); ewe-browser (`service.ts:457-459`) |
| `--show <id>` | All items with that item open (`ui.detail`) | the `ewe.safe` panel: Ctrl+Enter, or a note (`Panel.qml:87`) |
| `--new` | a new login | the `ewe.safe` panel's New item / Ctrl+N (`Panel.qml:247,277`); the desktop action `new-login` |
| `--import` | Import | the desktop action `import` (`appArgv` has it too) |
| `--ssh` | the SSH page | `ewe.ssh`'s "Safe's SSH page" (`Ssh.qml:106-109`, its README); GATE.md S28 |
| `--unlock` | the compact unlock prompt; exits 0 as soon as `status` says set up and unlocked (by this prompt or any other way, `App.svelte:67-69`), 1 on Esc or Close | **the CLI's `ewe-safe unlock --ask`** (`main.rs:626-720`), which every unlock path goes through: the `ewe.safe` plugin (`SafeState.qml:142`), the Passwords plugin's `ewe-pass unlock` (`ewe-pass:377`, 300 s), the companion island's `safe_unlock` (`Service.qml:273-280`), ewe Web (`main.rs:199,303-306`), ewe-browser (`service.ts:446`), and the daemon's SSH agent on a sign request while locked (`agent.rs:680-720`, through `prompt()`). `appArgv(…, "unlock")` exists in `logic.js` but nothing calls it. The CLI **ignores the exit code**: it polls `status` every 250 ms, answers `ok` once unlocked, `cancelled` when the prompt is gone or after 300 s (`ASK_WAIT`, `main.rs:30`) |
| `--unlock --login` | the daemon's locked-**keyring** prompt (`keyring.rs:131`; `EWE_SAFE_KEYRING_ASK_CMD` replaces it; KEYRING.md:125). **0.5.3 ignores `--login`** (the parser's `_ => {}`) and shows the ordinary prompt (the login password first only when login unlock is on). It never runs today (Safe as the keyring waits for `pam_ewe_safe`) | a lead decision: honour `--login` or keep ignoring it |
| `--confirm --reason TEXT` | the compact confirm prompt: the reason is its title ("Type your password to continue" without one); sends `confirm` with the master password, or the login password when login unlock is on; exit 0 once the daemon confirmed, 1 on Esc | the CLI's `ewe-safe confirm --ask --reason …` (`main.rs:527-591`), **which reads the exit code** (0 → `{"ok": true, "confirmed": true}`, else `cancelled`; 300 s); its caller is ewe-browser's wallet before a card fill (`wallet.ts:248-260`); ewe Web fills no card yet |
| `--approve` + environment | the compact SSH-agent question: exit 0 = Allow, 1 = Deny, Esc or no answer in 60 s | the daemon only (`agent.rs:1150-1234`): `EWE_SAFE_APPROVE_CMD` (tests, `sh -c`), else `ewe-safe-app --approve` on `PATH`, else `notify-send --wait` with Allow/Deny actions. Under systemd it runs as `systemd-run --user --quiet --collect --wait --pipe --setenv=NAME… -- ewe-safe-app --approve` (`agent.rs:1085-1117`, outside the service's sandbox). The daemon waits `PROMPT_WAIT` = 60 s (`agent.rs:62`; `EWE_SAFE_PROMPT_SECONDS` in tests), then kills it = Deny |

`--approve`'s environment (never on a command line): `EWE_SAFE_APPROVE_APP` (the program's label,
"ssh (from git)"), `EWE_SAFE_APPROVE_KEY` (the key's title), `EWE_SAFE_APPROVE_PATH` ("/usr/bin/ssh,
started by /usr/bin/git"), `EWE_SAFE_APPROVE_SYSTEM` (`1` when both are system programs),
`EWE_SAFE_APPROVE_HOST` (the server, `""` when unknown), `EWE_SAFE_APPROVE_FORWARDED` (`1`),
`EWE_SAFE_APPROVE_ONCE` (`1` = `ssh_confirm = once`: the question becomes "Allow SSH keys until this
computer turns off?"); plus a `WAYLAND_DISPLAY` found in the runtime dir when the daemon has none
(`display_env`, `agent.rs:1045`).

**Exit codes — and a bug the port must not copy.** The prompts call `quit_app(code)`
(`lib.rs:621-623`): `--unlock` 0 unlocked / 1 Esc or Close; `--confirm` 0 confirmed / 1 Esc;
`--approve` 0 Allow / 1 Deny, Esc or its 60 s. **A prompt closed by the compositor (Super+Q,
`killactive`) exits 0**: the last window is destroyed, tauri-runtime-wry asks for an exit with no
code (`lib.rs:4256-4270`) and tao's `ControlFlow::Exit` is `ExitWithCode(0)` (`event_loop.rs:177`);
the app handles neither `CloseRequested` nor `ExitRequested`. For `--approve` the daemon reads that
as **Allow** (it fails open); for `--confirm` the CLI answers `confirmed: true` (the daemon was not
confirmed, so the next `fields` still asks: harmless there). Found by reading the code, not
reproduced live. The libewe prompts must exit 1 on a close request and on every exit that is not
an answer.

**The protocol verbs the window calls** — all through `safe_client::call`, off the UI thread, with
`safe_client::wait_for(verb)` (FAST 30 s, SLOW 300 s, IMPORT 1800 s; the gate verbs at least SLOW,
`ssh-test` at least 60 s; `lib.rs:78-91`, `ssh.rs:15-19`); a missing daemon is `daemon-unavailable`;
the page never throws, every reply is the daemon's JSON. `ITEM_KEYS` (`lib.rs:50-71`) and
`PLACE_KEYS` are all the page may send for add/edit and init/open; any other key is dropped and a
dropped string wiped (`only`, `lib.rs:95-105`); secrets are moved into the request and wiped once
sent (`put_secret`, `safe_client::scrub`).

| verb | when | secret in it |
|---|---|---|
| `status` | start; after every `unlocked`, `changed`, `locked` event; after create, open, unlock, lock, login on/off, import | — |
| `list`, `list {deleted}` | after every `status` that says unlocked (the items and Trash); after ssh-add/new/connect/takeover and convert | — (summaries) |
| `init {place, password}` | Setup → Create safe | `password` |
| `open {place, location?, password}` | Setup → Open safe | `password` |
| `unlock {password}` / `{login_password}` | Unlock (window and `--unlock`) | yes |
| `login-enable {login_password, password?}` | Settings → Unlock with my login password (the master only while locked); the window checks the login password with `unix_chkpwd` first (`lib.rs:178-192`) | both |
| `login-disable` | the same switch, off | — |
| `confirm {password}` / `{login_password}` | `--confirm` | yes |
| `lock` | the lock button, Ctrl+L | — |
| `show {id, reveal_notes}` | every item opened (`reveal_notes` for every kind but a login, whose notes always come), every edit started | **the reply carries the notes** and an address's every part |
| `reveal {id, field}` | the eye (password, passphrase, card number/code/PIN); the one-time code (when the item opens and each time it runs out); **every edit started**: a login's password, a card's number, code and PIN (three reveals) | **the reply is the secret** |
| `copy {id, field, clear_after?, wayland_display}` | every Copy button; Enter or Ctrl+C in the list (the password, a card's number), Ctrl+Shift+C (the username); a public key with `clear_after: 0` | — (the daemon copies; the window sends its display as an absolute socket path, `lib.rs:288-301`) |
| `add {item}`, `edit {id, item}` | Save (an edit sends only what changed); `edit {remove_passkey}` | `password_value`, `notes`, every string in `card` |
| `rm`, `restore` | Move to Trash, Restore | — |
| `generate` | the generator (each option change), Setup's Suggest a passphrase | the reply is a password (shown) |
| `passwd {new_password}` | Settings → Change… (`password` only while locked; never from the page) | `new_password` |
| `import {format, file?, dry_run, folder, skip_duplicates, vault[]}` | Import (the dry run, then the import) | — (the daemon reads the file) |
| `convert {from_1password, dry_run}` | Settings → Cards from an earlier import | — |
| `ssh-status {ssh_auth_sock}` | the SSH page; an SSH key opened (`points_here` answers for the window's own `SSH_AUTH_SOCK`) | — |
| `ssh-hosts`, `ssh-services` | the SSH page, Connect, an SSH key's "Used by" | — |
| `ssh-enable {confirm}`, `ssh-disable` | Turn on, the approval choice, Turn off | — |
| `ssh-new {title, type, bits?, folder?}` | New key | — |
| `ssh-add {file_name, title?, folder?, private_key, passphrase?}` | Add a key file: **the window reads the file** (≤ 1 MiB, `~/` expanded, `ssh.rs:25-82`) and sends its text | `private_key`, `passphrase` |
| `ssh-takeover {dry_run, passphrases?}` | Move SSH to ewe Safe | every string in `passphrases` |
| `ssh-connect {service, key?, title?, host?, user?, port?, alias?, org?, replace?, sign?, no_open: true}` | Connect (the window opens the page itself) | — |
| `ssh-test {target, key?}` | Check (a host; Connect's step 3) | — |
| `ssh-host-set`, `ssh-host-remove` | Add/Edit a host, Remove…, Connect's VM address | — |
| `ssh-sign {item_id?, email?, off?}` | Sign Git commits / Stop / Connect's box | — |
| `keyring-status`, `keyring-list`, `keyring-repair` | Settings → Keyring | — (names and dates) |
| `subscribe` | the event thread (`lib.rs:654-690`): reads with a 30 s wait; when the stream closes, `safe-daemon {available: false, message: "ewe Safe’s service stopped. Trying again…"}` and a retry after 1 s, doubling to 30 s; connecting starts a socket-activated daemon | — |

Wired but never called by a screen: `summary`, `ping`, `version`, `login-status`, `match`, `place`,
`ssh-adopt`, `check_login_password`, and `safe.search`/`safe.sync` — the list's search is the
page's own filter over the summaries (title, username, sites, tags, apps, a card's holder, brand and
last four, an address's parts; `Main.svelte:58-82`). Never sent: `fields`, `resolve`, the passkey
verbs.

**Events the window listens to**: `safe-event` = the daemon's `unlocked` (refresh), `locked` (the
items dropped, refresh → the Unlock screen; an open item and anything revealed go with the view),
`changed` (refresh, the open item's notes read again), `sync` (the sync object); `safe-daemon`
(available or not, with the message and hint → "ewe Safe isn’t running"; Try again asks `status`);
`safe-args` (the hand-over). Events carry no title, username or value.

**ewe.conf** (`[safe]`, through ewe-conf, `tools.rs:110-168`): read whole with `ewe-conf get safe`
(10 s) — `lock_after_minutes`, `lock_on_screen_lock`, `lock_on_sleep`, `clipboard_clear_seconds`,
`generator_length`, `generator_words`, `unlock_at_login`, `confirm_cards`, and `place`/`location`
(Setup's "Open your safe from …"); Unlock (also in the `--unlock` prompt) and Setup read them when
they mount. Written only as `ewe-conf set safe.<key> <json>` (15 s), **without `--no-hooks`** (hooks
run; ewe.conf syncs), for those eight keys (`SETTINGS`), numbers and booleans only. The daemon reads
them again within a minute. The SSH verbs change `network.ssh.hosts` and `[safe] ssh_*`/`git_sign`
through the daemon, never the window.

**Files the window itself reads or writes**: a key file for Add a key file (read, ≤ 1 MiB); the
mtimes of `$XDG_CONFIG_HOME/quickshell/user-theme.json`, `quickshell/theme-tokens.json` and
`ewe/ewe.conf` every 4 s (`theme_key`, `tools.rs:94-108`); WebKit's localStorage `safe.theme` (the
last `ewe-theme show` reply, for the first paint) under `~/.local/share/io.github.prj786.ewe-safe/`.
Nothing else: every secret lives in the daemon.

**Programs it runs** (argv, never a shell, stdout only, each with a time limit; the ewe tools are
found at `$EWE_REPO/bin`, `~/.local/share/ewe/bin`, then `/usr/bin` and run as `python3 <tool>` with
`LANG=C`, the last JSON line taken — `tools.rs:29-83`)

| program | for |
|---|---|
| `ewe-theme show ewe` (10 s) | the look: at start, on window focus, when `theme_key` changes |
| `ewe-conf get safe`, `ewe-conf set safe.<key> <json>` | the settings above |
| `ewe-plugin get ewe.passwords provider` (10 s), `ewe-plugin set ewe.passwords provider ewe` (30 s) | after an import: "Super+P still uses …", Use ewe Safe for Super+P |
| `ewe-cloud status` (10 s) | Setup (signed in? the host), the Emergency Kit (server, user, name), Settings (the server) |
| `ewe-remote status --offline` (15 s; the reply is cut to `id name user online paired allowed sharing last_seen`: never the pairing code), `ewe-remote terminal <16 hex>` (30 s) | the SSH page's Your ewe computers |
| `hyprctl clients -j` (5 s) | Pick a window… (the classes, sorted, Safe's own left out) |
| `xdg-open <http(s) url>` | an item's website (the button says "Open in ewe Browser") |
| `ewe-browser open <url>` when on `PATH`, else `xdg-open` (detached) | Connect's Open <service> |
| `kitty --title <alias> ssh <alias>` (detached; the alias is checked: no leading `-`, `[A-Za-z0-9._-@:+[]%]`, ≤ 255) | a host's Open |
| `ewe-sync` (not detached, not reaped) | Open ewe Sync (Setup, Settings) |
| `unix_chkpwd` (`safe_client::chkpwd`, the password NUL-ended on stdin; `EWE_SAFE_CHKPWD` replaces it) | turning login unlock on |
| the portal's file chooser (`tauri-plugin-dialog`, xdg-portal → ewe's picker): `1pux`, `csv`, `kdbx`, `ssh-key` (no filter, starts in `~/.ssh`) | Import, Setup's Open a safe file…, Add a key file |
| WebKit's print (`print_page`; the print CSS shows only the kit) | the Emergency Kit's Print… |
| the page's own `navigator.clipboard.writeText` | only Connect's git address hint (`SshConnect.svelte:211-217`; not a secret) |

**Environment** the window reads: `WAYLAND_DISPLAY` and `XDG_RUNTIME_DIR` (copy's display),
`SSH_AUTH_SOCK` (`ssh-status`), `HOME`, `XDG_CONFIG_HOME`, `EWE_REPO`, `PATH`, `EWE_SAFE_APPROVE_*`,
`EWE_SAFE_SOCKET` (safe-client: a sandboxed daemon), `EWE_SAFE_CHKPWD`. Switches on the daemon/CLI
side that replace the window: `EWE_SAFE_ASK_CMD`, `EWE_SAFE_APPROVE_CMD`,
`EWE_SAFE_KEYRING_ASK_CMD`, `EWE_SAFE_PROMPT_SECONDS`; `EWE_SAFE_CONFIRM_CMD` is git-credential's
question (a kitty, not the window).

**Behaviour of the page** (not look — what `update` must do)

- *Keys, the main window* (`Main.svelte:183-238`, on the window): Ctrl+F focuses and selects the
  search; a printable key typed outside a field starts searching; Ctrl+N a new login (or the
  list's kind); Ctrl+L locks; Esc closes the New menu → leaves Settings, Import or SSH for the
  items → closes the editor → clears the search → blurs. Up/Down (Home/End in the list) move the
  selection and the focus together (the list is one Tab stop); from the search, Down or Enter go
  into the list at the current item; Enter on a row or Ctrl+C copies the password (a card: its
  number) — Ctrl+C only with no text selected and not in another field; Ctrl+Shift+C the username.
  The rail: Up/Down/Home/End between sections. Menus: Up/Down/Home/End, Esc closes (the SSH page's
  menus take Esc before the page). Dialogs and sheets trap the keyboard (`trap.js`): focus to
  `[data-autofocus]`, else the first field, else the body's first button; Tab cycles; Esc closes;
  the focus goes back. The generator takes Esc (closes itself, not the editor) and Enter (never
  submits the form).
- *Keys and focus, the prompts*: Esc exits 1 (all three); Enter submits (unlock, confirm).
  `--approve` focuses **Deny**, so an Enter meant for a terminal never allows (`Approve.svelte:24`).
  `--unlock` and `--confirm` focus the password field when it mounts (`Unlock.svelte:46-49`,
  `Confirm.svelte:31-33`); `--unlock`'s field exists only once `status` has answered. Every prompt
  starts the whole page: `ewe-theme show`, `daemon_state`, `status`, the event thread, `ewe-conf
  get safe` (`--unlock`), and — when the safe is open, as it is for `--confirm` and `--approve` —
  **`list` twice**. The libewe prompts should ask only for what they show; the field's focus is on
  the path of every fill and every `git push`.
- *Reveal*: a password, passphrase or card number/code/PIN shows for **30 s**
  (`ItemDetail.svelte:119-141`), one at a time, and goes when hidden, when another item opens, on
  `changed`, or with the view (lock). The one-time code shows without a reveal ("284 957"), counts
  down each second and is asked again when it runs out. **An item's notes show in plain view**
  (`show`; a note's text too) while the item is open (by design, SYSTEM.md "As built").
- *The editor* holds a login's password and a card's number, code and PIN from the moment Edit
  opens (revealed into the form: hidden in an edit, shown while typing a new one) and clears them on
  Save or Cancel; notes stay until the editor goes. Unlock, Setup and Change… clear their
  password fields before the call returns.
- *Copy* is the daemon's (`copy`: `wl-copy` past the clipboard history, cleared after
  `clipboard_clear_seconds` only if the clipboard still holds it). The toast: "Copied the password.
  It clears in 30 s." with a timer bar for min(s, 30) s; a public key stays ("Copied the public
  key.", 3 s).
- *Toasts* (`toast.svelte.js`): at the foot of the pane, stacked, 4 s by default (6–8 s for longer
  news), a close button, the timer bar only on copies. No desktop notifications.
- *Dialogs*: danger — Remove the passkey?, Remove <host>?, Turn off ewe Safe’s SSH agent?; others —
  The master password was changed, Change the master password, Unlock with my login password, Your
  Git email, the convert question, the Emergency Kit. Esc or Cancel closes; no armed two-step
  buttons.
- *Auto-lock* is the daemon's (`lock_after_minutes`, the screen lock, sleep); the window only says
  "ewe Safe locks …" and follows `locked`.
- *Narrow*: ≤ 900 px of window the rail is icons only (and the list column narrower); an item column
  under 440 px stacks each label over its value (a container query); ≤ 640 px one column — the
  list, or the item with "← All items" — the header's actions wrap, the SSH page's places go two to
  a line.
- *Timers*: the rail's sync line, Settings and the SSH page re-render every 30 s ("2 min ago"); the
  theme key every 4 s; `--approve`'s countdown every 1 s.
- *Logging*: none — no console output, no log lines in the back end; panics only.

**Security-relevant, for the port and phase 3's review**

1. A compact prompt closed by the compositor exits 0, so `--approve` fails open (above).
2. `--unlock --login` is ignored.
3. Notes are not behind a reveal (a design choice), but `notes` is a secret key in requests: hold
   them in the secret type in the page anyway.
4. Edit reveals a login's password and a card's three secrets when it opens, before anyone asks.
   Parity (rule 1) or reveal on demand: a lead decision.
5. The prompts load the item list they never show.
6. The window reads an SSH key file (≤ 1 MiB) and sends it as `private_key`; that and the
   passphrases are secrets until sent.
7. Only http(s) opens; the ssh alias and the ewe-remote id are checked before `kitty`/`ewe-remote`;
   `window_classes` drops Safe's own windows.
8. WebKit keeps what the page held (revealed values, typed passwords) in a web process the window
   cannot wipe; the libewe window can (`Zeroizing`, a type that never prints).
9. The dev mock (`devmock.js:179`) names one of "your own" SSH hosts after the owner's real
   machine; the reference shots show it as `home-pc` (mock-shot.py), and nothing new names it.

**Dead code in 0.5.3** (not to port): the commands above that no screen calls; `pointer.rs`;
`devmock.js` (dev only).

## Shots (the recipe)

```sh
S=<scratch folder>      # ref/ new/ side/ theme-dark/ theme-light/ (XDG_CONFIG_HOMEs) perf-home/
(cd app && npm ci)      # Vite + the page, for the dev mock (node_modules stay in the worktree)
# Safe 0.5.3's page from the dev mock in WebKitGTK, headless, both themes (272 scenes, 544 shots,
# ~30 min: one cage per theme, side by side). The theme replies are made on the first run from
# the ewe checkout beside this repo (EWE_DIR=… names another) into $S/ref/.theme-<v>.json.
window/scripts/mock-shots.sh $S/ref
MOCK_SCENES="item-login prompt-unlock" window/scripts/mock-shots.sh $S/ref   # only those
window/scripts/mock-shots.sh --list > /dev/null     # the scene table (window/scripts/scenes.md has it)
# the theme dirs for the libewe window and measure.sh
for v in dark light; do mkdir -p $S/theme-$v/quickshell
  ../ewe/bin/ewe-theme build --conf /nonexistent --scheme ewe-$v \
    --json $S/theme-$v/quickshell/theme-tokens.json --css /dev/null; done
# the libewe window: every --shot scene in both themes into $S/new/<scene>-<theme>.png
# (phase 1 writes window/scripts/shots.sh: 1040×680, the prompts 560×200, -w<W> at W×680)
python3 -I window/scripts/side.py $S                  # $S/side/<scene>-<theme>.png: old | new + diff
python3 -I window/scripts/side.py $S item-login-dark prompt-unlock-light   # some
# speed and memory, back to back (headless cage, throwaway home, a stand-in daemon, tools refused)
window/scripts/measure.sh /usr/bin/ewe-safe-app $S/theme-dark                 # the main window
PERF_TYPE=1 window/scripts/measure.sh /usr/bin/ewe-safe-app $S/theme-dark --unlock   # + typed
window/scripts/measure.sh window/target/release/ewe-safe-app-next $S/theme-dark
PERF_TYPE=1 window/scripts/measure.sh window/target/release/ewe-safe-app-next $S/theme-dark --unlock
```

**The scenes** are `window/scripts/scenes.md` (made by `mock-shots.sh --list`; the definitions,
their mock switches and their checks live in `mock-shots.sh`): 229 scenes at the windows' own
sizes — 205 of the main window at 1040×680 and 24 compact prompts at 560×200 (`--unlock` 11,
`--confirm` 7, `--approve` 6) — and 43 narrow variants (900: 9, 760: 6, 640: 16, 480: 12) =
**272 scenes, 544 shots**. Names: `<screen>` is
the screen as it opens, `<screen>-<state>` a state (kebab-case), `<scene>-w<width>` the same scene
in a narrower window (900: the icon rail; 760: the item column stacks its labels; 640: one column;
480: the smallest). The prompts are `prompt-unlock*`, `prompt-confirm*`, `prompt-approve*`. Files
`<scene>-<theme>.png` (`-dark`, `-light`). The libewe window's `--shot=<scene>` must set up the
same state from the same data: each scene's line in `scenes.md` says what is on screen, and
`mock-shots.sh` says exactly which mock switches, `pre` overrides and steps made it.

**How a shot is taken** (`window/scripts/mock-shot.py`, ewe Settings' shooter): a GTK 3 window with
one WebKitGTK 4.1 view inside a headless `cage` (pixman, 1280×720 output, its own session bus, a
throwaway HOME and runtime dir, `env -i`: no `HYPRLAND_INSTANCE_SIGNATURE`, nothing reaches the
desktop); the view sits at the output's top left at the scene's size and the grab is cropped to it.
The page is `app/` served by Vite (`vite.mock.config.mjs`: root `app/`, no watching, no HMR) at
`/?mock=1&<switches>` — the dev mock (`devmock.js`: `main.js` installs it when there is no Tauri).
Before the page runs, the shooter injects: the clock pinned to **2026-12-13 10:30 Asia/Tbilisi**
(`TZ`, `LANG=en_US.UTF-8`; "2 min ago", "today, 10:28", the Kit's "Made 13 December 2026" — the
demo back end's clock must say the same); the theme (today's `ewe-theme show ewe` for Ewe Dark or
Ewe Light, into the page's look cache and as the `theme_tokens` answer); a style sheet that turns
every animation and transition off (Safe's keyframes are entrances or loops, so the settled state
shows; a toast's timer bar shows full); and a wrapper around the mock's `invoke` that makes the
answers repeatable (below) and lets a scene change them (`__shotOver`, `__shotWrap`, `__shotHANG`
for a call that never answers = a busy state, `__shotFreeze(ms)` for a timer that never fires: the
one-time code's and `--approve`'s 1 s countdowns, a toast). A shot waits for the fonts (Geist,
Geist Mono, Lucide), runs the scene's steps 0.6 s apart (awaiting promises), checks the scene's
`expect`, then waits for 2 s without a changed pixel (≤ 12 s). A failed check retries the shot once
in a fresh session; the run fails if it still fails.

**The data**: the dev mock's (`devmock.js` + `app/.dev-mock/items.json`): "Sam Shepherd", 19
items — 9 logins (GitHub with a password, a one-time code, a passkey, two sites, an app, tags and
notes), 2 notes, 3 SSH keys (Azure DevOps RSA, GitHub key, Work laptop), 3 cards (Visa •• 4242,
Work Amex, Old Mastercard, expired), 2 addresses (Home in Tbilisi, Work) — and Trash (Old forum, Old
Wi-Fi); tags work/home/money/Passkey, folders From KeePass and Work; the safe in "Your ewe account"
(`cloud.example.org`, user sam), up to date 2 min ago, by "laptop"; version `0.5.0-beta` (the
mock's); the SSH hosts github.com, work, work-proxy, dev-vm (ewe.conf) and home-pc, nas (yours);
ewe computers desk (online), travel laptop (offline), living-room (not paired); the keyring
(ewe cloud, Chrome Safe Storage, ewe mail, ewe companion); the master password `mock`, the login
password `login`. Every number is a published test number, every address `example.*`. What the
shooter makes repeatable, **and the demo back end must answer the same**: `generate` —
characters: pool = `abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ` + `23456789` (unless no
digits) + `!#@$%&*` (unless no symbols), character *i* = `pool[(i × 37 + 11) mod len]`, bits =
round(length × log2(len)) (20 → 120 bits); words: the first N of `amble crisp lantern oyster
velvet harbor tundra quill mosaic ember` joined with `-`, bits = round(N × 12.9); `reveal otp` →
`284957`, 21 s left; and the mock's one host named after a real machine shows as `home-pc`
(`home-pc.lan`). Per-scene changes (a status that never comes, a daemon error's sentence, a blank
login, the keyring's states…) are in `mock-shots.sh`; the daemons' sentences used there are the
real ones (`login.rs`, `sshkeys.rs`, `import.rs`, `daemon.rs`).

**Not shot** (and why): the portal's file chooser, WebKit's print dialog, the native `<select>`
popups (Lock after, Brand, Country, a key list) and WebKit's own form-validation bubble (Your Git
email with an address that has no @: the field is `type="email"`, so WebKit stops the submit
before the page's "Type the email you use in Git." — `ssh-sign-email-error` shows the page's
sentence for an empty field) — not the page; the approve notification fallback
and the kitty fallbacks — the daemon's and the CLI's, not the window's; motion (hover, keyboard
focus rings, the countdowns ticking, a toast's bar shrinking, spinners) — stills can't show it;
"the two passwords are not the same" in Setup — unreachable in 0.5.3 (Create safe stays disabled
until they match, and an Enter can't submit past a disabled default button); the main window at a
live size — no window rule sizes it (it tiles). Check those by hand against the behaviour notes
above.

The phase-0 set (544 PNGs + `shots.log`) is in the session scratch folder
`…/scratchpad/safe-port/ref/` (not committed: regenerate with the command above).

## Measured

- *(phase 0, a check that `measure.sh` works — not the measurement: 2 runs, a busy box)* the
  installed 0.5.3 `ewe-safe-app --unlock` with the stand-in daemon and `PERF_TYPE=1`: first frame
  ≈ 440 ms, painted ≈ 520 ms, typing lands from the first painted frame (the field is focused
  when it appears); PSS ≈ 245 MB (the app 101, WebKitWebProcess 121, WebKitNetworkProcess 17,
  glycin-svg 6). The real numbers are phase 3's.

## Known differences from 0.5.3

## Gotchas

- *(phase 0, the shots)* The page has no `?still` switch (Settings' dev-mock had one): the shooter
  injects a style sheet that turns animations and transitions off instead. Safe's buttons carry
  their Lucide glyph (a private-use character) in their text: match buttons through
  `__shot.press`/`clean`, or `/^New$/` never matches. `--confirm` against the mock needs
  `locked=0` (else its `confirm` answers "Safe is locked."). Item scenes that open an item by URL
  (`select=`) also set `ui.detail`, or a 640 px window shows the list instead of the item.
  Geist Mono under pixman's grey anti-aliasing looks like a serif fallback at 12 px; it is Geist
  Mono (dotted zero).
- *(phase 0)* `devmock.js` names a sample SSH host after a real machine; the shots rename it
  (`home-pc`) without the name appearing in any script — keep it that way in the demo back end.

## Status

- 2026-12-13: plan written; worktree `.wt/safe-libewe` (`feat/safe-libewe` from `v0.5.3-beta`
  = main `7027038`); phase 0 (ref) and phase 1 (foundation) started.
- 2026-12-13: phase 0 done on `safe/ref`: the contract inventory (above; the compact prompts exit
  0 when the compositor closes them, so `--approve` fails open — fix in the port), 272 scenes ×
  2 themes = 544 reference shots of 0.5.3 (scratch, not committed), `window/scripts/`
  (`mock-shot.py`, `mock-shots.sh`, `vite.mock.config.mjs`, `scenes.md`, `side.py`, `measure.sh`
  with a stand-in daemon and the prompt's time to typing).
