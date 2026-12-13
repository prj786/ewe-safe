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

## Layout (as built, phase 1)

```
Cargo.toml          the root workspace (daemon, CLI, store, …): `exclude = ["vendor", "app", "window"]`
window/             the libewe window: its own Cargo project and lock; package + binary
                    `ewe-safe-app-next` (lib `safe_window`) until the switch; `safe-client` by path;
                    libewe at 0fa4886 (+ its iced_tiny_skia in [patch.crates-io]); release: fat LTO,
                    opt-level "s", tiny-skia / tiny-skia-path / iced_tiny_skia at 3; profile `fast`
                    for shots
  demo/items.json   the dev mock's fixture (app/.dev-mock/items.json: Sam's fake items)
  scripts/          shot.sh (one scene in a headless cage, LIBEWE_SCHEME-pinned), shots.sh (every
                    scene of scenes.md in both themes); from safe/ref: mock-shots.sh, mock-shot.py,
                    scenes.md, side.py, measure.sh
  src/              see "Architecture" (below)
  tests/            common/ (Tap, Runner), flows.rs, secrets.rs, daemon.rs (a real sandboxed daemon)
app/                0.5.3's Tauri window, unchanged (builds and tests as before) until the switch
```

## Architecture (phase 1)

### The module map (`window/src`)

```
main.rs        tiny-skia unless ICED_BACKEND says otherwise; `--unlock`/`--confirm`/`--approve`
               → ewe::app::run::<Prompt>() then exit with its answer; else run::<Window>()
lib.rs         the modules
secret.rs      Secret: how the window holds a secret (below)
back/mod.rs    Api: every protocol verb the window (and the slices) use, one typed async fn each
               (status … keyring_list), over one Transport — Daemon (safe_client: the session's
               socket, or a sandbox's) or a stand-in (Demo, the tests' Tap); Reply (a reply with no
               secret), Revealed / Shown / Generated (the three that carry one), ItemArgs /
               PlaceArgs / ConnectArgs; the shapes (Item, Kind, CardInfo, Address, SshInfo, …)
back/events.rs the daemon's events + reachability as one subscription: pump() is the Tauri
               window's forward_events (subscribe, forward, 1 s → 30 s backoff), on a thread
back/tools.rs  app/src-tauri/src/tools.rs moved (ewe-conf, ewe-plugin, ewe-cloud, ewe-remote,
               hyprctl clients, xdg-open, kitty, ewe-sync); `run(name, args)` is the one door
app.rs         Safe: the state (Cx + Screens + Launch + Mode), update (safe.svelte.js: refresh,
               loadItems, the events, lock), the frame (rail + pane + layers + toasts), shortcuts;
               Window (App, ID ewe-safe-app-next, 1040×680, one instance) and Prompt (App, ID
               ewe-safe-unlock, 560×200, not resizable, no single instance; EXIT_CODE)
cx.rs          Cx (safe.svelte.js + ui.svelte.js): daemon, status, items, deleted, error, busy,
               settings, key_changed, changes, ssh facts, epoch, Ui (view, filter, selected,
               detail, query, editing, connect, takeover, kit, setup, …), toasts, said, clock,
               still, tier
launch.rs      Launch (lib.rs's: --unlock, --approve + EWE_SAFE_APPROVE_*, --confirm --reason,
               --show, --new, --import, --ssh; --shot=, --shot-width=, --shot-height=), Mode
screens/mod.rs the registry macro: Screens, ScreenMsg, forget/follow/subscription/layers/scene,
               demo/demo_scene; Showing (App.svelte's {#if} chain); pane(), prompt_view(), key(),
               typed() (type to search), Layers { sheet, dialog, over }
screens/*.rs   items (phase 1: Main.svelte), unlock (phase 1: window + --unlock); placeholders:
               edit, confirm (items slice), ssh, approve (ssh slice), setup, import, settings
               (setup slice)
parts/rail.rs  Sidenav.svelte: Full / Locked / Bare, icons only at ≤ 900 px, scrolls when taller
parts/detail.rs ItemDetail.svelte: Detail (the shown item's secrets), its Msg, the kv grid
parts/kit.rs   the shared looks: app_shell (pane edge), stage/centred, tile (.safe-tile),
               letter tiles, empty states, daemon_down, loading, placeholder, type helpers
format.rs      format.js + cards.js + ssh.js (pure, tested); countries.rs: CLDR English names
demo.rs        Demo (devmock.js's answers, a Transport) + the scenes (scene_start / scene, the
               ref's names); clock() = 2026-12-13 10:30 Asia/Tbilisi; echo_changed()
trace.rs       EWE_APPS_TRACE marks: main, window, painted
```

### The Message tree

```rust
Message::Event(Event)                 // back::events: Daemon(DaemonState) | Safe(Unlocked|Locked|Changed|Sync|Other)
Message::Refresh | Status(epoch, Reply) | Listed(epoch, Reply, Reply) | Settings(Reply)
Message::Lock | Locked(Reply)         // the header's lock, Ctrl+L
Message::Pick(Filter) | Go(View)      // the rail
Message::Screen(ScreenMsg)            // ScreenMsg::<Screen>(<screen>::Msg)
Message::Activated(Box<Launch>)       // a second launch's --show/--new/--import/--ssh
Message::Key(KeyAct) | Typed(String)  // Ctrl+F/N/L/C/Shift+C, Esc; type to search
Message::Toast(ToastEvent) | ToggleDetails | Quit(code) | Shot | Painted | Nothing
```

After every update `Safe::after_update` runs each screen's `follow` (the Svelte `$effect`s: the
shown item read again when it or `cx.changes` moves; the unlock screen's settings + focus when it
shows) and, in the `--unlock` prompt, `Quit(0)` once `status` says set up and unlocked ("however it
opened", App.svelte).

### Secrets: what holds one, where, how long

| secret | in the window | held | gone |
|---|---|---|---|
| the master / login password typed (unlock) | `unlock::State.password: Secret` | while typed | moved into the `unlock` request on submit (the field is empty while the daemon answers); `forget` on lock, leaving the screen, Esc, closing |
| a revealed password / passphrase | `Detail.shown: Secret` | ≤ 30 s (`Hide(n)`; a newer reveal's number wins) | the eye again, the item changes, the editor opens, another view, lock |
| a revealed card number (grouped), code, PIN | `Detail.revealed: Option<(field, Secret)>` | ≤ 30 s, one at a time | as above |
| an item's notes (`show`; a login's always, others' with `reveal_notes`) | `Detail.notes: Secret` | while the item shows | item change, editor, another view, lock |
| the one-time code | `Detail.otp: Option<Otp { code: Secret, left }>` | while the item shows; read again when it runs out | as above |
| a secret sent (passwd, add/edit, ssh-add, takeover, confirm, init/open — the slices) | `Secret` → `ItemArgs`/args | until the request is written | `Secret::into_value` moves the string into the JSON; the transport scrubs it (`safe_client::scrub`) sent or not |

- `Secret` (secret.rs): `Zeroizing<String>`; `Debug` prints `Secret(…)` (not the length); no
  `Display`, no `Serialize`; every clone wipes itself; `into_value` moves (same heap buffer, tested);
  `take_from(reply, "value")` moves a reply's string out so the `Reply` left behind holds none.
- **An answer that comes late lands nowhere**: `Status`/`Listed` carry the epoch (bumped on lock and
  unlock), the detail's `Shown`/`Otp`/`Revealed` the opening's number and the reveal's number; a
  dropped `Secret` is wiped.
- **The clipboard is the daemon's**: `copy` sends `id`, `field`, `clear_after`, `wayland_display`; the
  window never writes the clipboard (no `iced::clipboard::write` anywhere) and its text is not
  selectable (0.5.3 let a revealed value be selected and copied past the daemon).
- **Nothing secret is printed**: toasts name the field ("Copied the password."), errors are the
  daemon's sentences, `--shot` runs on the demo's fake data, tests check `{:?}` of every message
  handled in whole flows.
- **Out of reach** (recorded, not fixed here): iced's `text_input` keeps its own copy of what is
  typed (graphemes) and the field gets a `String` per frame; a shown value is a `String` in the text
  widget each frame; serde_json's scratch buffer for an escaped string. All freed, not wiped (libewe
  ask 1). A password field with the eye open is a plain field: Ctrl+C copies it to the normal
  clipboard, as 0.5.3's `<input type=text>` did (iced refuses copy/cut only while `secure`).

### How to add a screen (what a phase-2 slice does)

Every screen is registered already (`screens/mod.rs`, the `screens!` list); a slice replaces its
placeholder file(s) and touches no shared file. A screen module has:

```rust
#[derive(Debug, Default)] pub struct State { … }     // the Svelte component's own variables; a secret is a `Secret`
#[derive(Debug, Clone)] pub enum Msg { … }           // box a variant that carries an `Item` (clippy: large enum)
fn m(msg: Msg) -> Message { Message::Screen(ScreenMsg::Edit(msg)) }
pub fn update(st, cx, msg) -> Task<Message>          // back end only through `cx.api.<verb>(…)` in a Task::perform
pub fn forget(st)                                    // the safe locked / the window closes: clear every Secret
pub fn follow(st, cx, on: Showing) -> Task<Message>  // after every update: the component's $effects (mount/unmount)
pub fn subscription(st, cx) -> Subscription<Message> // timers while shown (hold them when `cx.still`)
pub fn layers<'a>(st, cx) -> Layers<'a>              // its libewe Sheet / Dialog, or `over` (a centred sheet)
pub fn scene(st, cx, scene) -> Task<Message>         // --shot=<scene>: what mock-shots.sh clicked/typed
pub fn demo(d: &Demo, verb, args) -> Option<Value>   // the dev mock's answers this screen owns (devmock.js)
pub fn demo_scene(d: &mut Demo, scene)               // a scene's data: d.extra["cmd:<verb>"] = answer, d.hung
```

plus its views, which the shared code already calls: `edit::view(st, cx)` (the item column while
`cx.ui.editing`), `confirm::view(st, cx, reason)` and `confirm::escape`, `ssh::view(st, cx)` and
`ssh::key_new(st, cx, way)` (the item column for a new SSH key), `approve::view(st, cx, &Approve)` and
`approve::escape`, `setup::view`, `import::view`, `settings::view`.

- **Back end**: `cx.api` has every verb typed already (back/mod.rs): pass secrets as `Secret`
  (`api.passwd(current, new)`, `api.add(ItemArgs::new().set("title", …).secret("password_value",
  pw).card("number", n))`, `api.ssh_add(file, title, folder, passphrase)`,
  `api.ssh_takeover(dry_run, vec![(path, passphrase)])`, `api.confirm(pw, login_pw)`,
  `api.init/open(PlaceArgs, pw)`, `api.login_enable(login_pw, master)`); a reply is a `Reply`
  (`ok()`, `error()`, `message()`, `get(k)`); `api.generate(..)` gives a `Generated { value: Secret }`.
  Never put a secret in a `Reply`, a toast, an `eprintln!`, a `format!` that leaves the screen.
  `cx.busy = "<verb>"` while it runs (the buttons' "…ing" states), `cx.take(&r)` on the answer.
  After a change the daemon sends `changed` (the window refreshes itself); in the demo call
  `crate::demo::echo_changed(cx, r.ok())`.
- **Text fields with a secret**: `text_field(…, st.pw.expose()).secure(!st.show).on_input(|s|
  m(Msg::Pw(Secret::new(s))))`; on submit `std::mem::take(&mut st.pw)` into the request.
- **Compact prompts** (`--confirm`, `--approve`): `unlock::compact_frame(glyph, title, line, rest)` is
  the `.safe-compact` frame; answer with `Task::done(Message::Quit(0|1))` (the process exits with
  it); Esc is `escape()`; closing the window answers 1 (`EXIT_CODE` starts at 1).
- **Looks**: tokens only (`cargo ewe lint`); the shared looks are `parts::kit` (stage, centred,
  tile, empty, letter tiles, txt/md/sm/xs/ty); a slice's own parts go in `parts/<slice>/…` (add the
  `pub mod` line to `parts/mod.rs` at the merge).
- **Scenes**: implement every scene of yours in `scripts/scenes.md` (exact names) in `scene()` +
  `demo_scene()` + `demo()` (the data and steps are mock-shots.sh's `scene`/`pre`/`over`/`wrap`
  lines). Shared switches (`unlocked`, `login`, `empty`, …) are `demo::switches`; a prompt's
  arguments are `demo::scene_start` (already done for `prompt-confirm*` and `prompt-approve*`).
- **Tests**: `window/tests/<slice>.rs` with `mod common;` — `Tap::unlocked()`/`locked()`, `started(..)`,
  `run.send(&mut a, msg)`, `run.settle(&mut a, STEP)`, `tap.calls()`/`of(verb)`/`holding(secret)`:
  the exact verbs and fields; every secret in exactly its one request (`tap.holding(pw).len() == 1`);
  `debug(&a.screens)` and `format!("{:?}", run.log)` never contain one; what `forget` leaves.
- **Checks** before every commit (in `window/`): `cargo fmt`, `cargo clippy --all-targets -- -D
  warnings`, `cargo test` (daemon.rs needs `cargo build -p ewe-safed` in the root once; it builds it
  if missing), `~/Projects/ewe/libewe/target/debug/cargo-ewe ewe lint`; and in the root
  `cargo test` stays green (window/ is excluded from it).

## Phase 2: the split

Base: `feat/safe-libewe` (Status has the SHA). Each slice branches off it (`safe/<slice>` in
`.wt/safe-<slice>`), touches only the files listed (+ a new `tests/<slice>.rs`, + `parts/<slice>/`),
and commits locally. Shared files (app.rs, cx.rs, screens/mod.rs, back/*, demo.rs's shared parts,
parts/kit.rs, rail.rs, detail.rs, tests/common) change only at the merge; anything a slice needs
from them goes into its own file meanwhile and is listed in its notes.

| slice | screens (files) | verbs (`cx.api.*`) | secrets to watch | scenes (scenes.md) |
|---|---|---|---|---|
| **items** | `screens/edit.rs` (ItemEdit.svelte + Generator.svelte + cards.js' forms; `parts/items/`), `screens/confirm.rs` (Confirm.svelte, `--confirm`) | add, edit (title, username, url/app/tag + remove_*, clear_url, folder, card {…}, address {…}), generate, show (to load an edit), reveal (password/card fields to load an edit), confirm, window_classes (Pick a window…) | the typed password (`password_value`), notes, a card's number / security code / PIN (`ItemArgs::card`), the generated password (`Generated.value`), the confirm password (`password` or `login_password`); an edit loaded with the old password holds it as a Secret until Save/Cancel/lock | `edit-*`, `generator*`, `prompt-confirm*` |
| **ssh** | `screens/ssh.rs` (Ssh.svelte + SshConnect, SshKeyNew, SshTakeover, SshHostEdit; `parts/ssh/`), `screens/approve.rs` (Approve.svelte, `--approve`) | ssh_status, ssh_hosts, ssh_services, ssh_enable/disable, ssh_new, ssh_add, ssh_adopt, ssh_takeover, ssh_connect, ssh_test, ssh_host_set/remove, ssh_sign, copy (public_key, clear_after 0), remote_status, remote_terminal, ssh_terminal, open_page; the file picker for a key file (libewe's portal dialog) | a key file's passphrase (`ssh_add`), the takeover's passphrases (path → Secret); the private key text is read by `api.ssh_add` itself (≤ 1 MB, into a Secret) | `ssh*`, `connect-*`, `main-ssh-keys-empty`, `item-ssh-key*` (Connect… from the detail opens `cx.ui.connect`), `prompt-approve*` |
| **setup** | `screens/setup.rs` (Setup.svelte + the Emergency Kit), `screens/import.rs` (Import.svelte), `screens/settings.rs` (Settings.svelte) | init, open (PlaceArgs), cloud_status, open_ewe_sync, settings_get/set (ewe-conf the only writer), passwd, login_status/enable/disable, check_login_password, place, sync, import (dry run + real), convert, keyring_status/repair/list, passwords_provider, use_safe_for_passwords; the portal file picker (1pux, csv, kdbx); printing the Kit (libewe has no print: a libewe ask, or a PDF) | the new master password (twice), the master password to open a safe, the current + new password (passwd), the login password (login unlock: `check_login_password` then `login_enable`) | `setup*`, `import*`, `settings*` |

What to watch, per slice:

- **items**: `cx.ui.editing` (`Editing { new, id, kind, way }`) opens your editor; Esc already
  closes it (items.rs). After Save the daemon's `changed` refreshes the list; select the new
  `item_id`. The card number field shows its groups while typing (`format::grouped`), the brand
  from the number (`format::brand_of`), the check warning (`format::check`); the expiry
  `format::expiry_typed`; countries `countries::COUNTRIES`. `format::strength` is the meter.
  Confirm: `--confirm` exits 0 after the daemon's `confirm` succeeds.
- **ssh**: `cx.ssh` (SshFacts: status, services, hosts, remote) is shared with the detail (an SSH key's
  "Used by" and agent line read it); keep it the shape `ssh-status`/`ssh-hosts` answer. The connect
  sheet is `cx.ui.connect: Option<Connect { service, key }>` (set by the detail's Connect…); draw it
  in `ssh::layers` (it is a centred sheet over any view: `Layers::over`, or libewe's `sheet`). A new
  SSH key in the item column is `ssh::key_new(st, cx, way)`. Approve: the exit code is the answer.
- **setup**: `cx.ui.setup` keeps the setup screens up until the Kit is done although the daemon says
  `set_up`; `cx.ui.setup_step` is a scene's start step. Settings' `[safe]` writes go through
  `api.settings_set` (ewe-conf); read them back with `api.settings_get` → `Message::Settings`.
  The Emergency Kit's date is `format::long_day(&cx.now())`.

## The contract inventory

(phase 0.)

## Shots (the recipe)

(phase 0/1.)

### The libewe window's shots (phase 1)

```sh
S=<scratch folder>      # ref/ (mock-shots.sh's) new/ side/ home/
cd window
cargo build             # (or --profile fast) — the shots run on the demo, any build does
scripts/shots.sh target/debug/ewe-safe-app-next $S                    # every scene of scenes.md
scripts/shots.sh target/debug/ewe-safe-app-next $S main item-login    # some
python3 -I scripts/side.py $S                                         # $S/side/<scene>-<theme>.png
python3 -I scripts/side.py $S main-dark prompt-unlock-light           # some
```

`shot.sh` runs one `--shot=<scene>` in a headless cage (pixman, 1280×720 output) under its own
session bus with `env -i`, a throwaway HOME (XDG_* inside it), a fresh short runtime dir,
`EWE_SAFE_SOCKET` pointing into it (no socket there: never the session's daemon), `TZ=Asia/Tbilisi`
and the scheme pinned with `LIBEWE_SCHEME=ewe-dark|ewe-light` (libewe's built-in tokens — the same
colours `ewe-theme show` gives the reference shots: the surfaces compare equal pixel for pixel).
`shots.sh` lays a main-window scene out at 1040×680 inside the output (`--shot-width/height`), a
`-w<W>` scene at W×680, and runs a `prompt-*` scene as its own process (`--unlock`, `--confirm`,
`--approve`) at 560×200; `side.py` crops to the reference. A shot takes ~6 s (the session bus starts
the portal); 172 shots of phase 1 take ~17 min.

The demo (`window/src/demo.rs`) is devmock.js with the reference shooter's fixes: the clock
2026-12-13 10:30 Asia/Tbilisi (`demo::clock`, `cx.still` holds the one-time code's countdown and a
reveal's 30 s as the shooter froze them), the one-time code `284 957` with 21 s, the `generate`
rule. A scene's switches are `demo::switches` (mock-shots.sh's query), its window state
`demo::scene_start` (devmock.js's `arrange`: the filter, the selection, `detail`), its steps
`demo::scene` (what `__shot` typed and clicked), a screen's own `scene`/`demo_scene`.

## Measured

## Known differences from 0.5.3

## Gotchas

Phase 1 (the foundation):
- **One binary, two libewe apps.** `ewe::app::run::<A>()` takes the app id, the window settings and
  single instance from the `App` type, so `main` picks `Prompt` (`ewe-safe-unlock`, no single
  instance, 560×200, not resizable) or `Window` before the runtime starts; both wrap one `Safe`.
  `--version` prints the main window's id. The exit code is a static (`EXIT_CODE`, 1 until an
  answer sets it: a window closed by the compositor answers no) read after `run` returns.
- **A zero-width strut adds the row's spacing**: iced keeps a `space()` of Shrink width and puts the
  spacing beside it — a min-height strut goes in a row of spacing 0 next to the content row
  (libewe's `list_row` does the same).
- **Border-box**: `.safe-kv__row`'s 40px min-height holds its 1px bottom border, so the strut is 31
  and the last row (no border) keeps the pixel; the pane's 1px edge takes room in CSS and none in
  iced (the pane's content is padded by it).
- **A scrollable's content can't fill its height**: the rail computes its natural height and only
  scrolls (scrollbar hidden) when taller than the window; otherwise its foot is pushed down with a
  Fill container (Settings' rail does the same).
- **`Subscription::run_with` takes a fn pointer and a `Hash` key**: the event stream's key is the
  socket path (`Source(Option<PathBuf>)`), so a sandboxed Api subscribes to its own daemon; a
  stand-in has no event stream at all — the demo's window gets `changed` from
  `demo::echo_changed` after a change, the tests send events as messages.
- **jiff 1.x** names it `ZonedDateTime` (`Timestamp::to_zoned_datetime`); a token colour becomes
  an iced colour through `ewe::theme::color` (no `From`).
- **iced's `text_input`** refuses copy and cut only while `secure`: a password field with the eye
  open is an ordinary field (as 0.5.3's `<input type=text>` was). It keeps its own copy of the text
  (graphemes) that the app can't wipe (libewe ask 1).
- **The reference shooter** froze the one-time code at 284 957 / 21 s and every 1 s timer; the demo
  answers the same and `cx.still` holds the countdown and a reveal's 30 s in a shot. Its
  `scrollEnd` scrolls every scroll area (in `item-login-end` the list, not the item, moves).
- **Focus rings** show at once on programmatic focus (the unlock field, a dialog's first button);
  WebKit's headless window showed none. Same as the Settings port.

## Status

- 2026-12-13: plan written; worktree `.wt/safe-libewe` (`feat/safe-libewe` from `v0.5.3-beta`
  = main `7027038`); phase 0 (ref) and phase 1 (foundation) started.
