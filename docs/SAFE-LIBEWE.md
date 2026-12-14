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
| the prompts' exit codes (lead, 2026-12-13, phase 1) | **fail closed**: 0 only for an explicit positive answer; `--approve`'s Allow also prints `allow` on stdout (the daemon will require both: `fix/approve-fail-closed`); a compositor close, Esc, Deny, a timeout, an error → 1, nothing printed | 0.5.3's prompts exit 0 when the compositor closes them, so `--approve` failed open (inventory) |
| `--unlock --login` (lead, phase 1) | ignored, as 0.5.3 does (unknown arguments are ignored) | parity; nothing runs it today (Safe as the keyring waits for `pam_ewe_safe`) |
| the prompts' reads (lead, phase 1) | only what they show: `status` for `--unlock`/`--confirm`, nothing for `--approve`; no `list`, no `[safe]`; the event stream for `--unlock` only | the field's focus is on the path of every fill and `git push` |
| the main window's app id | `ewe-safe-app-next` until the switch, then `ewe-safe` (0.5.3's GTK prgname, `StartupWMClass=ewe-safe`; no rule depends on it) | the inventory |
| Edit and the secrets it loads (lead, phase 2) | **masked**: a login's password and a card's number, code and PIN are loaded with one `reveal` each into secure fields shown as dots, the eye shows them; hidden again on Save, Cancel, a lock, another item; held as `Secret`s | inventory item 4 (Edit reveals before anyone asks); the rest of Edit is 0.5.3 |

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
  tests/            common/ (Tap, Runner), flows.rs, secrets.rs, daemon.rs (a real sandboxed daemon);
                    the slices' items.rs, ssh.rs, setup.rs; phase 3's e2e.rs (one session end to end
                    against a real sandboxed daemon; the prompts as processes in a headless cage)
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
  window never puts a secret on the clipboard and its text is not selectable (0.5.3 let a revealed
  value be selected and copied past the daemon). **The one `iced::clipboard::write`** is Connect's
  "Copy the address" (`screens/ssh/connect.rs`, `Msg::CopyHint`): the git address to use with a
  new key (`git@github.com-work:…`), not a secret — 0.5.3's page wrote it with
  `navigator.clipboard.writeText` too (`SshConnect.svelte:211-217`).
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
  the `.safe-compact` frame. **They fail closed** (`app::prompt_outcome`, tested): the process
  exits 0 only for an explicit positive answer — `--confirm`: `Message::Quit(0)` once the daemon's
  `confirm` succeeded; `--approve`: **`Message::Allow` only** (it also prints `allow` + newline on
  stdout, the hotfixed daemon's contract: `fix/approve-fail-closed`; a `Quit(0)` there is a no).
  Esc (`escape()`), Deny, the 60 s, a close request by the compositor (no answer: `NO_ANSWER`),
  an error, a panic (abort) → exit 1, nothing printed. One answer per process (a second `Quit` is
  ignored). A prompt asks only for what it shows (`Safe::start`): `--unlock`/`--confirm` read
  `status`, `--approve` nothing; never the items, never `[safe]`; events only for `--unlock`.
- **Looks**: tokens only (`cargo ewe lint`); the shared looks are `parts::kit`, `parts::layer`,
  `parts::form`, `parts::pick` (phase 3's catalogue: "Architecture (phase 3: one app)"); a look
  only one screen draws goes in a directory module of its screen (`screens/ssh/look.rs`,
  `screens/edit/widgets.rs`).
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

## Architecture (phase 3: one app)

Phase 3 (`int/safe-phase2`) turned the three slices' local copies into one set of parts:
`screens/setup/look.rs` is gone, `screens/ssh/look.rs` keeps only what the SSH page alone draws,
the Emergency Kit's module is `screens/setup/emergency.rs` (it was `setup/kit.rs`, beside
`parts::kit`), and the editor's sticky foot serves a new SSH key in the item column too. A screen
builds from these and from libewe's components only.

### The parts (`window/src/parts/`, one copy each)

| part | what it is (0.5.3) | used by |
|---|---|---|
| `kit::txt`, `sans`, `md`/`sm`/`xs`, `ty` | text in the type scale (Geist at a token size, a weight, a `Type`) | every screen |
| `kit::caption`, `secondary`, `label`, `helper_line(glyph, words, tone)`, `error_line` | `.caption.safe-muted` / a field's helper, `.body.safe-secondary`, `.label`, `.ewe-field__helper--error/--warning` (the glyph as tall as the line, at a wrapped line's top) | Setup, Import, Settings, SSH and its sheets, the editor, the prompts |
| `kit::toasts` | `.safe-toasts`: a layer over the whole window, above the sheets' and dialogs' scrim (z-index 50 over 40), at the pane's bottom right | the frame (`app.rs`) |
| `kit::app_shell`, `centred`, `thin_scrollbar`, `tile`, `letter_tile`, `letter_tile_lg`, `empty`, `empty_stage`, `daemon_down`, `loading`, `nothing` | the frame and its pane edge, `.safe-col--center`, the pane's scrollbar, `.safe-tile`, `.safe-letter(--lg)`, `.ewe-empty`, the two states before a safe | the frame, Unlock, the list, the detail, the editor |
| `kit::stage(parts, narrow, middle, centre, id)`, `head`, `actions` | `.safe-stage` + `.safe-col` (in the middle while it fits, else scrolled from the top), `.safe-head`, `.safe-actions(--split/--end)` | Setup, Import |
| `kit::page_head(title, line, back, action, scrolled)`, `page_body`, `section(title, desc, actions, first, id)`, `stat` | `.safe-pagehead` (a back button pulled into the margin, the action at the bottom right, the line under it once scrolled), `.safe-page__body`, `.ewe-section.safe-section` (the id on the section's own box), `.safe-stat` | Settings, Import, SSH |
| `kit::alert(tone, glyph, title, parts, actions)`, `alert_desc` | `.ewe-alert--<tone>` (padding inside its 1px border: CSS border-box), `.ewe-alert .ewe-alert__desc` in **text-primary** (components.css' later rule) | Setup, Import, Settings, SSH, Connect, the takeover |
| `kit::Choice` (`new(glyph, …)` / `plain(…)`, `.selected`, `.small`, `.disabled`, `badge`, `radio`, `trailing`), `radio_mark` | `.ewe-choice` (a glyph tile or none, `.safe-choice--sm`, `is-disabled` texts; the radio keeps its look as 0.5.3's `.ewe-check` did), `.ewe-check--radio` | Setup's places, Import's sources, Connect's keys, a new key's type |
| `kit::strength` | `.ewe-meter` (Strength and its word over the bar) | Setup, Change the master password |
| `layer::sheet(glyph, title, body, foot, close)` | Sheet.svelte: a centred card over a scrim, a 48px head, a scrolling body, a foot | Connect, the takeover, Add/Edit a host, New key / Add a key file |
| `layer::esc_layer`, `on_escape` | trap.js: over everything; Esc (after the widgets inside: an open select first) sends the close and is spent, every other key stays inside | the sheets, the Emergency Kit's dialog |
| `layer::focus_in_sheet`, `scroll_to_section(scroll, section)` | a focus without libewe's reveal (it scrolled the page under the scrim), a scene's `scrollIntoView` | the sheets, the Kit; Settings' and SSH's scenes |
| `form::with_foot(body, buttons, max)` (`Sticky`) | `.safe-formfoot`: Save/Cancel kept in view under a long form and at the item column's bottom under a short one | the editor (every kind), a new SSH key in the item column |
| `pick::pick(cx, Pick, done)` | the portal's file chooser (`*.kdbx`, `*.1pux`, `*.csv`, a key file from `~/.ssh`); the demo answers the dev mock's path, **a stand-in or a sandboxed daemon never opens the portal** | Setup, Import, Add a key file |
| `unlock::compact_shell(glyph, body)`, `unlock::compact_frame` | `.safe-compact`: the prompts' window (the body centred in the whole height, so a tall one runs over the padding evenly) | `--unlock`, `--confirm`, `--approve` |
| `rail`, `detail` | Sidenav.svelte, ItemDetail.svelte (phase 1) | the frame, the items |

Page-only looks stay with their page: `screens/ssh/look.rs` (`.safe-result`, `.safe-note`,
`.safe-points`, the page's wells and rows, `.safe-pubkey`, `.safe-detailtext`, the numbered
steps, the online dot), the editor's `screens/edit/widgets.rs` (Flow, EscWithin, Overhang) and
its view.

### Shared plumbing (phase 3)

- **Showing** names the prompt: `Showing::Prompt(Prompt::Unlock | Confirm | Approve)`, so a
  screen's `follow` acts only in its own process (`unlock::follow` focuses its field only in
  `--unlock`: iced's focus unfocuses every other control even when the id isn't there, which took
  `--approve`'s Deny and `--confirm`'s field).
- **`screens::batch`**: nothing to run is `Task::none()` (an empty `Task::batch` is still a
  stream, and the window's other answers came in another order behind it) — `Screens::follow`,
  `Screens::scene`, `Safe::after_update`, `demo::steps`.
- **Keys**: Esc is a *global* shortcut while the editor is up (0.5.3's window `keydown` closed it
  from inside a field); the generator's EscWithin, libewe's menus and dialogs and `layer::on_escape`
  spend the Esc they take, so it never reaches the editor too.
- **The demo** (`demo.rs`): a scene's own answers first — `extra["cmd:<verb>"]` (a daemon verb),
  **`extra["tool:<name>"]`** (one of the window's tools: the signed-out `ewe-cloud`, the SSH page's
  `ewe-remote` computers) — then the screen that owns the verb, then devmock.js'. The keyring's
  state is the mock's own (`Mock.keyring`, no `_demo_keyring` in `[safe]`); nothing is replayed
  into a screen. `demo::scene_start` sets the window up before its first frame: the filter, the
  selection, the view (Import, Settings, SSH, the SSH key list), Setup's first step, a prompt's
  arguments. `demo::steps(wait, gap, msgs)` and `demo::again(m)` are every screen's scene steps.
- **Secrets on screen**: `launch::clean` makes a name from outside one bounded plain line
  (`--approve`'s app, key, host, path; `--confirm`'s reason); `secret::Words` / `secret::redacted`
  keep personal text out of `Debug` (the editor's state and messages, the typed search keys).

## Phase 2: the split

Base: `feat/safe-libewe` (Status has the SHA). Each slice branches off it (`safe/<slice>` in
`.wt/safe-<slice>`), touches only the files listed (+ a new `tests/<slice>.rs`; a screen may become a directory module),
and commits locally. Shared files (app.rs, cx.rs, screens/mod.rs, back/*, demo.rs's shared parts,
parts/kit.rs, rail.rs, detail.rs, tests/common) change only at the merge; anything a slice needs
from them goes into its own file meanwhile and is listed in its notes.

| slice | screens (files) | verbs (`cx.api.*`) | secrets to watch | scenes (scenes.md) |
|---|---|---|---|---|
| **items** | `screens/edit.rs` (ItemEdit.svelte + Generator.svelte + cards.js' forms; may become `screens/edit/`), `screens/confirm.rs` (Confirm.svelte, `--confirm`) | add, edit (title, username, url/app/tag + remove_*, clear_url, folder, card {…}, address {…}), generate, show (to load an edit), reveal (password/card fields to load an edit), confirm, window_classes (Pick a window…) | the typed password (`password_value`), notes, a card's number / security code / PIN (`ItemArgs::card`), the generated password (`Generated.value`), the confirm password (`password` or `login_password`); an edit loaded with the old password holds it as a Secret until Save/Cancel/lock | `edit-*`, `generator*`, `prompt-confirm*` |
| **ssh** | `screens/ssh.rs` (Ssh.svelte + SshConnect, SshKeyNew, SshTakeover, SshHostEdit; may become `screens/ssh/`), `screens/approve.rs` (Approve.svelte, `--approve`: Allow = `Message::Allow`, Deny focused first, the 60 s countdown held when `cx.still`) | ssh_status, ssh_hosts, ssh_services, ssh_enable/disable, ssh_new, ssh_add, ssh_adopt, ssh_takeover, ssh_connect, ssh_test, ssh_host_set/remove, ssh_sign, copy (public_key, clear_after 0), remote_status, remote_terminal, ssh_terminal, open_page; the file picker for a key file (libewe's portal dialog) | a key file's passphrase (`ssh_add`), the takeover's passphrases (path → Secret); the private key text is read by `api.ssh_add` itself (≤ 1 MB, into a Secret) | `ssh*`, `connect-*`, `main-ssh-keys-empty`, `item-ssh-key*` (Connect… from the detail opens `cx.ui.connect`), `prompt-approve*` |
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
  search; a printable key typed outside a field starts searching; Ctrl+N a new login (always:
  `newItem()`; the New button is the one that follows the list's kind); Ctrl+L locks; Esc closes the New menu → leaves Settings, Import or SSH for the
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

Since the switch (0.6.0-beta) `app/` and `mock-shots.sh` are gone: shoot the references from a
checkout of the tag `tauri-final` (`git worktree add ../safe-tauri-final tauri-final`, then the
commands below in it).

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
window/scripts/measure.sh window/target/release/ewe-safe-app $S/theme-dark
PERF_TYPE=1 window/scripts/measure.sh window/target/release/ewe-safe-app $S/theme-dark --unlock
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

### The libewe window's shots (phase 1)

```sh
S=<scratch folder>      # ref/ (mock-shots.sh's) new/ side/ home/
cd window
cargo build             # (or --profile fast) — the shots run on the demo, any build does
scripts/shots.sh target/debug/ewe-safe-app $S                    # every scene of scenes.md
scripts/shots.sh target/debug/ewe-safe-app $S main item-login    # some
python3 -I scripts/side.py $S                                         # $S/side/<scene>-<theme>.png
python3 -I scripts/side.py $S main-dark prompt-unlock-light           # some
```

Phase 3 shot every scene in parallel (`P=4`, each shot its own cage, bus, runtime dir and HOME;
the script is `…/scratchpad/safe-port/pshots.sh`, a parallel `shots.sh`) into
`…/safe-port/int/new/`, ran `side.py`, and compared pixel for pixel with the phase-2 merge's own
shots (`…/safe-port/base/new/`) to find what the refactor changed.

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

**Phase 3, 2026-12-13** — `window/scripts/measure.sh` (headless cage 1280×720, Ewe Dark, a
throwaway home, the stand-in daemon, every system tool refused), back to back, 1 warm-up + 5
runs each (the all-screens runs 1 + 3): the release build of `int/safe-phase2` @ `a6e863a` (fat
LTO, opt-level "s", tiny-skia at 3, `panic = "abort"`, stripped) against the installed
`/usr/bin/ewe-safe-app` 0.5.3-beta. **The box was busy** (other agents building: load 13–23
through the runs), so every time is ~2× phase 1's quiet-box numbers for both builds; the ratios
and the memory hold.

| | 0.5.3 (Tauri + WebKitGTK) | ewe-safe-app-next (libewe, tiny-skia) |
|---|---|---|
| main window: first frame | 1011 ms (818–1573) | **364 ms** (242–574) |
| main window: painted (the lock screen settled) | 1214 ms | **387 ms** |
| main window: PSS at +5 s | 282.5 MB (the app 113.6 + WebKitWebProcess 142.1 + WebKitNetworkProcess 18.9 + glycin-svg 6.6 + bwrap 0.3) | **20.3 MB** (one process) |
| main window: RSS at +5 s | 503.2 MB | 27.2 MB |
| **every screen** (`PERF_SCREENS=1`: an open safe, then `--show` a login, `--new`, `--import`, `--ssh`, `--show` a card handed over 2 s apart): PSS at +14 s | 296.8 MB (WebKitWebProcess 157.5) | **21.5 MB** |
| `--unlock`: first frame | — | **234 ms** (207–289) |
| `--unlock`: typed keys land in the focused field | 949 ms (767–1026) | **249 ms** (238–317) |
| `--unlock`: PSS at +5 s | 282.4 MB | **20.0 MB** |
| processes | 5 | 1 |
| binary | 6.1 MB + webkit2gtk-4.1 + gtk3 | 16.5 MB stripped (no WebKit) |

Visiting every screen costs the libewe window 1.2 MB of PSS (WebKit: 14 MB). `measure.sh` gained
`PERF_SCREENS=1` for that row (the stand-in answers as an open safe with four made-up items, no
secret; the views are handed over by second launches on the run's own session bus).

**Phase 1, 2026-12-13** — `window/scripts/measure.sh` (headless cage 1280×720, Ewe Dark, a
throwaway home, the stand-in daemon: a set-up, locked safe; every system tool refused), 1 warm-up
+ 7 runs each, back to back on a quiet box (load ≈ 3): the release build of `feat/safe-libewe`
(fat LTO, opt-level "s", tiny-skia at 3, stripped: 15.4 MB, no WebKit) against the installed
`/usr/bin/ewe-safe-app` 0.5.3-beta.

| | 0.5.3 (Tauri + WebKitGTK) | ewe-safe-app-next (libewe, tiny-skia) |
|---|---|---|
| main window: first frame | 569 ms (524–603) | **153 ms** (142–181) |
| main window: painted (the lock screen settled) | 671 ms | **175 ms** |
| main window: PSS at +5 s | 207.2 MB (the app 88.6 + WebKitWebProcess 97.8 + WebKitNetworkProcess 14.5 + glycin-svg 6.3) | **19.7 MB** (one process) |
| main window: RSS at +5 s | 502.9 MB | 26.9 MB |
| `--unlock`: first frame | 510 ms | **166 ms** |
| `--unlock`: typed keys land in the focused field | 619 ms (556–749) | **182 ms** (176–195) |
| `--unlock`: PSS at +5 s | 205.8 MB | **19.7 MB** |

The prompt's field is focused in its first frame with a field (`status` answered); the 16 ms
between "first" and "typed" is the typist's 40 ms cadence and a grab. A run during the slices'
builds (load ≈ 20) gave 445 / 503 ms for the same build: measure on a quiet box.

- *(phase 0, a check that `measure.sh` works — not the measurement: 2 runs, a busy box)* the
  installed 0.5.3 `ewe-safe-app --unlock` with the stand-in daemon and `PERF_TYPE=1`: first frame
  ≈ 440 ms, painted ≈ 520 ms, typing lands from the first painted frame (the field is focused
  when it appears); PSS ≈ 245 MB (the app 101, WebKitWebProcess 121, WebKitNetworkProcess 17,
  glycin-svg 6). The real numbers are phase 3's.

## Known differences from 0.5.3 (final, phase 3)

Every scene of `window/scripts/scenes.md` (272 × 2 themes) shot beside 0.5.3 and looked at
(the per-scene table: `…/scratchpad/safe-port/int/report.md`; `side.py`: 4.4 % of pixels differ
on average, 13.2 % at most — text rasterisation; the surfaces, positions and sizes line up at
1040, 900, 760, 640 and 480). What still differs, deduplicated across phase 1 and the three
slices:

**Intended (decided) — security**
- **Secrets are `Secret`s**: zeroized on drop, never printed (`Debug` says `Secret(…)`), moved into
  their one request and scrubbed once sent; WebKit's page held them as plain strings until the
  component went. A revealed value can't be selected (iced text): it leaves the window only through
  the daemon's `copy` (0.5.3 let it be selected and copied past the daemon, into the clipboard
  history). The generator's password can't be selected either (0.5.3: `user-select: text`).
- **The prompts fail closed** (0.5.3: a compositor close exited 0, so `--approve` failed open):
  0 only for an explicit yes — `--unlock` once the safe is open, `--confirm` once the daemon
  confirmed the password typed last, `--approve` only through Allow, which also prints `allow`
  (the hotfixed daemon requires both). Esc, Deny, the 60 s, a close, an error, a panic (abort)
  → 1, nothing printed.
- **The prompts are lean**: `--unlock`/`--confirm` read `status` only, `--approve` nothing; no
  `list` twice, no `ewe-conf get safe`, no event thread but `--unlock`'s. Each prompt's field takes
  the focus in its own process only (`Showing::Prompt(…)`).
- **`--approve` arms Allow after 500 ms** (a press as the prompt appears is no Allow) and shows
  names from outside cleaned: one line, no control or direction-changing characters (a visible
  U+FFFD), ≤ 64 characters, the question within three lines (two with both warnings) and the
  paths within two — the warnings, the countdown and the buttons always show
  (`prompt-approve-*` look as 0.5.3: the sample names fit).
- **Edit loads its secrets masked** (decision): a login's password and a card's number, code and
  PIN come with one `reveal` each into secure fields shown as dots, hidden again on Save, Cancel,
  a lock and another item. While they load, the secret fields take no typing and Save waits; a late
  answer never writes over what was typed (it is what Save compares with).
- **A failed Save keeps a card's code and PIN** (and anything not sent): 0.5.3 emptied the
  password, code and PIN after every Save and sent the empty code and PIN with the next one, which
  would have wiped them from the card. A secret that was sent is gone from its field (it moved into
  the request) and counts as unchanged at the next Save.
- **Login unlock and Change…**: the passwords leave their fields the moment they are submitted (0.5.3
  kept the login password in the dialog until the daemon answered); a second submit while one is in
  flight does nothing; a lock or the page going wipes a dialog's fields and closes it. A status
  that comes while a password is typed to open the safe or to confirm keeps it.
- **The master password fields**: Enter in either of Setup's fields while the two differ says "The
  two passwords are not the same." (0.5.3's sentence, unreachable there); "Type it again" is
  compared in place (`secret::same`), with no copy into a plain string.
- **Printing the Emergency Kit** (0.5.3: WebKit's print of the page): a one-page A4 PDF (Helvetica
  and Courier, no tile) in a 0600 file created exclusive in `$XDG_RUNTIME_DIR` and unlinked at
  once, its descriptor handed to the portal's Print; only the session's window prints; "ewe Safe
  couldn’t open the print dialog." when the portal can't be asked.
- **The file chooser** is libewe's portal dialog with a filter per kind; **a stand-in or a
  sandboxed daemon never opens it** (Add a key file too).
- **`--version`** prints libewe's JSON line (0.5.3 had none); from 200 items the list is virtual.

**Intended — parity fixes found on the way**
- Ctrl+N makes a new login wherever the list is (0.5.3's `newItem()`; the New button follows the
  list's kind) — kept; Esc closes the editor from inside one of its fields, as 0.5.3's window
  `keydown` did (the generator takes its own Esc first).

**Accepted (the toolkit)**
- **Text** is rasterised by tiny-skia/cosmic-text: glyphs ~1 px off, other anti-aliasing (most of the
  1–8 %), and ~2 % wider, so a line near its edge wraps a word earlier (a dialog's description, a
  choice card's line beside a badge, Settings' rows at 480 px, `--approve`'s path line); a long path
  breaks at "/" (Import's "Delete the export file now"). Geist Mono's tracking (the dots, the
  one-time code) is libewe's `typeset`.
- **Focus rings** show at once on programmatic focus (the unlock field, a dialog's or a sheet's
  first control, Deny, Print…); WebKit's headless window showed none.
- **Scrollbars** are iced's, shown while an area overflows (the list, the item column, Settings,
  Import, the SSH page, a sheet's body).
- **Toasts** are libewe's: a timer line on every toast (0.5.3: only on copies), no divider before ×
  without an action, one line where 0.5.3 wrapped; a shot holds them once they came in. They draw
  above the sheets' and dialogs' scrim, as 0.5.3's z-index 50.
- **Selects** are libewe's (a sunken box, a chevron, libewe's menu; Brand, Country, a key, Lock
  after): 0.5.3's were WebKit's native `<select>`; Pick a window…'s list is libewe's menu at the
  field (28 px rows over Save and Cancel; 0.5.3's 26 px rows went under the foot).
- **Small looks**: the rail's and the list's letter tiles have no `surface-pressed` step on a
  hovered row; Generate isn't drawn pressed while the generator is open; "Details" under "ewe
  Safe isn’t running" is a quiet link (no ▸); the Emergency Kit's dialog is an overlay of its own
  (libewe's dialog always draws a title); the item column's content sits 1 px lower; app.css' 900 px
  rule for a narrower list never won in 0.5.3 and doesn't here either.
- **Keys**: Space on a list row copies the password as Enter does (libewe's focusable activates on
  both); Ctrl+C inside the search field is the field's; type-to-search appends the key and focuses
  the search; Esc in the generator closes it while the focus or the last press is inside it
  (libewe's controls don't take the focus on a click); a website or tag typed and left without
  Enter is added at Save but not when the field loses the focus (iced's input has no blur); an open
  select's list doesn't take Esc (the editor closes).
- **The SSH page and its sheets** (the ssh slice): 0.5.3's centred Sheet is drawn app-side
  (`layer::sheet`); a sheet's first field is focused without libewe's reveal (it scrolled the page
  under the scrim); at 640 and 480 px the page title keeps Connect… on its row and the sections and
  rows don't fold (0.5.3 folds them only below 5 × control-md of text); `--approve`'s body is
  centred in the whole height (a tall question runs over the padding evenly, as the CSS does).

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

Phase 2, the items slice:
- **`gen` is a reserved word** in edition 2024 (the generator's state is `pwgen`).
- **iced's `text_editor` `min_height` is the text's**: the padding comes on top, so libewe's
  textarea counts it twice (four rows are 106 px, not 90). The notes box is a plain `text_editor`
  with the box's 13/9 px padding and four 18 px lines: 98 px, as 0.5.3's.
- **iced draws a layer's quads before its text**: a widget drawn over other content (the sticky
  foot) needs a layer of its own (`with_layer`), or the form's text shows through its fill.
- **iced's `focus(id)` unfocuses every other control**, even when no control has the id:
  `unlock::follow` focuses its field in every prompt (it sees only `Showing::Prompt`), which
  clears another prompt's focus. `--confirm` focuses its field with a "focus if it is there"
  operation, a turn later.
- **A scene's steps are timed** (`after`): 150 ms apart (the demo answers at once); with a debug
  build, give the shot `SHOT_WAIT=3.5` (2 s caught some scenes before their steps).
- The demo's switches lock every scene but `main*`, `item*`, `toast*`, `prompt-confirm*`; the
  editor's scenes open the safe in `edit::demo_scene`.

Phase 2, the setup slice:
- **A scrollable's content can't be centred in it** (again): Setup's Welcome and Open are short,
  so they sit in a plain centred container; the other steps scroll from the top.
- **A scene that scrolls to a section** (`__shot.scrollTo('.safe-section', …)`): an `Operation`
  finds the section's container (by id, on its own box — not the `space-md` above it, a CSS
  margin) and the page's scrollable (`content_bounds`), then `scroll_to` the difference
  (`screens/setup/look.rs::scroll_to_section`). Scene steps wait for the mount's answers first
  (0.4–0.7 s after `Shot`; shoot with `SHOT_WAIT=5`). **A widget operation sent before the
  window's first layout reaches nothing** (a debug build in a busy cage can take over a second to
  lay out): a scene's scroll and focus are sent once more at 1.2, 2.2 and 3.2 s (`look::again`),
  and the Import button's reveal is the page's end (`snap_to_end`, which holds while the report
  lays out) beside its focus.
- **The demo's tools answer the same for every scene** (`Demo::tool_answer`): `setup-place-signedout`
  replays the mount's "not signed in" in its scene; the keyring's mode, which a repair changes, sits
  in the demo's `[safe]` as `_demo_keyring` (only the demo's `cx.settings` ever holds it).
- **`ewe-conf set` is tested through the window's own tool runner** in a child test process
  (`EWE_REPO` naming a fake Python `ewe-conf` that writes its argv): the environment is that
  process's own.


Phase 2, the ssh slice (its notes were in its commits; gathered here):
- **A sheet's focus without the reveal**: `ewe::focus::to` scrolls the page under a scrim as if
  the sheet's field were in it (Add a host sent the SSH page back to its top) —
  `layer::focus_in_sheet`.
- **An empty follow is no task**: `Task::batch(vec![])` is still a stream; the window's other
  answers came in another order behind it (now `screens::batch`, everywhere).
- **Late answers carry their load/sheet/form/check number** and land nowhere after a close or the
  lock; the gate's verbs run one at a time.
- **The demo never reads the person's `~/.ssh`** and never opens the portal; a real `--approve`
  is checked in a headless cage with wtype (`tests/ssh.rs`'s ignored test).

Phase 3 (one app):
- **iced's `focus(id)` unfocuses every other control even when the id isn't there**, so a screen's
  start-up focus must happen only in its own prompt (`Showing::Prompt(Prompt::…)`).
- **A focused text field captures Esc** (iced unfocuses it): a shortcut that must fire from inside
  a field is `.global()` (the editor's Esc while it is up), and every overlay that takes Esc calls
  `ewe::shortcuts::spend()` (the generator's EscWithin, `layer::on_escape`; libewe's menus and
  dialogs do).
- **A shot and `SHOT_WAIT=5`**: a toast (4 s) had gone by the grab — `app.rs` stops a shot's toast
  clock 1.2 s after its first tick (its entrance has to play: holding every tick leaves it
  invisible). Scene steps that come before the window's first layout reach nothing in a busy cage:
  the SSH scenes' steps run 300 ms apart from 400 ms and send their scroll again
  (`demo::again`), as Settings' do; shoot with `SHOT_WAIT=5`, a fast build, `P=4` at most.
- **The rail's first icon is sometimes missing** from a headless shot at 900 px (both the phase-2
  and the phase-3 builds, more often under load; nothing else in the frame): reshoot the scene. A
  renderer ask (libewe asks 15).
- **CSS border-box in alerts**: `.ewe-alert`'s 1px border (transparent on a tone) takes room, so
  the padding is `space-s + 1` (the ssh slice's alerts were 1 px off); `.ewe-alert .ewe-alert__desc`
  is `text-primary` (the later rule wins: the setup slice's were secondary).
- **A disabled text input is invisible to the test selector** (`find(id)` fails): a test of "takes
  no typing" clicks where it is and checks that no input message came, against a control case.
- **The window's tools in a test** run in a child process under `env -i` with `EWE_REPO` naming
  fake tools (`tests/e2e.rs`, `tests/setup.rs`): `ewe_tool` falls back to `/usr/bin/<tool>`, so
  every ewe tool the flow can call needs a fake there (`ewe-conf`, `ewe-cloud`, `ewe-remote`,
  `ewe-plugin`, `ewe-theme`). A stand-in transport wraps `Daemon::sandboxed` (its verbs) and
  `tools::run` (the tools), and a pump thread feeds the daemon's events in.
- **Two calls side by side answer in either order** (opening an item: `show` and `reveal otp`): a
  test sorts them.

## libewe asks (deduplicated in phase 3)

Built app-side for now (libewe stays pinned at `0fa4886`); each would let Safe drop its own copy.
The slices' lists (phase 1, items, setup, ssh) merged and renumbered:

1. **Secrets in widgets**: a secure text field that keeps its value zeroized and hands the app a
   `Zeroizing<String>` (iced's `text_input` keeps graphemes, the app hands it a `String` a frame),
   and text that borrows (`ellipsis`/`typeset` take owned strings: a shown secret is copied into
   an unwiped `String` each frame; a `Cow<'a, str>` from the `Secret`).
2. **Print**: a view to PDF, or the portal's Print taking a file (`screens/setup/emergency.rs`
   writes a one-page PDF and hands the portal a descriptor of an unlinked 0600 file).
3. **The app runtime**: a documented way for an app to end with an exit code and a line on stdout
   (the prompts' `app::EXIT_CODE`/`ALLOWED` statics `main` reads); `App::ID` ≠ the binary name
   (Safe's binary `ewe-safe-app` keeps the class `ewe-safe`; `App::ID` documents them as one, and
   names the bus, the state folder and the panic journal tag after it).
4. **side_nav**: an app tile as the brand, mono counts, headed groups, an indented tree, state lines
   at the foot (`parts/rail.rs`; Settings built its own too).
5. **header_bar inside a pane** (transparent; the App variant paints `surface-base`).
6. **list_row**: a tile lead that keeps `surface-hover` when selected and steps to
   `surface-pressed` on hover; a focusable whose Enter and Space can differ.
7. **Toasts**: the timer line only when asked; a hold (shots, hover) — `app.rs` stops a shot's
   toast clock itself; a layer that stays above an app's own overlays.
8. **Choice card** (`.ewe-choice`): a trailing badge, a disabled look, an optional tile, a small
   size (`kit::Choice`; `wizard_choice` has none of them).
9. **Dialog**: without a title (the Emergency Kit: an aria label only); a primary action with an
   icon (Print…).
10. **Fields**: a label with its own note ("Empty = every vault"); textarea `min_rows` counts the
    padding twice (iced's `min_height` is the text's); a chips field (removable chips + a text
    input that wraps, `Flow`); a text input's blur.
11. **Overlays and keys**: a centred sheet over a scrim (0.5.3's Sheet; libewe's sheet is a side
    sheet: `layer::sheet`), an app-level modal layer that keeps keys inside and spends Esc
    (`layer::on_escape`); a select (iced's pick list) that closes its list on Esc and spends it.
12. **Scrolling and focus**: scroll a widget into the top of its scrollable
    (`layer::scroll_to_section`); a focus without the reveal (`layer::focus_in_sheet`: the reveal
    scrolls the page under a scrim); a scrollable whose short content can be centred.
13. **Layout**: a sticky foot for a form in a scroll area (`form::Sticky`), a negative margin
    (`Overhang`).
14. **Button**: a held pressed state (Generate while its panel is open).
15. **Renderer (a defect to look at)**: in a headless cage the locked rail's first icon (All
    items, 900 px) is sometimes missing from the frame on screen — in the phase-2 build too, more
    often under load; the rest of the frame is right. A partial redraw that misses a just-drawn
    glyph (damage vs the buffer's age?) in the patched `iced_tiny_skia`. Not seen on a real
    display yet; reshoot a scene that shows it.
16. **Tests**: a disabled text input is invisible to the selector (`find(id)` fails; a test can't
    say "it is there but takes no typing"); iced's `Task::batch(vec![])` is a stream (a
    `Task::is_none` would let `screens::batch` go).

## The security review (phase 3, Fable, read-only on `97a7a92`) and its fixes

Verdict **FIX FIRST**: nothing fails open, no secret leaks. Every finding fixed on
`int/safe-phase2`, each with a regression test:

| finding | fix | commit |
|---|---|---|
| MED 1 — `--approve` showed untrusted names raw (the key's title from the safe file, the app label from process names, the host): a long or multi-line value pushed the paths, the warnings and the countdown out of the 560 × 200 window; an RLO could turn names around | `launch::clean` on every `EWE_SAFE_APPROVE_*` name and `--reason`: one line, control characters → space, bidi controls → a visible U+FFFD, invisible format characters dropped, ≤ 64 characters (the path 160), "…"; the question shortens the longest name to fit three lines (two with both warnings) and the question and the paths are clipped to their lines — the warnings, the countdown and the buttons always whole (tested with a 5 kB multi-line title and an RLO app name) | `7154a69` |
| MED 1 (the daemon's notification fallback, `agent.rs` `question()`) | the same cleaning in the daemon (`plain`), the body's paths cut and their markup (`<`, `>`, `&`) escaped | `c52813d` |
| MED 2 — Edit: a late `reveal` overwrote what the person typed; Save ignored `loading` | a reveal/`show` goes into what Save compares with always, into a field only while it is untouched (`Touched`); the secret fields take no typing and Save is disabled while the opening's answers are out | `ea01c1f` |
| LOW 3 — the doc's "no `iced::clipboard::write` anywhere" | the one exception named (Connect's git address hint, not a secret, as 0.5.3) | (this doc) |
| LOW 4 — Allow live from the first frame | Allow takes a press only 500 ms after the question shows (`approve::ARM`, as polkit agents do): the button disabled, `Message::Allow` refused until then | `e72a3a9` (+ `a2bf915`, a test) |
| LOW 5 — a compact `Status` wiped a half-typed `--confirm` password | the confirm field is spared like the unlock field | `5bc0d71` |
| LOW 6 — `Debug` of the editor and of `Message::Typed` printed personal data | redacting `Debug` (lengths and ids), `secret::Words` for the typed keys | `13fd7b2` |
| INFO 7 — `--unlock --login` stays ignored (decided); the package must build `--release` (`panic = "abort"`) | in the switch checklist (below) | — |

## Phase 4: the switch — checklist

The merged window is `ewe-safe-app-next` beside the Tauri build. The switch makes it
`ewe-safe-app` in the same package (`ewe-safe`), with the same contracts (the inventory above).
Ewe Settings' "Phase 4" (`ewe-settings/docs/SETTINGS-LIBEWE.md`) is the model. In order:

**Before**

1. The owner's go. Tag the last Tauri commit **`tauri-final`** (the 0.5.3 references and
   `mock-shots.sh` are regenerated from it).
2. `fix/approve-fail-closed` (the daemon requires exit 0 **and** `allow` on stdout) lands first or
   with the switch: the libewe `--approve` already prints `allow`, so it works with the old daemon
   and the new one; the Tauri prompt must not ship with the new daemon (it prints nothing).
3. A real pass on a throwaway VM (`ewe-os/run-iso.sh`), the real daemon, never the dev box: Setup
   (both places), Import (1PUX, CSV, `op`), the editor of every kind, reveal and copy (the
   clipboard history skipped, cleared after the setting), the Emergency Kit's Print… through the
   portal, the file chooser (Import, Setup's Open a safe file…, Add a key file), Settings' writes
   (ewe-conf hooks run, the daemon re-reads), the SSH page (turn on, Connect, Check, hosts, Your
   ewe computers), Move SSH to ewe Safe; and every caller below. Fix what it finds on a
   `safe/vm-fixes` branch.
4. The lead's calls still open (below, "What the lead decides").

**The names**

- `window/Cargo.toml`: package and `[[bin]]` `ewe-safe-app-next` → **`ewe-safe-app`** (the
  binary every caller runs: the CLI's `unlock_window` beside itself or on `PATH`, the daemon's
  `--approve`, the plugins, ewe Web, ewe-browser, ewe-sync). The lib stays `safe_window`.
- `app.rs` `Window::ID` `"ewe-safe-app-next"` → **`"ewe-safe"`**: 0.5.3's main window class (its
  GTK prgname; the desktop entry's `StartupWMClass=ewe-safe`). libewe's `App::ID` documents
  "binary = app id"; Safe is the exception (binary `ewe-safe-app`, app id `ewe-safe`), and the id
  also names the single-instance bus name (`org.ewe.ewe_safe`; 0.5.3's
  `io.github.prj786.ewe-safe.SingleInstance` — nothing calls it directly, only the binary), the
  state folder and **the journal identifier of a panic**: `journalctl -t ewe-safe -p crit` (0.5.3:
  `-t ewe-safe-app`) — say so in the vault's troubleshooting. `--version` names `ewe-safe`.
- `Prompt::ID` stays **`ewe-safe-unlock`** (hyprland.lua's float rule, 560 × 200); titles
  unchanged (`ewe Safe`, `Unlock ewe Safe`, `Confirm it’s you — ewe Safe`, `Allow the SSH key? —
  ewe Safe`).
- The scripts and this file's recipes: `target/*/ewe-safe-app-next` → `ewe-safe-app`
  (`scripts/shots.sh`, `measure.sh`, `prompt-check.sh` usage), and the tests'
  `CARGO_BIN_EXE_ewe-safe-app-next` (`tests/ssh.rs`, `tests/e2e.rs`).

**The package** (`PKGBUILD`)

- `build()`: the daemon and the CLI as today (`cargo build --release --locked` in the root); the
  window **`cargo build --release --locked --manifest-path window/Cargo.toml`** (its own lock) —
  no `npm ci`, no Tauri CLI (the "never a bare cargo build" comment goes). **Always `--release`**
  (the security review's INFO 7): its profile is `panic = "abort"` (a panic never unwinds past a
  prompt's answer: the process dies, the answer is no), fat LTO, stripped; the `fast` profile is
  for shots only.
- `check()`: also `cargo test --release --locked --manifest-path window/Cargo.toml` (needs no
  display; `tests/daemon.rs`, `tests/e2e.rs` build and run the sandboxed daemon).
- `package()`: `install -Dm755 window/target/release/ewe-safe-app "$pkgdir/usr/bin/ewe-safe-app"`;
  `packaging/ewe-safe.desktop` unchanged; the PNG icons come from `app/src-tauri/icons/` today:
  move `{32,64,128,256}x*.png` and `app/scripts/gen-icons.sh` to `packaging/icons/` first.
- `depends`: drop `webkit2gtk-4.1`, `gtk3`; add `wayland`, `libxkbcommon` (winit opens them with
  dlopen, as ewe Files' and Settings' PKGBUILDs list them); keep `wl-clipboard` (the daemon's
  copy). The portals (file chooser, Print) come with ewe.
- `makedepends`: `rust cargo git` (libewe is a git dependency) — no `nodejs`, `npm`.
- `release.yml`: the Arch container's `pacman -S` list loses `nodejs npm webkit2gtk-4.1 gtk3
  librsvg`; the `_tag`/`pkgver` rewrite and the release asset's name stay (ewe-repo's
  `publish.yml` fetches it by name).

**CI** (`.github/workflows/ci.yml`): the `app` job (WebKit stack, Node, `npm test`) becomes a
`window` job: no WebKit, no Node; in `window/` `cargo fmt --check`, `cargo clippy --all-targets
--locked -- -D warnings`, `cargo test --locked` (unset `SSH_AUTH_SOCK`; the daemon tests build
the root's `ewe-safed`), the token lint (`cargo ewe lint`, libewe's devkit at the pinned rev).
The headless-cage checks (`tests/e2e.rs`'s and `tests/ssh.rs`'s ignored tests,
`scripts/prompt-check.sh`) need cage and wtype: run them on the lead's box per release.

**What goes, what stays**

- Goes: `app/` whole (the Svelte page, `src-tauri/`, `package.json`, the lock, the Vite and
  Svelte configs, `.dev-mock/`), the root workspace's `exclude` entry for it; `window/scripts/
  mock-shots.sh`, `mock-shot.py`, `vite.mock.config.mjs` (they serve `app/`: regenerate the
  references from `tauri-final`).
- Stays: `window/` (the window), `crates/` (daemon, CLI, store, client — unchanged),
  `packaging/` (+ `icons/`), `window/scripts/{shots.sh,shot.sh,side.py,measure.sh,scenes.md,
  prompt-check.sh}`, `window/demo/`.

**What the callers need: nothing.** The same `/usr/bin/ewe-safe-app`, flags (`--show <id>`,
`--new`, `--import`, `--ssh` handed to the running window; `--unlock`, `--confirm --reason`,
`--approve` + `EWE_SAFE_APPROVE_*` as their own processes, the exit code the answer), app ids
(`ewe-safe`, `ewe-safe-unlock`), protocol verbs and `[safe]` keys. Check each caller on the VM
after the switch: the CLI's `ewe-safe unlock --ask` (and so the `ewe.safe` plugin's tile, the
Passwords plugin's `ewe-pass unlock` — Super+P while locked —, the companion's `safe_unlock`,
ewe Web, ewe-browser), `ewe-safe confirm --ask` from ewe-browser's card fill, the daemon's
`--approve` on a real `git push` (Esc, Deny, Allow after half a second, the 60 s), the daemon's
locked-keyring prompt (`--unlock --login`, ignored as in 0.5.3), the `ewe.safe` panel's `--show`
and `--new`, the desktop actions `new-login` and `import`, `ewe.ssh`'s "Safe's SSH page"
(`--ssh`), ewe-sync's Overview, ewe Web's `safe.open_app`.

**Vault** (same change): `03-Components` (ewe Safe's window: native on libewe, the measured
numbers, the journal tag `ewe-safe`), `01-Overview/Roadmap and Status.md` + `Version Ledger.md`
(ewe-safe's next version), the Decision Index for the decided differences (the prompts fail
closed and read only what they show; Edit loads its secrets masked; Allow arms after 500 ms; the
approve names are cleaned), `Troubleshooting Knowledge.md` (the panic journal tag; libewe's
renderer glitch below), `ewe-facts.json` (ewe-safe's window toolkit); `vault-check.sh` green.

**What the lead decides before the switch**

1. **Ctrl+N**: 0.5.3 makes a new login on any list (`newItem()`); the phase-2 ask said "the
   list's kind". Kept as 0.5.3 (rule 1) — change only if wanted.
2. **The main window's app id** `ewe-safe` (0.5.3's class) with the binary `ewe-safe-app`: the
   journal tag of a panic moves from `ewe-safe-app` to `ewe-safe` (above).
3. **The Emergency Kit printed as a PDF** through the portal's Print (not WebKit's print of the
   page: Helvetica/Courier, no tile) — accepted in phase 2; check it on a real printer on the VM.
4. The order with `fix/approve-fail-closed` (above, Before 2).

## Status

- 2026-12-13: plan written; worktree `.wt/safe-libewe` (`feat/safe-libewe` from `v0.5.3-beta`
  = main `7027038`); phase 0 (ref) and phase 1 (foundation) started.
- 2026-12-13: phase 0 done on `safe/ref`: the contract inventory (above; the compact prompts exit
  0 when the compositor closes them, so `--approve` fails open — fix in the port), 272 scenes ×
  2 themes = 544 reference shots of 0.5.3 (scratch, not committed), `window/scripts/`
  (`mock-shot.py`, `mock-shots.sh`, `vite.mock.config.mjs`, `scenes.md`, `side.py`, `measure.sh`
  with a stand-in daemon and the prompt's time to typing).
- 2026-12-13: phase 1 (foundation) on `feat/safe-libewe`: `window/` builds (debug and release),
  fmt / clippy `-D warnings` / `cargo ewe lint` clean; the back end (every verb typed),
  the secret type, the main window (rail, list incl. virtual, detail of every kind with reveal,
  copy, the one-time code, open URL, trash/restore, remove passkey), the in-window and compact
  unlock (fail closed), the events, toasts, single instance + hand-over, `--version`, the
  demo's scenes under the ref's names; placeholders registered for the three slices. Tests:
  31 unit, 33 flow, 6 secrets, 2 against a real sandboxed `ewe-safed`;
  `scripts/prompt-check.sh` on the real process (right password + Enter → 0, wrong then Esc → 1,
  Esc → 1, `--approve` Esc → 1 with nothing printed); the root workspace's 318 tests pass
  unchanged. Every phase-1 scene (86 × 2 themes) beside 0.5.3: 3.3 % of pixels differ on average
  (text anti-aliasing). Measured (above). Phase 2 starts from the head of `feat/safe-libewe`.
- 2026-12-13: phase 2, **the items slice** on `safe/items` (off `feat/safe-libewe` @ `696d253`):
  `screens/edit/` (the editor of every kind, the generator, `widgets.rs`: Sticky, Flow,
  EscWithin, Overhang) and `screens/confirm.rs` (`--confirm`, fail closed); 34 scenes × 2 themes
  beside 0.5.3 (Known differences); `tests/items.rs`: 21 flows on the recording stand-in and one
  against a real sandboxed `ewe-safed` (add a login, edit its password, read it back; confirm);
  5 unit tests in the slice. fmt / clippy `-D warnings` / `cargo ewe lint` clean. Shared files
  untouched; asks for the merge: `unlock::follow` focuses its field in every prompt (pass the
  mode), Ctrl+N ignores the list's kind (items.rs), the item column's 1 px, the editor's scenes
  in `demo::switches`' open-safe list.

- 2026-12-13: phase 2, **the setup slice** on `safe/setup` (`.wt/safe-setup`): Setup (Welcome,
  Place, Master password, Emergency Kit; Open the safe ewe.conf names or a `.kdbx`), Import (1PUX,
  CSV, `op`; check first, import, Super+P) and Settings (every section) on libewe, in
  `screens/setup.rs` (+ `setup/look.rs`, `setup/kit.rs`), `screens/import.rs`,
  `screens/settings.rs`; the Emergency Kit prints through the portal (Known differences). Tests:
  `tests/setup.rs` — 17 on the recording stand-in (the exact verbs and fields, each secret in its
  one request, no secret in `{:?}`, the "type it again" check, busy guards, `[safe]` writes and
  their failure), `ewe-conf set`'s argv through the window's own tool runner (a fake `ewe-conf`),
  2 against a real sandboxed `ewe-safed` (create through Setup → lock → unlock → Change the
  master password → the old one refused, the new one opens → a CSV import of made-up rows; open a
  copied safe file through Setup, wrong then right) — plus unit tests for the kit's PDF and file,
  the match, the settings' readings. Every setup/import/settings scene of `scenes.md` (74 × 2
  themes, shot with `SHOT_WAIT=5`) beside 0.5.3: 4.8 % of pixels differ on average (text
  anti-aliasing, a description that wraps one line earlier in a dialog); the surfaces, sizes and
  positions line up at 1040, 900, 640 and 480. Merge notes: `window/Cargo.toml` gains `zbus`
  (the kit's print; no new crate in the lock); `screens/setup/look.rs` holds the page parts the
  ssh slice draws too (page head and body, sections, alerts, choice cards) — `parts::kit` at the
  merge.

- 2026-12-13: phase 3 on `int/safe-phase2` (`.wt/safe-int`, from the slices' merge `97a7a92`):
  **one app** — the slices' copies are one set of parts (`parts::{kit, layer, form, pick}`,
  "Architecture (phase 3)"), the shared asks applied (each prompt focuses only in its own process;
  `compact_shell` shared; toasts over the scrim; the editor's foot at the column's bottom for a new
  SSH key too; Esc closes the editor from a field; Ctrl+N kept as 0.5.3's new login; per-scene
  tool answers in the demo, no replays; an empty follow is no task). **The Fable security review**
  (FIX FIRST, nothing fails open, no leak): every finding fixed with a regression test
  ("The security review"). **Parity**: all 272 scenes × 2 themes shot and looked at beside 0.5.3
  (4.4 % of pixels differ on average; `…/scratchpad/safe-port/int/report.md`); the refactor's
  changes against the phase-2 shots checked pixel for pixel; fixed on the way: the alerts' 1 px
  and description colour, "Your ewe computers" without ewe-remote, `prompt-approve-forwarded`'s
  host, `item-ssh-key-agent`'s keys, the toasts held in shots, the SSH scenes' step timing.
  **End to end** (`tests/e2e.rs`): Setup → a login and a card → edit → lock → unlock → reveal → an
  SSH key → a `[safe]` write through a fake ewe-conf, against a real sandboxed `ewe-safed`; the
  prompts as processes in a headless cage against it (`--unlock`, `--approve`, `--confirm`), plus
  `scripts/prompt-check.sh` and `tests/ssh.rs`'s real `--approve`: all pass. **Measured** (above,
  a busy box). Tests: 48 unit, 33 flows, 6 secrets, 2 daemon, 28 items, 20 setup, 24 ssh,
  1 e2e (161; the cage ones ignored, run by hand: all pass) — fmt, clippy `-D warnings`,
  `cargo ewe lint` clean; the root workspace's 319 tests pass. Next: the lead's calls in "Phase 4: the switch — checklist", then the switch when the
  owner says.
- 2026-12-14: **the switch, 0.6.0-beta** (`feat/libewe-switch`; the owner: "release everything
  that's missing, I will test it on my laptop"). `origin/main` (0.5.4-beta, the approve prompt
  fails closed) merged in first: the daemon keeps 0.5.4's `window_allowed` (exit 0 **and** the
  line `allow`) and the port's cleaned notification names. The last commit with the Tauri window
  (`e42ed22`: 0.5.4-beta's `app/` + the libewe window beside it + `mock-shots.sh`) is the tag
  **`tauri-final`**. `window/` is the window: package and binary
  `ewe-safe-app`, the main window's app id `ewe-safe` (bus `org.ewe.ewe_safe`, the state folder
  and a panic's journal tag `ewe-safe`), the prompts `ewe-safe-unlock`; libewe pinned at
  `ddb04cb` (one Wayland data device per app: `[patch.crates-io]` gains `clipboard_wayland` beside
  `iced_tiny_skia`, same rev). `app/` and `mock-shots.sh`, `mock-shot.py`,
  `vite.mock.config.mjs` removed; the icons in `packaging/icons/`. PKGBUILD: the window with
  `cargo build --release --locked --manifest-path window/Cargo.toml`, its tests in `check()`,
  depends `wayland libxkbcommon` (no `webkit2gtk-4.1 gtk3`), makedepends `rust cargo git`;
  release.yml without Node/WebKit/GTK; CI's `window` job (fmt, clippy `-D warnings`, tests, the
  token lint at the pinned rev). The VM pass (Before 3) did not run before this release: the
  owner tests on the laptop.
