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

## The contract inventory

(phase 0.)

## Shots (the recipe)

(phase 0/1.)

## Measured

## Known differences from 0.5.3

## Gotchas

## Status

- 2026-12-13: plan written; worktree `.wt/safe-libewe` (`feat/safe-libewe` from `v0.5.3-beta`
  = main `7027038`); phase 0 (ref) and phase 1 (foundation) started.
