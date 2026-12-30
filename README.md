# Safe

ewe's own password manager. It's much simpler than 1Password: one safe, one
master password, logins and notes, and a search box. The safe is one
encrypted file in the standard KeePass format (KDBX 4), so KeePassXC opens it
on any computer and KeePassDX, Strongbox or KeePassium on a phone. It lives
where you choose: this computer, your own Nextcloud (the ewe account), any
WebDAV server, a synced folder, or, if you want, Dropbox or Google Drive.
`Super+P` fills a login into any window.

**Status: phase 1 — usable from a terminal and `Super+P`, not packaged or
released yet; no Safe window yet.** The design is in [PLAN.md](PLAN.md)
(RFC-008). Phase 0's go/no-go spike is [docs/SPIKE-0.md](docs/SPIKE-0.md):
GO, with five conditions. This version opens two places: **This computer**
and **your ewe account's Nextcloud**.

## What exists

| crate | what |
|---|---|
| `crates/core` (`safe_core`) | the safe itself, with no network: open, edit and write a KDBX file (history-tracked edits, folders, recycle bin, recorded deletions); the write guard that keeps files keepass-rs can't write back read-only; verify-by-reread; Safe's own merge; search and the fill picker's ranking; the password and passphrase generator (EFF long list); one-time codes; SSH keys as KeeAgent entries and signing with them; atomic writes; Argon2id calibration |
| `crates/store` (`safe_store`) | the places — This computer and WebDAV (Nextcloud through `ewe-cloud`) — and the sync engine: cache, backups, save → stale → merge → retry, offline pending, rollback warning ([docs/PLACES.md](docs/PLACES.md)) |
| `crates/daemon` (`ewe-safed`) | holds the unlocked safe: the socket (systemd activation or its own, `0600`, `SO_PEERCRED`), the verbs, locking with the screen, before sleep and when unused, the clipboard, the periodic exchange; the SSH agent on its own socket |
| `crates/cli` (`ewe-safe`) | the verbs as JSON ([docs/PROTOCOL.md](docs/PROTOCOL.md)); secrets from a terminal or stdin, never argv |
| `crates/client` (`safe_client`) | the one client of the protocol: request/reply on the socket (`SO_PEERCRED` checked), the event stream, secrets wiped from a request once it's sent; used by the CLI and the window |
| `window/` | the Safe window, `ewe-safe-app` (native on libewe, ewe's toolkit, since 0.6.0-beta; the Tauri + Svelte window it replaced is the tag `tauri-final`): the main window and the compact prompts (`--unlock`, `--confirm`, `--approve`). Its own Cargo project with its own lock, outside this workspace, so `cargo test` here never needs a UI toolkit ([docs/SAFE-LIBEWE.md](docs/SAFE-LIBEWE.md)) |
| `crates/secrets` (`safe_secrets`) | the keyring (docs/KEYRING.md): `keyring repair` for the prompt at every start, the carrier (this computer's key in the `login` keyring), and the Secret Service server for Safe as the keyring (built, waits for the login module) |
| `crates/testkit` | test support only: a mock WebDAV server and a switchable proxy |
| `packaging/` | `ewe-safe.socket` (the main socket and the SSH agent's) + `ewe-safe.service` (user units) |

## Use it (until it's packaged)

    cargo build --release
    install -Dm755 target/release/ewe-safe target/release/ewe-safed -t ~/.local/bin
    sed 's#/usr/bin/#%h/.local/bin/#' packaging/ewe-safe.service > ~/.config/systemd/user/ewe-safe.service
    cp packaging/ewe-safe.socket ~/.config/systemd/user/
    systemctl --user daemon-reload && systemctl --user enable --now ewe-safe.socket

    ewe-safe init --place nextcloud      # or --place local; asks for the master password twice
    ewe-safe add --title GitHub --username sam --url https://github.com --generate
    ewe-safe match --class firefox --title "GitHub"
    ewe-safe reveal <id> --field password

The Passwords plugin (`ewe.passwords` 1.2.0, provider `ewe`) fills from it
with `Super+P`; a locked safe opens a small unlock prompt.

**Passkeys:** the ewe browser makes and uses passkeys in Safe over the
socket (`passkey-create`, `passkey-get`; ES256 and EdDSA). They are kept in
KeePassXC's own fields, so KeePassXC, KeePassDX and Strongbox use them too
(docs/FORMAT.md). `ewe-safe passkey list [--rp github.com]` lists them;
`ewe-safe edit <id> --remove-passkey` removes one.

**SSH keys** (TRIO.md S2, docs/GATE.md): Safe keeps them the way KeePassXC
does and is the SSH gate for `ssh` and `git`. It asks one time after you turn
on the computer, never from an SSH session on it, and not at all when you typed
your password:

    ewe-safe ssh enable                        # Safe answers every ssh (two lines on top of ~/.ssh/config)
    ewe-safe ssh takeover --dry-run            # what "Move SSH to Safe" would do; without --dry-run, it does it
    ewe-safe ssh connect github                # a new key, the host, the key copied, GitHub's page open
    ewe-safe ssh test github                   # "Connected to GitHub as sam."
    ewe-safe ssh sign-commits <id>             # Git signs commits with that key
    ewe-safe ssh add ~/.ssh/id_ed25519         # an existing key (asks its passphrase)
    ewe-safe ssh hosts                         # your hosts, and the key each one uses
    ssh-add -L                                 # the keys, through Safe

`enable` puts two lines on top of `~/.ssh/config` (an `Include` of
`~/.ssh/ewe-safe/config`), so Safe's agent wins even where a host names
another one (`IdentityAgent ~/.1password/agent.sock`); `disable` takes them
away again, and nothing else in the file changes. Every computer of the
account follows (`[safe] ssh_agent`). The question names the program by its
full path and marks one outside `/usr` and `/opt`, and names the server
when Safe knows it. It cuts down on surprises, nothing more: the master
password is what protects the keys, since any program running as you can
use the agent while Safe is unlocked (docs/PROTOCOL.md, "The SSH agent").

**Unlock with your login password** (docs/SYSTEM.md §2): turn it on and the
login password opens Safe on this computer, instead of the master password.

    ewe-safe login enable        # asks your login password (checked with unix_chkpwd), and the master password if Safe is locked
    ewe-safe login status        # enabled, and whether the session key is open
    ewe-safe unlock --login      # opens Safe with the login password
    ewe-safe login disable       # back to the master password only

With it on, Safe on this computer is as strong as your login password; the
copy in your ewe account still needs the master password. `confirm` is the
fresh check a card fill asks for (`ewe-safe confirm`, or `--login`). This
release has no PAM module (the greeter handoff waits for a review); the
unlock key rides in gnome-keyring's `login` keyring, which already opens at
login, so Safe opens at login too (`[safe] unlock_at_login`).

**The keyring** (docs/KEYRING.md): when apps' passwords live in a second
keyring with its own password, the keyring asks at every start. Safe fixes
that in gnome-keyring, and keeps the old keyring as a backup:

    ewe-safe keyring status            # needs_repair: true?
    ewe-safe keyring repair --dry-run
    ewe-safe keyring repair            # everything into `login`; `default` → `login`
    ewe-safe keyring list              # app secrets: names and dates only

## Use Safe from scripts

No 1Password CLI needed. A **reference** names one value:
`safe://<folder>/<title>/<field>` (`safe://GitHub/password` finds the title
in any folder; `safe://<item-id>/<field>` always works). A `/` in a title is
`%2F`. Two items with the same name are an error (`ambiguous`), never a
guess. Details: [docs/PROTOCOL.md](docs/PROTOCOL.md#references-safe).

| you want | Safe | 1Password |
|---|---|---|
| one value | `ewe-safe read "safe://Personal/GitHub/password"` | `op read "op://Personal/GitHub/password"` |
| secrets in a command's environment | `ewe-safe run --env-file .env -- npm start` | `op run --env-file .env -- npm start` |
| a config file from a template | `ewe-safe inject -i config.tpl -o config.ini` | `op inject -i config.tpl -o config.ini` |
| git over https | `git config --global credential.helper '!ewe-safe git-credential'` | 1Password's git helper / SSH agent |

    # .env — values that are references are resolved for the command only
    GITHUB_TOKEN=safe://Personal/GitHub/token
    DATABASE_URL="postgres://app:{{ safe://Work/DB/password }}@db/app"

    # config.tpl — {{ safe://… }} is replaced; the output file is 0600
    password = {{ safe://Work/Mail/password }}

`run` doesn't hide secrets in the command's output (1Password masks them):
don't print them. A locked safe opens the unlock prompt. The git helper
answers only for a login whose website has git's exact host, and asks before
it saves or changes a login; it never deletes one.

## Develop

    cargo test                      # everything, including the binaries end to end
    tests/corpus/fetch.sh           # other apps' KDBX test files, pinned (needs pykeepass)
    tests/fidelity/run.sh           # the fidelity gate: nothing another app wrote is lost
    cargo run --release -p safe-core --example merge-spike
    cargo run --release -p safe-core --example kdf-timing

The window (`window/`, on libewe; its own Cargo project):

    cd window
    cargo test                      # flows on stand-ins, and against a sandboxed ewe-safed
    cargo run --release             # the window against the running ewe-safed
    cargo run --release -- --shot=locked   # one scene on the demo's fake data
    scripts/shots.sh target/release/ewe-safe-app <folder>   # every scene in a headless cage

Always `--release` for anything real: its profile is `panic = "abort"`, so a
panic never unwinds past a prompt's answer. The window honours
`EWE_SAFE_SOCKET` too, so it can talk to a sandboxed daemon.

The end-to-end tests run the real `ewe-safe` and `ewe-safed` in sandboxes
(their own XDG directories, a fake `ewe-conf`, `ewe-cloud` and clipboard, a
mock WebDAV server); the logind test uses a private D-Bus with a stand-in
logind. Nothing touches the live keyring, ewe.conf or account. The daemon's
test switches: `EWE_SAFE_KDF_ITERATIONS` (cheap keys),
`EWE_SAFE_INSECURE_LOOPBACK=1` (plain http to 127.0.0.1),
`EWE_SAFE_NO_LOGIND`, `EWE_SAFE_LOGIND_BUS`, `EWE_SAFE_IDLE_SECONDS`,
`EWE_SAFE_SYNC_SECONDS`, `EWE_SAFE_APPROVE_CMD` (the SSH agent's
question; exit 0 = Allow), `EWE_SAFE_PROMPT_SECONDS` (how long the agent's
prompts wait); the CLI's: `EWE_SAFE_ASK_CMD` (the unlock prompt), `EWE_SAFE_SOCKET`
(another socket than `$XDG_RUNTIME_DIR/ewe-safe.sock`),
`EWE_SAFE_CONFIRM_CMD` (the git helper's "save this login?" question).
The passkey tests also run OpenSSL when it is installed, and KeePassXC's
CLI when `SAFE_KEEPASSXC_CLI` names it (or `keepassxc-cli` is on the PATH).

Never enable quick-xml's `overlapped-lists` feature anywhere in the tree: it
corrupts every password keepass-rs reads (SPIKE-0, F2). CI checks for it.

MIT licensed. The EFF wordlist is CC BY 3.0 US; see [NOTICE](NOTICE).
The app icon (`packaging/ewe-safe.svg`) is from Papirus (GPL-3.0).
