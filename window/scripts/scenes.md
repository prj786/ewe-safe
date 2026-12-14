# Safe's window: the scenes (reference shots of 0.5.3)

Every screen and state of Safe's window 0.5.3-beta that `window/scripts/mock-shots.sh` (in the tag
`tauri-final`, with the Tauri window it shoots) shoots from the dev mock, in both themes: `<scene>-dark.png`, `<scene>-light.png`. The libewe window's
`--shot=<scene>` uses exactly these names and sets up the same state from the same data
(docs/SAFE-LIBEWE.md, "Shots (the recipe)": the data, the pinned clock 2026-12-13 10:30
Asia/Tbilisi, the fixed `generate` rule and one-time code, the host shown as `home-pc`).

Names: `<screen>` is the screen as it opens, `<screen>-<state>` a state, `<scene>-w<width>` the
same scene in a narrower window (900: the rail is icons; 760: the item column stacks its
labels; 640: one column; 480: the smallest). The compact prompts (`ewe-safe-app --unlock`,
`--confirm`, `--approve`, app id `ewe-safe-unlock`) are `prompt-*` at 560×200. A description in
quotes is the window's own English, verbatim. What each scene clicked, typed and changed in the
mock is in `mock-shots.sh` (its `scene`, `pre` and `expect` lines).

Generated: `window/scripts/mock-shots.sh --list` (272 scenes, 544 shots).

| scene | size | what it shows |
|---|---|---|
| `loading` | 1040×680 | Before the first status answer: "Opening ewe Safe…", the frame with the bare rail |
| `daemon-unavailable` | 1040×680 | ewe Safe's service doesn't answer: "ewe Safe isn’t running", Try again, Details (closed) |
| `daemon-unavailable-details` | 1040×680 | The same with Details open: the service's message and hint |
| `setup` | 1040×680 | Welcome: no safe yet, signed in to the ewe account — Create a new safe, Open a safe file… |
| `setup-known` | 1040×680 | Welcome on a computer restored from the account: "Open your safe from your ewe account" (Open), Create a new safe, Open a safe file… |
| `setup-known-local` | 1040×680 | Welcome when ewe.conf names a This-computer safe: the info alert "Your other computer keeps its safe on that computer only" |
| `setup-place` | 1040×680 | Step 1 Place: Your ewe account (Recommended, chosen), This computer only, three Coming soon, More places… |
| `setup-place-signedout` | 1040×680 | Place while not signed in: the account place disabled, This computer chosen, Open ewe Sync, Check again |
| `setup-place-more` | 1040×680 | Place with More places open (Dropbox, Google Drive, Coming soon), scrolled to its end |
| `setup-password` | 1040×680 | Step 2 Master password, empty: Create safe disabled, the no-reset warning |
| `setup-password-typed` | 1040×680 | Master password typed twice (dots): the Strength meter (Strong), the check in the second field, Create safe on |
| `setup-password-weak` | 1040×680 | A weak master password in the first field: the meter says Weak (danger) |
| `setup-password-suggested` | 1040×680 | Suggest a passphrase: five words in both fields, shown |
| `setup-password-busy` | 1040×680 | Create safe pressed, the daemon still working: "Creating…" |
| `setup-password-error` | 1040×680 | Create safe failed: the daemon's message under the form |
| `setup-kit` | 1040×680 | Step 3 Emergency Kit after Create safe: the paper (place, server, account, file, the blank line), Print…, I’ve kept it safe |
| `setup-kit-end` | 1040×680 | The Emergency Kit step scrolled to its end |
| `setup-open` | 1040×680 | Open the account's safe: "Open your safe", the place, the master password field |
| `setup-open-file` | 1040×680 | Open a safe file… picked a .kdbx: its full path under "Open your safe" |
| `setup-open-wrong` | 1040×680 | Open your safe with a wrong password: the error under the field |
| `setup-open-busy` | 1040×680 | Open safe pressed, the daemon still working: "Opening…" |
| `unlock` | 1040×680 | Locked: "ewe Safe is locked", the place, the master password field (focused), Unlock, the lock line; the rail's sections closed, "Locked" at its foot |
| `unlock-typed` | 1040×680 | A password typed (dots) |
| `unlock-shown` | 1040×680 | A password typed and shown (the eye) |
| `unlock-wrong` | 1040×680 | A wrong password: the field in error, "Wrong password. Check Caps Lock and try again." |
| `unlock-busy` | 1040×680 | Unlock pressed, the daemon still deriving the key: "Unlocking…" |
| `unlock-error` | 1040×680 | Unlock failed for another reason (the place can't be reached): the daemon's sentence |
| `unlock-login` | 1040×680 | Login unlock on: "Your login password", Use master password instead |
| `unlock-login-master` | 1040×680 | Login unlock on, switched to the master password: Use your login password instead |
| `unlock-too-many` | 1040×680 | Five wrong login passwords: back to the master password with the daemon's sentence |
| `unlock-key-changed` | 1040×680 | The master password was changed on another computer: the dialog asking for the new one (Later, Unlock) |
| `unlock-lock-line` | 1040×680 | The lock line with every lock setting on: "ewe Safe locks when the screen locks, before sleep, after 15 min without use." |
| `unlock-upgrade` | 1040×680 | An older file: "This file is KDBX 3.1. ewe Safe saves it as KDBX 4.1…" |
| `prompt-unlock` | 560×200 | --unlock: "Unlock ewe Safe", the place, the focused field (placeholder Master password), Unlock, "Esc closes this…" |
| `prompt-unlock-typed` | 560×200 | --unlock with a password typed (dots) |
| `prompt-unlock-wrong` | 560×200 | --unlock, a wrong password: the field in error and the line under it |
| `prompt-unlock-busy` | 560×200 | --unlock, Unlock pressed: "Unlocking…" |
| `prompt-unlock-error` | 560×200 | --unlock failed for another reason: the daemon's sentence |
| `prompt-unlock-login` | 560×200 | --unlock with login unlock on: "Type your login password.", Use master password instead |
| `prompt-unlock-key-changed` | 560×200 | --unlock after the master password changed elsewhere: "The master password was changed", "Type the new one…" |
| `prompt-unlock-offer` | 560×200 | --unlock on a computer that isn't set up while ewe.conf offers the account's safe: "Open your safe from your ewe account" |
| `prompt-unlock-no-safe` | 560×200 | --unlock with no safe on this computer: "There’s no safe on this computer yet", Close |
| `prompt-unlock-down` | 560×200 | --unlock while the service doesn't answer: "ewe Safe isn’t running", Close |
| `prompt-unlock-local` | 560×200 | --unlock of a This-computer safe: "This computer only · passwords.kdbx" |
| `prompt-confirm` | 560×200 | --confirm: the reason as the title ("Type your password to fill Visa •• 4242 on shop.com"), the field (placeholder "Your ewe Safe master password"), Confirm, "Esc cancels." |
| `prompt-confirm-login` | 560×200 | --confirm with login unlock on: placeholder "Your login password" |
| `prompt-confirm-typed` | 560×200 | --confirm with a password typed (dots) |
| `prompt-confirm-wrong` | 560×200 | --confirm, a wrong password: the field in error and the line under it |
| `prompt-confirm-busy` | 560×200 | --confirm, Confirm pressed: "Checking…" |
| `prompt-confirm-error` | 560×200 | --confirm while the safe is locked: the daemon's sentence ("Safe is locked.") |
| `prompt-confirm-generic` | 560×200 | --confirm without --reason: "Type your password to continue" |
| `prompt-approve` | 560×200 | --approve, ssh_confirm = once: "Allow SSH keys until this computer turns off?", the program's paths, "No answer is a Deny, in 60 s.", Deny (focused), Allow |
| `prompt-approve-app` | 560×200 | --approve per app: "Allow ssh (from git) to use GitHub key?" |
| `prompt-approve-host` | 560×200 | --approve naming the server (session-bind): "… to use GitHub key for github.com?" |
| `prompt-approve-not-system` | 560×200 | --approve for a program outside /usr and /opt: "Not a system app. Allow it only if you started it yourself." |
| `prompt-approve-forwarded` | 560×200 | --approve through a forwarded connection: the warning line |
| `prompt-approve-all` | 560×200 | --approve with every warning at once (a forwarded connection, not a system app, the server): what 0.5.3 does with too much text for 200 px |
| `main` | 1040×680 | All items: the full rail (kinds, Tags, Folders, Trash, Settings, "Up to date · 2 min ago", the version), the list (19), the first item (Azure DevOps, an SSH key) |
| `main-logins` | 1040×680 | Logins (9) |
| `main-notes` | 1040×680 | Notes (2) |
| `main-cards` | 1040×680 | Cards (3): Visa •• 4242, Work Amex, Old Mastercard (Expired) |
| `main-addresses` | 1040×680 | Addresses (2): Home, Work |
| `main-tag` | 1040×680 | The tag work |
| `main-folder` | 1040×680 | The folder From KeePass |
| `main-trash` | 1040×680 | Trash: Old forum, Old Wi-Fi, the note under the list, Restore on the item; New disabled |
| `main-search` | 1040×680 | Search "git": the matches best first, "N of 19 items", the clear button |
| `main-search-empty` | 1040×680 | A search that finds nothing: "Nothing matches “zzqx”", Clear the search |
| `main-search-empty-narrowed` | 1040×680 | Nothing found among Logins: "Only Logins were searched…", Search all items |
| `main-new-menu` | 1040×680 | New on All items: the menu (Login, Note, Card, Address, SSH key) |
| `main-empty` | 1040×680 | An empty safe: "Your safe is empty", Add a login, Import… |
| `main-empty-logins` | 1040×680 | No logins: "No logins yet", New login, Import… |
| `main-empty-cards` | 1040×680 | No cards: "No cards yet", New card |
| `main-trash-empty` | 1040×680 | Trash is empty, Show all items |
| `main-readonly` | 1040×680 | A read-only safe: the warning banner with the daemon's reasons, New and Edit disabled, "· read-only" |
| `main-sync-pending` | 1040×680 | The rail's foot: "Waiting to upload" (info) |
| `main-sync-offline` | 1040×680 | The rail's foot: "Offline" (warning) |
| `main-sync-error` | 1040×680 | The rail's foot: "Couldn’t sync" (warning) |
| `main-sync-local` | 1040×680 | The rail's foot for a This-computer safe: "On this computer only" |
| `main-sync-attention` | 1040×680 | The rail's foot: "Needs attention" (the place gave an older copy) |
| `main-ssh-keys-empty` | 1040×680 | SSH keys with none yet: the empty list and "Add an SSH key" in the item column |
| `item-login` | 1040×680 | A login (GitHub): username, password hidden, one-time code (284 957, 21 s), passkey, two websites, an app, tags, notes, the foot |
| `item-login-revealed` | 1040×680 | The password shown (the eye; it hides itself after 30 s) |
| `item-login-end` | 1040×680 | The login scrolled to its end (notes, "Changed 12 Sep · Up to date in your ewe account") |
| `item-login-plain` | 1040×680 | A plain login (Discord): username, password, website, app, tag |
| `item-login-empty` | 1040×680 | A login with nothing in it: "Nothing saved in this login yet.", Add details |
| `item-note` | 1040×680 | A note (Home Wi-Fi): its text in plain view, Copy, tags |
| `item-note-lines` | 1040×680 | A note of several lines (GitHub recovery codes) |
| `item-card` | 1040×680 | A card (Visa •• 4242): number •••• 4242, security code, PIN hidden, expiry 08/29, name on card, tags, notes |
| `item-card-revealed` | 1040×680 | The card number shown (grouped: 4242 4242 4242 4242) |
| `item-card-expired` | 1040×680 | An expired card (Old Mastercard): the Expired badge on the expiry |
| `item-address` | 1040×680 | An address (Home): every part to copy, the country by name |
| `item-ssh-key` | 1040×680 | An SSH key (GitHub key) in SSH keys: public key, fingerprint, type, "ewe Safe’s SSH agent is off…" (Open SSH), used by github.com, last used 2 min ago, Connect… |
| `item-ssh-key-agent` | 1040×680 | An SSH key with the agent on: "ssh and git can use it through ewe Safe." |
| `item-passkey-remove` | 1040×680 | Remove the passkey? — the danger dialog (Keep it, Remove passkey) |
| `item-menu` | 1040×680 | The item's ⋯ menu: Move to Trash |
| `item-trash` | 1040×680 | An item in Trash (Old forum): "· in Trash", Restore |
| `toast-copied` | 1040×680 | Copy the password: the toast "Copied the password. It clears in 30 s." with its timer bar (held) |
| `toast-error` | 1040×680 | A copy that failed: the toast with the daemon's sentence |
| `toast-trash` | 1040×680 | Move to Trash: the toast "Moved “Discord” to Trash." |
| `edit-new-login` | 1040×680 | New login: the generator open under the password (Characters, 20, digits and symbols) |
| `edit-new-login-end` | 1040×680 | New login scrolled to its end: websites, apps, tags, notes, Cancel / Save |
| `edit-new-login-error` | 1040×680 | Save with no title: "A title is needed." (scrolled to it) |
| `edit-login` | 1040×680 | Edit login (GitHub): the password loaded (dots), websites and apps as chips, tags |
| `edit-login-shown` | 1040×680 | Edit login with the password shown |
| `edit-login-end` | 1040×680 | Edit login scrolled to its end |
| `edit-login-picker` | 1040×680 | Pick a window…: the open windows' classes (Super+P fills into them) |
| `edit-new-note` | 1040×680 | New note |
| `edit-new-card` | 1040×680 | New card: number and code shown while typed, expiry MM/YY, name, PIN, brand from the number, the encryption note |
| `edit-new-card-typed` | 1040×680 | New card typed: the number in groups, the Visa badge, the check-digit warning ("… ewe Safe saves it anyway.") |
| `edit-new-card-error` | 1040×680 | Save with a half expiry: "The expiry is a month and a year: MM/YY." |
| `edit-card` | 1040×680 | Edit card (Visa •• 4242): number, code and PIN loaded hidden |
| `edit-card-end` | 1040×680 | Edit card scrolled to its end: brand, tags, notes, the encryption note, Cancel / Save |
| `edit-new-address` | 1040×680 | New address: every part, the country list |
| `edit-address` | 1040×680 | Edit address (Home): the parts loaded |
| `edit-address-end` | 1040×680 | Edit address scrolled to its end |
| `edit-saving` | 1040×680 | Save pressed, the daemon still saving: "Saving…" |
| `generator` | 1040×680 | The generator: Characters, length 20, digits and symbols on, "Very strong · about 120 bits", Use this password |
| `generator-words` | 1040×680 | Words: five words, "Good · about 65 bits" |
| `generator-no-symbols` | 1040×680 | Characters without symbols (about 116 bits) |
| `generator-short` | 1040×680 | Length 8: "Fair · about 48 bits" |
| `generator-edit` | 1040×680 | The generator open in Edit login |
| `ssh-key-new` | 1040×680 | SSH keys → New: "Add an SSH key", Make a new key (Ed25519, ECDSA P-256, RSA 3072) |
| `ssh-key-new-file` | 1040×680 | Add a key file: the private key path, Choose…, title optional |
| `ssh-key-new-file-chosen` | 1040×680 | Add a key file with a file chosen (~/.ssh/id_ed25519) |
| `ssh-key-new-passphrase` | 1040×680 | A key file with a passphrase: the daemon's sentence and the Passphrase field |
| `ssh-key-new-error` | 1040×680 | Make the key with no title: "A title is needed." |
| `ssh-key-new-busy` | 1040×680 | Make the key pressed: "Making…" |
| `ssh` | 1040×680 | SSH, the agent off: "Make ewe Safe your SSH agent" with Ask before a key is used (Once per start), Turn on; Connect's places below |
| `ssh-keys` | 1040×680 | SSH scrolled to Keys: three keys (type, fingerprint, last used, used by), Copy, Connect…, ⋯ |
| `ssh-hosts` | 1040×680 | SSH scrolled to Hosts: ewe.conf's hosts and two of your own (yours), their keys, Open, Check, ⋯ |
| `ssh-end` | 1040×680 | SSH scrolled to its end: Your ewe computers (online, offline, not paired), where this lives |
| `ssh-approval-first-use` | 1040×680 | The agent's card with Once per app chosen: its own sentence |
| `ssh-gate-old` | 1040×680 | The agent on but ssh still asks 1Password: "1Password still answers ssh for work and work-proxy", Move SSH to ewe Safe, Import from 1Password |
| `ssh-gate-1password` | 1040×680 | The gate on but not finished: "Finish moving SSH to ewe Safe", what is left, the agent's row (warning) |
| `ssh-gate-good` | 1040×680 | All good: the agent's row (success), Ask before a key is used, the note about your own lines (nas); Connect shows Connected |
| `ssh-gate-problem` | 1040×680 | The gate can't go on: the danger alert with the daemon's sentence (a symlinked ~/.ssh/ewe-safe) |
| `ssh-confirm-never` | 1040×680 | Ask before a key is used = Never: its warning sentence |
| `ssh-loading` | 1040×680 | SSH before the daemon answers: "Looking at your SSH setup…", "Loading the places…" |
| `ssh-empty` | 1040×680 | SSH with no keys, no hosts, no other computers (scrolled to its end): the three empty states |
| `ssh-remote-offline` | 1040×680 | Your ewe computers all offline (scrolled to its end) |
| `ssh-no-remote` | 1040×680 | Without ewe-remote: no "Your ewe computers" (scrolled to its end) |
| `ssh-signing` | 1040×680 | Git signs commits with the GitHub key: the Signs commits badge |
| `ssh-key-menu` | 1040×680 | A key's ⋯ menu: Sign Git commits with this key, Show the item |
| `ssh-host-menu` | 1040×680 | A host's ⋯ menu: Edit, Remove… |
| `ssh-gate-menu` | 1040×680 | The agent's ⋯ menu: Turn off ewe Safe’s SSH agent… |
| `ssh-turn-off` | 1040×680 | Turn off ewe Safe’s SSH agent? — the danger dialog |
| `ssh-host-remove` | 1040×680 | Remove github.com? — the danger dialog |
| `ssh-host-check-ok` | 1040×680 | Check on github.com: "Connected to GitHub as sam." |
| `ssh-host-check-fail` | 1040×680 | Check fails: "GitHub doesn't know this key yet…" |
| `ssh-host-check-changed` | 1040×680 | Check finds the server's key changed: the danger line |
| `ssh-host-check-unreachable` | 1040×680 | Check on work-proxy: "Safe couldn't reach proxy.example.com…" |
| `ssh-host-checking` | 1040×680 | Check running: "Checking github.com…" |
| `ssh-sign-email` | 1040×680 | Sign Git commits when git has no user.email: the "Your Git email" dialog |
| `ssh-sign-email-error` | 1040×680 | Your Git email left empty: "Type the email you use in Git." (a typed address without @ is stopped by WebKit's own email check first) |
| `ssh-host-add` | 1040×680 | Add a host: the sheet (name, address, user, port, key) |
| `ssh-host-add-error` | 1040×680 | Add a host saved empty: "Give the host a name. You type it after ssh." |
| `ssh-host-edit` | 1040×680 | Edit dev-vm: the name kept, its address, user and key (Work laptop) |
| `ssh-key-new-sheet` | 1040×680 | New key, the sheet from the SSH page |
| `ssh-key-file-sheet` | 1040×680 | Add a key file, the sheet from the SSH page |
| `ssh-takeover-checking` | 1040×680 | Move SSH to ewe Safe, the dry run still running: "ewe Safe is looking at your SSH setup…" |
| `ssh-takeover` | 1040×680 | The plan: what moves, a passphrase field for the key file that has one, the keys only 1Password has (Import from 1Password) |
| `ssh-takeover-old` | 1040×680 | The plan when ssh still asks 1Password: "Every ssh on this computer asks ewe Safe first." |
| `ssh-takeover-nothing` | 1040×680 | Nothing to move: "ewe Safe already answers ssh here.", Close |
| `ssh-takeover-moving` | 1040×680 | Move pressed: "Moving…" |
| `ssh-takeover-done` | 1040×680 | Moved: "ssh asks ewe Safe now", what happened, the keys still only in 1Password, the key files you can delete |
| `ssh-takeover-error` | 1040×680 | The dry run failed: the danger alert, Try again |
| `connect-pick` | 1040×680 | Connect: pick a place (Git, Cloud, Server) |
| `connect-pick-key` | 1040×680 | Connect… from an SSH key: "Where do you want to use GitHub key?" |
| `connect-github` | 1040×680 | Connect to GitHub, step 1 Key: A new key (recommended, named GitHub), A key you have |
| `connect-github-mine` | 1040×680 | Step 1 with A key you have: the key list (GitHub key) |
| `connect-github-conflict` | 1040×680 | A new key for github.com, which uses another key: the warning with a second name (github-2), Use this name, Use this key instead |
| `connect-github-step2` | 1040×680 | Step 2 Add it to GitHub: the public key with Copy, the steps, Open GitHub, Also sign my Git commits |
| `connect-github-copied` | 1040×680 | Step 2 after Copy: "Copied" |
| `connect-github-sign-email` | 1040×680 | Step 2, sign commits when git has no user.email: Your Git email under the box |
| `connect-github-step3` | 1040×680 | Step 3 Check: "ewe Safe connects to github.com the way ssh does…", Check |
| `connect-github-checked` | 1040×680 | Step 3 checked: "Connected to GitHub as sam.", the git address to use |
| `connect-github-check-fail` | 1040×680 | Step 3, the check failed: the warning, "Did you add the key…", What ssh said (open) |
| `connect-azure` | 1040×680 | Connect to Azure DevOps: an RSA key only, the Organization field |
| `connect-gitea-error` | 1040×680 | Connect to Gitea or Forgejo without its server: "Server: this is needed." |
| `connect-server` | 1040×680 | Connect to a server, step 2: address, user, port, Open a terminal |
| `connect-server-error` | 1040×680 | Open a terminal with no address: "Type the server’s address and your user name on it." |
| `connect-server-terminal` | 1040×680 | The terminal opened: the key shown, "A terminal opened. Type your password for the server there…" |
| `connect-cloud` | 1040×680 | Connect to AWS EC2, step 2: the key, the steps, Open AWS EC2, When your VM is ready (address, user, name) |
| `connect-cloud-saved` | 1040×680 | The VM's address saved: "Saved. Use it with: ssh 20.61.14.9" |
| `connect-cloud-check-later` | 1040×680 | Step 3 with no address yet: "Add your VM’s address first (step 2)…" |
| `connect-busy` | 1040×680 | Continue pressed, the key being made: "Making the key…" |
| `import` | 1040×680 | Import: From (1Password export file chosen), No file chosen, the passkeys line, the folder, Skip logins…, Check first (disabled) |
| `import-file` | 1040×680 | A .1pux file chosen (its name and full path) |
| `import-op` | 1040×680 | Straight from the 1Password app: the Vault field instead of a file |
| `import-csv` | 1040×680 | 1Password CSV: "A .csv file from 1Password" |
| `import-checking` | 1040×680 | Check first pressed, the dry run still running: "Checking…" |
| `import-report` | 1040×680 | The dry run's report: What will come in (142 logins, 9 notes, 18 codes, 3 attachments, 4 duplicates kept, 2 skipped), the skipped items, Back, Import 151 items |
| `import-report-end` | 1040×680 | The report scrolled to its end |
| `import-report-skip` | 1040×680 | The report with Skip logins ewe Safe already has: "Duplicates, skipped" |
| `import-importing` | 1040×680 | Import pressed: "Importing…" |
| `import-done` | 1040×680 | Imported: "Imported 151 items", Delete the export file now (its path), "Super+P still uses 1Password" with Use ewe Safe for Super+P, Show my items |
| `import-done-superp` | 1040×680 | After Use ewe Safe for Super+P: "Super+P now fills from ewe Safe" |
| `import-done-op` | 1040×680 | Imported straight from the 1Password app (no file to delete) |
| `import-error` | 1040×680 | A file Safe can't read: "ewe Safe can’t read that file: …" (danger) |
| `import-error-op` | 1040×680 | The 1Password app didn't answer: op's own words |
| `import-old` | 1040×680 | A daemon without the import verb: "This version of ewe Safe’s service can’t import yet…" |
| `import-op-busy` | 1040×680 | Checking straight from 1Password: "If 1Password asks, approve ewe Safe there…" |
| `settings` | 1040×680 | Settings at the top: Place (Your ewe account, Up to date), Security (lock switches, Lock after, Clear copied passwords after, login unlock, Master password, Emergency Kit) |
| `settings-cards` | 1040×680 | Settings scrolled to Cards and addresses |
| `settings-keyring` | 1040×680 | Settings scrolled to Keyring: Kept by GNOME Keyring (Opens at sign-in), the app secrets (names and dates) |
| `settings-end` | 1040×680 | Settings scrolled to its end: Import and export, About |
| `settings-login-on` | 1040×680 | Login unlock on: the switch on and "Unlock ewe Safe when I sign in" under it |
| `settings-sync-pending` | 1040×680 | Place: Waiting to upload |
| `settings-sync-offline` | 1040×680 | Place: Offline ("cloud.example.org can’t be reached…") |
| `settings-sync-error` | 1040×680 | Place: Couldn’t sync, Open ewe Sync |
| `settings-sync-local` | 1040×680 | Place: This computer only, "Nothing is uploaded. Back up the file yourself." |
| `settings-sync-rollback` | 1040×680 | Place: Needs attention (the server gave an older copy) |
| `settings-sync-single-writer` | 1040×680 | Place: Needs attention (a server that can't stop two saves at once) |
| `settings-keyring-broken` | 1040×680 | Keyring asking at every start: the warning with Fix the keyring password prompt, Asks at start |
| `settings-keyring-locked` | 1040×680 | A locked second keyring: its row ("Locked · 2 passwords") |
| `settings-keyring-none` | 1040×680 | No keyring runs: "No keyring runs now", "It starts when an app needs it." |
| `settings-keyring-safe` | 1040×680 | ewe Safe keeps the apps' passwords: "Kept by ewe Safe" |
| `settings-keyring-fixing` | 1040×680 | Fix the keyring pressed: "Fixing…" |
| `settings-keyring-fixed` | 1040×680 | The keyring fixed: the toast "Fixed. 2 passwords moved into your login keyring…" |
| `settings-password` | 1040×680 | Change the master password: the dialog, empty |
| `settings-password-typed` | 1040×680 | Change the master password typed twice: the Strength meter |
| `settings-password-mismatch` | 1040×680 | Two different passwords: "The two passwords are not the same." |
| `settings-password-busy` | 1040×680 | Change password pressed: "Changing…" |
| `settings-login-dialog` | 1040×680 | Unlock with my login password: the one-time dialog (Your login password, Turn on) |
| `settings-login-dialog-error` | 1040×680 | The login password was wrong: the error in the dialog |
| `settings-convert` | 1040×680 | Cards from an earlier import → Check…: "Turn 2 notes into cards and addresses?", what stays a note |
| `settings-convert-none` | 1040×680 | Check… finding nothing: "Nothing to turn into cards" |
| `settings-kit` | 1040×680 | Emergency Kit → Print…: the kit in a dialog (Close, Print…) |
| `settings-readonly` | 1040×680 | Settings of a read-only safe: Change… and Import… disabled |
| `main-w900` | 900×680 | `main` in a 900×680 window |
| `item-login-w900` | 900×680 | `item-login` in a 900×680 window |
| `unlock-w900` | 900×680 | `unlock` in a 900×680 window |
| `setup-w900` | 900×680 | `setup` in a 900×680 window |
| `setup-place-w900` | 900×680 | `setup-place` in a 900×680 window |
| `settings-w900` | 900×680 | `settings` in a 900×680 window |
| `ssh-w900` | 900×680 | `ssh` in a 900×680 window |
| `import-w900` | 900×680 | `import` in a 900×680 window |
| `edit-login-w900` | 900×680 | `edit-login` in a 900×680 window |
| `main-w760` | 760×680 | `main` in a 760×680 window |
| `item-login-w760` | 760×680 | `item-login` in a 760×680 window |
| `item-card-w760` | 760×680 | `item-card` in a 760×680 window |
| `item-ssh-key-w760` | 760×680 | `item-ssh-key` in a 760×680 window |
| `item-address-w760` | 760×680 | `item-address` in a 760×680 window |
| `edit-new-card-w760` | 760×680 | `edit-new-card` in a 760×680 window |
| `main-w640` | 640×680 | `main` in a 640×680 window |
| `main-search-w640` | 640×680 | `main-search` in a 640×680 window |
| `item-login-w640` | 640×680 | `item-login` in a 640×680 window |
| `item-card-w640` | 640×680 | `item-card` in a 640×680 window |
| `edit-login-w640` | 640×680 | `edit-login` in a 640×680 window |
| `edit-new-card-w640` | 640×680 | `edit-new-card` in a 640×680 window |
| `settings-w640` | 640×680 | `settings` in a 640×680 window |
| `ssh-w640` | 640×680 | `ssh` in a 640×680 window |
| `import-w640` | 640×680 | `import` in a 640×680 window |
| `unlock-w640` | 640×680 | `unlock` in a 640×680 window |
| `setup-w640` | 640×680 | `setup` in a 640×680 window |
| `setup-place-w640` | 640×680 | `setup-place` in a 640×680 window |
| `setup-password-typed-w640` | 640×680 | `setup-password-typed` in a 640×680 window |
| `connect-github-step2-w640` | 640×680 | `connect-github-step2` in a 640×680 window |
| `ssh-takeover-w640` | 640×680 | `ssh-takeover` in a 640×680 window |
| `main-new-menu-w640` | 640×680 | `main-new-menu` in a 640×680 window |
| `main-w480` | 480×680 | `main` in a 480×680 window |
| `item-login-w480` | 480×680 | `item-login` in a 480×680 window |
| `item-address-w480` | 480×680 | `item-address` in a 480×680 window |
| `edit-new-address-w480` | 480×680 | `edit-new-address` in a 480×680 window |
| `settings-w480` | 480×680 | `settings` in a 480×680 window |
| `settings-password-w480` | 480×680 | `settings-password` in a 480×680 window |
| `ssh-w480` | 480×680 | `ssh` in a 480×680 window |
| `ssh-host-add-w480` | 480×680 | `ssh-host-add` in a 480×680 window |
| `unlock-w480` | 480×680 | `unlock` in a 480×680 window |
| `setup-password-typed-w480` | 480×680 | `setup-password-typed` in a 480×680 window |
| `connect-pick-w480` | 480×680 | `connect-pick` in a 480×680 window |
| `import-report-w480` | 480×680 | `import-report` in a 480×680 window |
