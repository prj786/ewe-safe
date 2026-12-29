# The safe file, as Safe reads, writes and merges it

The reference the daemon is built against. The decisions are in PLAN.md
§5 and §7; the evidence is in [SPIKE-0.md](SPIKE-0.md). Code:
`crates/core` (`safe_core`).

## The file

- **KDBX 4.1** is what Safe writes. keepass-rs writes nothing else: a 4.0
  file is saved as 4.1 with the same crypto, and a 3.1 file is upgraded
  (Argon2id, ChaCha20 inner stream; the outer cipher stays). The user is
  told before the first write (C5, `Safe::upgrade_from`).
- **A new safe:** AES-256, ChaCha20 inner stream, gzip, Argon2id at 64 MiB
  and 2 lanes, with as many iterations as take about a second on the
  machine that makes it, capped at 40 (`kdf`).
- **Every write is verified:** the bytes are read back with the same key
  and their content compared with memory (`digest`) before anything is
  handed out. Memory then takes the file's own reading.
- **The write guard (C1):** a file holding anything keepass-rs would drop
  on save (another app's extension) opens **read-only**, with the reason
  (`guard`).

## Items

| Safe | KDBX |
|---|---|
| title, username, password, notes | `Title`, `UserName`, `Password` (protected), `Notes` |
| websites | `URL`, then `KP2A_URL_1…n` |
| one-time code | `otp`: an `otpauth://` URI, protected; codes computed by Safe (F7) |
| apps (the `Super+P` pins) | tags `app:<window-class>` |
| kind Note | custom data `ewe.kind = note`; its notes are protected |
| kind SSH key | a KeeAgent entry, below; custom data `ewe.kind = ssh-key`, its notes protected |
| "Sign in with" | the plain custom field `Sign in with`, the provider's name (`Google`); a protected field of that name is somebody's secret and is never read or removed |
| passkey | KeePassXC's `KPEX_PASSKEY_*` fields and the tag `Passkey` (below) |
| kind Card, kind Address | custom data `ewe.kind = card` / `address`; plain fields (below, "Cards and addresses") |

Everything else in an entry (custom fields, attachments, icons, colours,
auto-type) is left as it was.

**The file itself:** Meta custom data `ewe.saved-by` names the machine that
wrote the copy (set before every save by the sync engine, read for
ewe-sync's "last saved by"; the merge keeps the newer stamp). Read it with
`Safe::saved_by`, which survives F6. `Safe::newest_change` (items and
folders changed or moved, recorded deletions) is what the rollback check
compares (docs/PLACES.md).

## Passkeys

A passkey is stored exactly as **KeePassXC** stores it (checked in its
source, `develop` at `52e2743b3a77`, 2026-10-14: `BrowserService::
addPasskeyToEntry`, `BrowserPasskeys`, `PasskeyUtils`, `EntryAttributes`).
**KeePassDX** (`PasskeyEntryFields.kt`) and Strongbox read the same fields,
so a passkey made in Safe works in them, and theirs work in Safe.

| field | value | protected |
|---|---|---|
| `KPEX_PASSKEY_USERNAME` | the site's `user.name` | no |
| `KPEX_PASSKEY_CREDENTIAL_ID` | credential id, base64url, no padding (32 random bytes) | **yes** |
| `KPEX_PASSKEY_PRIVATE_KEY_PEM` | the private key, PKCS#8 PEM | **yes** |
| `KPEX_PASSKEY_RELYING_PARTY` | the RP ID (`github.com`) | no |
| `KPEX_PASSKEY_USER_HANDLE` | the site's `user.id`, base64url, no padding | **yes** |
| `KPEX_PASSKEY_FLAG_BE`, `KPEX_PASSKEY_FLAG_BS` | `1` (backup eligible, backed up) | no |
| tag `Passkey` | on the entry | — |

- **The credential id is protected.** KeePassXC and KeePassDX both write it
  that way (TRIO.md's first table said "no"; the apps win).
- **Reading,** Safe does what KeePassXC does: Strongbox's
  `KPEX_PASSKEY_GENERATED_USER_ID` and `KPXC_PASSKEY_USERNAME` win when
  present; a flag reads `1` or `true` as set, and a missing flag as set.
  Ids are compared as base64url, so padded or standard base64 from another
  app still matches. A PEM without line breaks still reads (KeePassXC's
  own tests store keys that way). KeePassDX needs all five fields: Safe
  always writes all five.
- **Keys:** ES256 is a P-256 key in PKCS#8 v0 with the public point inside
  (`MIGHAgEAMBMG…`), EdDSA an Ed25519 seed in PKCS#8 v1 (48 bytes): the
  shapes Botan (KeePassXC's library) and OpenSSL write. No RS256: Safe makes
  none, and signing with one another app made answers `unsupported`.
- **One passkey per entry.** Putting one on an entry that has one replaces
  it; the old one goes with every `KPEX_PASSKEY_*` field and Strongbox's
  names. **Removing** takes every `KPEX_PASSKEY_*` field (KeePassXC's
  rule), `KPXC_PASSKEY_USERNAME` and the tag. Both are tracked edits: the
  item's history keeps the old version.
- **A new login for a passkey** (the browser named none): title = the RP's
  name, else the RP ID; username = `user.name`; URL = the page's origin,
  else `https://<rp_id>`. KeePassXC's own new entries are titled "<name>
  (Passkey)" in a group "KeePassXC-Browser Passkeys" with icon 13; Safe
  keeps its own items plain and top-level. On an existing login with an
  empty username, the username becomes `user.name`, as KeePassDX does.
- **What Safe answers** is what KeePassXC answers, byte for byte, apart from
  the AAGUID (Safe's is `452b824e-42d3-4324-bc6c-581888ca2851`): checked
  once against KeePassXC's own test vectors (its two ECDSA signatures, the
  authenticator data, the SPKI and the whole attestation object). ECDSA
  signatures are deterministic (RFC 6979) and DER, as Botan makes them.
  Sign count 0; BE and BS set.
- **Merge** (rule 3a below): a passkey survives another machine's or a
  phone's rewrite (the fields, their protection, the tag), and also two
  machines changing **the same login** before they sync: one adds a passkey
  at sign-in, the other changes the password. The passkey stays current
  whichever was newer; the password follows rule 3 (the newer version's
  stays, the other is in history). Both sides adding **different**
  passkeys to one login: the newer version's passkey stays, the other is in
  the item's history (the site has both; remove the lost one there).
- **Tested:** `crates/core/src/passkey.rs` (keys, CBOR with a separate
  reader, flags, the fields), `crates/core/tests/passkey.rs` (a file
  KeePassXC 2.7.12 wrote, `tests/passkeys/`, password `fixture`: Safe signs
  with its ES256 and EdDSA passkeys; OpenSSL reads Safe's keys and checks
  its signatures; merges; with `SAFE_KEEPASSXC_CLI` or `keepassxc-cli` on
  the PATH, KeePassXC shows a Safe passkey field by field and its rewrite
  keeps it), `crates/cli/tests/passkeys.rs` (the daemon over the socket).

## Cards and addresses

Two more kinds of item in the same file (docs/SYSTEM.md §4, D4): the copy in
the place is the encrypted KDBX like everything else, so Nextcloud only ever
holds a locked file. Every KeePass app shows the fields as plain custom
fields. Code: `safe_core::card`.

| Safe | KDBX field | protected |
|---|---|---|
| kind | custom data `ewe.kind = card` / `address` | — |
| card: name of the card | `Title` (default "Visa •• 4242", from the brand and the last four digits) | no |
| cardholder | `Cardholder` | no |
| number | `Number` (digits only) | **yes** |
| expiry | `Expiry` (`MM/YYYY`) | no |
| security code | `Security code` | **yes** |
| PIN | `PIN` | **yes** |
| brand | `Brand`: `visa` `mastercard` `amex` `discover` `jcb` `unionpay` `diners` `maestro` `mir` `other` | no |
| address: name of it | `Title` (default "Home") | no |
| the address | `Full name`, `Organization`, `Address line 1`, `Address line 2`, `City`, `Region`, `Postal code`, `Country`, `Phone`, `Email` | no |
| both | `Notes` (protected, as for notes) | **yes** |

- **Empty values leave no field:** a card without a PIN has no `PIN` field,
  so other apps show no empty rows. `UserName`, `Password` and `URL` are
  there and empty, as on a Note.
- **The number** is kept as digits (`4242 4242-4242` is typed, `424242424242`
  stored). Letters are refused; the Luhn check and a length outside 12–19
  only **warn** (`warning` in the reply), Safe keeps the number.
- **The brand** is the one given, else the number's (the networks'
  published ranges: Visa 4, Mastercard 51–55 and 2221–2720, Amex 34/37,
  Discover 6011/644–649/65/622126–622925, JCB 3528–3589, UnionPay 62/81,
  Diners 300–305/3095/36/38/39, Maestro 50/56–58/67/6304/6390, Mir
  2200–2204), else `other`. A new number sent without a brand takes its
  own brand again. Names other apps write are read too ("MC", "American
  Express", "Diners Club", "Carte Blanche").
- **The expiry** is stored `MM/YYYY`; `MM/YY`, `M/YY`, `MMYY`, `MM-YYYY` and
  1Password's `YYYY-MM` are read. A value another app wrote in another form
  is shown as it is.
- **The country** is an upper-case ISO 3166-1 alpha-2 code when it is two
  letters ("ge" → "GE"), else kept as typed.
- **What a list shows** (the summary's `card` object): the brand, the last
  four digits (none when the number has fewer than ten: four digits of a
  short one would say too much), the expiry, the holder, and whether a
  number, a code and a PIN are there. Never the number, the code or the PIN.
- **Merge:** a card is an entry like any other: rule 3 (below) decides the
  whole version, and the other machine's version joins the history.
  Tested: a card edited on two machines (a new code here, a new number
  there), both merge directions (`crates/core/tests/cards.rs`).
- **`convert --from-1password`** finds a Note an earlier import made from
  1Password's Credit Card or Identity: its text starts with the category
  line the importer wrote (`Credit card`, `Identity`); a card also needs
  exactly one protected field holding 12–19 digits. In one tracked edit it
  sets the kind and the fields above: the number, the code and the PIN
  **move** from their protected custom fields (`number`, `verification
  number`, `…: PIN`); the holder, the expiry, the type, an identity's name,
  company, address, phone and e-mail come from the note's `label: value`
  lines (1Password's English labels), and those lines leave the text; the
  rest of the text and every other field stay. The id, the title, tags and
  folder stay; the note as it was goes to the history. An identity's
  address was one `street / city, state zip / country` field: it is split
  back as well as it can be (the country is a last line of two letters,
  the postal code the last words with a digit) — the history keeps the
  original.

## SSH keys

An SSH key is stored the way **KeeAgent** (KeePass 2) and **KeePassXC**
store one, so KeePassXC's SSH agent support uses the same entries. Read
from KeePassXC's `src/sshagent/` (`KeeAgentSettings.cpp`,
`OpenSSHKey.cpp`, `SSHAgent.cpp`) and `src/gui/entry/EditEntryWidget.cpp`
at `52e2743b3a77`. Code: `safe_core::ssh`.

| what | where |
|---|---|
| the private key | an **attachment**, OpenSSH format, named as ssh-keygen names the file: `id_ed25519`, `id_ecdsa`, `id_rsa` (`id_ed25519.1`, `.2`, … when the entry already has that name — KeePassXC's own rule) |
| the settings | the attachment **`KeeAgent.settings`** (XML, below) naming the key's attachment |
| the key's passphrase | the entry's **password** (KeePassXC opens the key with it) |
| the public key, the fingerprint | unprotected custom fields **`public_key`** (the OpenSSH line, with the key's comment) and **`fingerprint`** (`SHA256:…`), so a list never opens the key |
| the kind | custom data `ewe.kind = ssh-key` (other apps ignore it) |

**`KeeAgent.settings`** as Safe writes it, byte for byte what KeePassXC's
`toXml()` writes (UTF-8, indent 2, `<Name/>` when empty, a newline at the
end; `tests/ssh/KeeAgent.settings`):

```xml
<?xml version="1.0" encoding="UTF-8"?>
<EntrySettings xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <AllowUseOfSshKey>true</AllowUseOfSshKey>
  <AddAtDatabaseOpen>true</AddAtDatabaseOpen>
  <RemoveAtDatabaseClose>true</RemoveAtDatabaseClose>
  <UseConfirmConstraintWhenAdding>false</UseConfirmConstraintWhenAdding>
  <UseLifetimeConstraintWhenAdding>false</UseLifetimeConstraintWhenAdding>
  <LifetimeConstraintDuration>600</LifetimeConstraintDuration>
  <Location>
    <SelectedType>attachment</SelectedType>
    <AttachmentName>id_ed25519</AttachmentName>
    <SaveAttachmentToTempFile>false</SaveAttachmentToTempFile>
    <FileName/>
  </Location>
</EntrySettings>
```

- KeePassXC's defaults are all `false`, `600` and `SelectedType = file`.
  Safe sets `AllowUseOfSshKey`, and also `AddAtDatabaseOpen` and
  `RemoveAtDatabaseClose`: KeePassXC's entry editor recomputes
  `AllowUseOfSshKey` as "add at open **or** remove at close" on every
  save, so with both off one edit in KeePassXC would take the key out of
  every agent. With them on, KeePassXC (when its SSH agent integration is
  on) adds the key to the running agent when it unlocks the file and takes
  it out when it locks.
- **Reading** is KeePassXC's: the root must be `EntrySettings`, unknown
  elements are skipped (KeeAgent on Windows writes more), a boolean is true
  when its text starts with `t`, any order. UTF-16 with a byte-order mark
  (KeeAgent's `XmlSerializer`) is read too.
- **Which entries are SSH keys:** the marker, or — for an entry another app
  made — a `KeeAgent.settings` attachment. The agent offers a key when the
  settings allow it (`AllowUseOfSshKey`), name an attachment
  (`SelectedType = attachment`) and the entry has it. A key in a file on
  one computer (`SelectedType = file`) is listed but not offered.
- **Key forms:** OpenSSH, and PEM: PKCS#8 (`BEGIN PRIVATE KEY`, what
  1Password exports), PKCS#1 (`BEGIN RSA PRIVATE KEY`), SEC1 (`BEGIN EC
  PRIVATE KEY`). A PEM key is stored as an unencrypted OpenSSH key:
  KeePassXC reads OpenSSH and PKCS#1 only, no PKCS#8. An OpenSSH key with a
  passphrase is stored as it is; its public part is readable without the
  passphrase. An encrypted PEM file is refused (`ssh-keygen -p` makes it
  OpenSSH). Only Ed25519, ECDSA P-256/P-384 and RSA are taken in,
  offered and signed with; DSA (deprecated by OpenSSH), P-521 and
  security-key (`sk-`) keys are refused with the reason, and a KeePassXC
  entry holding one is listed but not offered.
- Safe never rewrites another app's `KeeAgent.settings`.

**`ssh adopt`** finds a note an earlier import made from 1Password's SSH
Key category: its text starts with `SSH key` (a 1PUX) or `Ssh key`
(`op`), and exactly one protected field holds a private key Safe can read.
In one tracked edit it adds the marker, the key's attachment,
`KeeAgent.settings`, `public_key` and `fingerprint`. The id, the title,
the note text, every field (the old `private key` one too), tags and
folder stay; the note as it was goes to the entry's history.

**`ssh-public.json`** (`$XDG_STATE_HOME/ewe/safe/`, `0600`, never synced)
is what the agent lists while the safe is locked: each offered key's
public line and its item's title, nothing else.

## History

- **Oldest first**, as KeePass files list it. keepass-rs puts a tracked
  edit's old version *first* (F9), so `Safe::update` moves it to the end.
- **The cap** is `Meta/HistoryMaxItems` (10 when unset, no limit when
  negative). The newest versions stay.
- **A move is not an edit:** trash and restore change the place and
  `LocationChanged`, and add no history version.

## Deleting

- **Trash** moves an item to the recycle bin. **Purge** and **empty the
  bin** delete, and each deletion is written to `DeletedObjects` with its
  time (C3). Without that record, the next merge brings the item back from
  any copy that still has it.
- **A file two items share** stays when one of them goes (F11, fixed in the
  vendored keepass-rs).

## Merge

`safe_core::merge::merge(ours, theirs)` and `Safe::merge`. Both copies must
be writable (the guard), because Safe writes the result. A copy with a
different master key is not merge's business: the caller asks for the new
key and opens it first.

**Rules:**

1. **Matching.** Entries and groups are matched by UUID. Two unrelated files
   have different roots, and the other root is read as this one.
2. **New on either side** is kept, with its history as it is.
3. **Both changed an entry** (their content differs): the newer
   `LastModificationTime` wins. Equal times go to the larger SHA-256 of the
   content, so both machines pick the same version. The other version
   joins the entry's history.

   **3a. The passkey inside an entry.** Its fields (`KPEX_PASSKEY_*`,
   `KPXC_PASSKEY_USERNAME`) and the tag `Passkey` are looked at on their
   own. The base is the newest version both copies have (current or in
   history). When only the losing version changed the passkey since the
   base (added, replaced or removed it), its passkey goes onto the winner,
   and the winner's own version joins the history too, so no version is
   lost. When both changed it, the winner (the newer version) keeps its
   own. With no shared version (a copy that keeps no history), a passkey
   only the loser has is kept: losing one breaks a sign-in, keeping one
   breaks nothing. On a tie of times, the content without the passkey is
   compared first, so the result still wins when merged again (for an entry
   without a passkey this is rule 3's hash, unchanged). Other fields are not
   merged one by one: rule 3 decides them.
4. **History** is the union of both copies' histories plus the losing
   version. Identical versions are kept once. It is sorted oldest first by
   time (content hash on a tie). It grows to the cap and no further, but is
   never trimmed below what either copy already had.
5. **Content** means fields (with their protection), tags, creation, change
   and expiry times, custom data, the icon (a custom icon by its picture),
   colours, override URL, quality check, auto-type and attachments (name,
   protection, bytes). Last access and usage count are not content: they
   take the larger of the two.
6. **Place.** When the two copies put an entry or group in different
   folders, the newer `LocationChanged` wins. A tie goes to the larger
   folder UUID, and a copy's recycle bin counts as "the bin" (the largest),
   so a same-second trash wins over a move. A group move that would put a
   group inside itself is not made. The previous parent follows the winner
   where that folder exists, so restore still knows the way back.
7. **Deletions.** `DeletedObjects` is the union of both copies, keeping the
   later time per UUID. A deletion removes an object one copy still has
   when that object was last changed (or moved) at or before it. A later
   change keeps the object, and the record stays. A record with no time is
   honoured nowhere: keeping an item is the safe mistake. An object both
   copies still have is never deleted by a merge (the one exception is a
   second recycle bin, rule 10).
8. **Groups** take the newer change (name, notes, icon, settings). A group a
   deletion names goes only once nothing that survived the merge is left in
   it.
9. **Metadata.** Each part that has its own change time takes the newer
   one: name, description, default username, recycle bin, templates group.
   The settings (history cap, maintenance days, colour, master-key
   reminders, memory protection) go together, by `SettingsChanged`. Custom
   data is merged key by key; a removed key cannot be told from one never
   added, so keys only accumulate. The master-key change time takes the
   later of the two. The last-selected-group hints stay this copy's.
10. **Two recycle bins** (both machines trashed something before they
    synced) become the one the merged metadata names. The other bin's
    contents move into it, and the other bin's deletion is recorded.

**The result** keeps this copy's file settings (cipher, key derivation). It
is written and read back in memory once (`normalize`, a throwaway AES-KDF
key, never on disk). The read leaves no stale back-reference to a history
position, so the clean-up that follows is safe: the attachments nothing uses
any more (a version the cap let go) and the custom icons the merge made but
nothing uses are dropped.

**`Report`** gives counts only, never a title or a value: added, updated
(their version won), diverged (both changed), to_history, deleted, moved,
groups_added, groups_deleted.

**Not kept exactly:**

- A custom icon copied in from the other copy gets a new UUID (keepass-rs
  has no way to make one with a given id). It is matched by its picture, so
  the next merge finds it again and makes no second copy.
- The previous parent, when the folder it names is gone.

**Tested** in `crates/core/tests/merge.rs`:

- the spike's 14 cases, all passing (keepass-rs's own merge passed 10);
- the loser's file kept in history;
- two bins, a deleted group, icons by picture, the history cap;
- passkeys (3a), both merge directions and both clock orders: added here
  and password changed there; replaced here, password changed there;
  removed here, password changed there; removed here, replaced there; both
  added; a copy without history. Each case also checks the laws below;
- 300 seeded random pairs of copies, with passkeys added and removed among
  the edits (`SAFE_MERGE_SEEDS`, `SAFE_MERGE_SALT` for longer hunts: 3,000
  seeds with two salts passed on 2026-10-15). Each pair checks that merging both ways gives the same
  safe, that merging a copy with itself or merging an input again changes
  nothing, that nothing disappears without a deletion record, and that no
  version of a surviving item is lost.

Every merged result goes through a write and a read back. `tests/corpus.rs`
merges every writable corpus file with an edited copy of itself, both ways,
through the verified write.

## Gotchas (keep them true)

| | what | so |
|---|---|---|
| C1 | keepass-rs drops content it does not model (F1) | the write guard makes such a file read-only |
| C2 | keepass-rs's `_merge` loses data (M1, M2) | Safe merges itself; the `_merge` feature stays only for the spike's example |
| C3 | a plain `EntryMut::remove` records no deletion | delete through `track_changes().remove()` (purge, empty the bin); the merge's own removals are of objects a record already names |
| C4 | quick-xml's `overlapped-lists` decrypts every protected value to garbage (F2) | never enable it; CI checks the dependency tree |
| C5 | every write is KDBX 4.1 | tell the user before upgrading a 3.1 or 4.0 file |
| F6 | custom-data text that is valid base64 reads back as bytes | compare with `item::custom_text` |
| F7 | keepass-rs TOTP: 8 digits by default, padded secrets only | Safe computes codes (`otp`) |
| F8 | after a write the bookkeeping differs from memory | verify compares content (`digest`) |
| F9 | keepass-rs's `History::add_entry` puts a version first; files list history oldest first | `Safe::update` and the merge order history oldest first |
| F10 | keepass-rs removed an attachment from the database when the current version dropped it, though a history version still used it | fixed in the vendored keepass-rs (`vendor/keepass/PATCHED.md`) |
| F11 | after a file is read, keepass-rs's attachment back-references are empty, so deleting one item took a file another item shares | same fix; `tests/corpus.rs` guards it |
| F12 | keepass-rs's reader files a history version under the entry its own UUID names, not the entry it sits in | never put a version in another entry's history, not even in memory |
| K1 | KeePassXC's entry editor sets `AllowUseOfSshKey` = add at open or remove at close | Safe writes both on (above) |
| K2 | KeePassXC reads no PKCS#8 key | every key is stored as OpenSSH |
| K3 | not yet checked against a file a real KeePassXC wrote: `tests/ssh/KeeAgent.settings` follows its writer's source | add a KeePassXC-made `.kdbx` with an SSH key to the corpus |
