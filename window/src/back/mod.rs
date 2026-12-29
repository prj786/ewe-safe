//! The back end: every docs/PROTOCOL.md verb the window uses, one typed
//! async function each, over one [`Transport`] — the real daemon through
//! `safe_client` (the CLI's client), or a stand-in (the demo, a test's
//! recorder). This is what the Tauri window's `app/src-tauri/src/lib.rs`,
//! `ssh.rs` and `keyring.rs` were (the tag `tauri-final`), without Tauri's
//! IPC in the middle.
//!
//! - **Off the UI thread, never forever.** A call runs on tokio's blocking
//!   pool with the protocol's wait (`safe_client::wait_for`, at least);
//!   a daemon that isn't there answers `daemon-unavailable` — a [`Reply`]
//!   the window shows as it is.
//! - **Secrets go in as [`Secret`]s and leave by moving** (`password`,
//!   `new_password`, `login_password`, `password_value`, `notes`,
//!   `passphrase`, `private_key`, the strings of `card` and `passphrases`):
//!   [`Secret::into_value`] puts the string itself into the arguments, and
//!   the transport wipes the arguments once the line is written
//!   (`safe_client::scrub`) — sent, refused or never sent. A secret is only
//!   ever sent under one of those keys ([`ItemArgs`] refuses anything else).
//! - **Secrets come back only from `reveal`, `show`'s notes and
//!   `generate`**, each taken out of the reply into a [`Secret`] before the
//!   reply goes anywhere ([`Revealed`], [`Shown`], [`Generated`]). Every
//!   other [`Reply`] carries no secret (PROTOCOL.md: summaries never do), so
//!   it may be logged and debugged.
//! - **The window's own tools** (`ewe-conf get safe`, `xdg-open`, …:
//!   [`tools`]) go through [`Transport::tool`] too, so a stand-in answers
//!   them and nothing runs on the machine in a scene or a test.

pub mod events;
pub mod tools;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::secret::Secret;

/// How a request reaches `ewe-safed`, or what stands in for it.
pub trait Transport: Send + Sync + 'static {
    /// Send `verb` with `args`, wait at most `wait`, return the reply
    /// without `v` and `id`. Blocking (the [`Api`] runs it off the UI
    /// thread). Every secret in `args` is wiped once the request is sent, or
    /// could not be (`safe_client::scrub`).
    fn call(&self, verb: &str, args: Value, wait: Duration) -> Value;

    /// One of the window's own tools ([`tools::run`]): never a secret in or
    /// out.
    fn tool(&self, name: &str, args: &Value) -> Value;

    /// Check a login password the way pam_unix does (`unix_chkpwd`, which
    /// the daemon can't run): `{ok: true}` when it is right.
    fn check_login(&self, password: &Secret) -> Value;

    /// `verb` never answers: a "…ing" state held for a screenshot.
    fn hangs(&self, _verb: &str) -> bool {
        false
    }
}

/// The real daemon, through `safe_client`: the session's socket, or a
/// sandbox's (`socket`, for the tests). The window's tools run only for the
/// session's daemon.
pub struct Daemon {
    socket: Option<PathBuf>,
    tools: bool,
}

impl Daemon {
    /// This session's `ewe-safed` (`$XDG_RUNTIME_DIR/ewe-safe.sock`, or
    /// `EWE_SAFE_SOCKET`) and the desktop's tools.
    pub fn session() -> Daemon {
        Daemon {
            socket: None,
            tools: true,
        }
    }

    /// A sandboxed daemon at `socket`; every tool answers "missing".
    pub fn sandboxed(socket: PathBuf) -> Daemon {
        Daemon {
            socket: Some(socket),
            tools: false,
        }
    }

    pub fn socket(&self) -> Option<&PathBuf> {
        self.socket.as_ref()
    }
}

impl Transport for Daemon {
    fn call(&self, verb: &str, args: Value, wait: Duration) -> Value {
        match &self.socket {
            None => safe_client::call(verb, args, wait),
            Some(path) => match safe_client::Connection::open_at(path) {
                Ok(mut c) => c.call(verb, args, wait),
                Err(v) => {
                    let mut args = args;
                    safe_client::scrub(&mut args);
                    v
                }
            },
        }
    }

    fn tool(&self, name: &str, args: &Value) -> Value {
        if self.tools {
            tools::run(name, args)
        } else {
            json!({"ok": false, "error": "missing", "message": format!("{name} is not run here.")})
        }
    }

    fn check_login(&self, password: &Secret) -> Value {
        tools::check_login_password(password.expose())
    }
}

/// A reply of the daemon (or a tool) that carries no secret: `{ok: true,
/// …}` or `{ok: false, error, message, hint?}`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Reply(pub Value);

impl Reply {
    pub fn ok(&self) -> bool {
        self.0.get("ok").and_then(Value::as_bool) == Some(true)
    }

    /// The error code (`wrong-key`, `daemon-unavailable`, …), "" on success.
    pub fn error(&self) -> &str {
        if self.ok() {
            return "";
        }
        self.0.get("error").and_then(Value::as_str).unwrap_or("")
    }

    pub fn message(&self) -> Option<&str> {
        self.0.get("message").and_then(Value::as_str)
    }

    pub fn hint(&self) -> Option<&str> {
        self.0.get("hint").and_then(Value::as_str)
    }

    /// A field of the reply (`Null` when it has none).
    pub fn get(&self, key: &str) -> &Value {
        self.0.get(key).unwrap_or(&Value::Null)
    }

    /// A reply made here: a failure with this code and sentence.
    pub fn fail(error: &str, message: &str) -> Reply {
        Reply(json!({"ok": false, "error": error, "message": message}))
    }
}

/// `reveal`'s answer: one field's value, briefly.
#[derive(Debug, Clone)]
pub struct Revealed {
    pub value: Secret,
    /// For `otp`: the seconds the code still lasts.
    pub expires_in: Option<u64>,
}

/// `show`'s answer: the summary (an address with every part) and its notes
/// (a secret: held while the item is shown).
#[derive(Debug, Clone)]
pub struct Shown {
    pub item: Item,
    pub notes: Secret,
}

/// `generate`'s answer: a new password (a secret from the start) and its
/// strength in bits.
#[derive(Debug, Clone)]
pub struct Generated {
    pub value: Secret,
    pub bits: u64,
}

// ---------------------------------------------------------------------------
// The shapes (PROTOCOL.md "Shapes"): never a secret
// ---------------------------------------------------------------------------

fn or_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

/// An item's kind; one this window doesn't know is `Other`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Hash)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    #[default]
    Login,
    Note,
    SshKey,
    Card,
    Address,
    #[serde(other)]
    Other,
}

impl Item {
    /// "Google" for a login that signs in with Google; "" for one that doesn't.
    pub fn signs_in_with(&self) -> &str {
        self.sign_in_with.as_ref().map_or("", |p| p.name.as_str())
    }
}

impl Kind {
    /// The protocol's word (`list --kind`).
    pub fn word(self) -> &'static str {
        match self {
            Kind::Login => "login",
            Kind::Note => "note",
            Kind::SshKey => "ssh-key",
            Kind::Card => "card",
            Kind::Address => "address",
            Kind::Other => "other",
        }
    }
}

/// An item summary (PROTOCOL.md): what a list may show.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct Item {
    #[serde(deserialize_with = "or_default")]
    pub id: String,
    #[serde(deserialize_with = "or_default")]
    pub kind: Kind,
    #[serde(deserialize_with = "or_default")]
    pub title: String,
    #[serde(deserialize_with = "or_default")]
    pub username: String,
    #[serde(deserialize_with = "or_default")]
    pub urls: Vec<String>,
    #[serde(deserialize_with = "or_default")]
    pub apps: Vec<String>,
    #[serde(deserialize_with = "or_default")]
    pub tags: Vec<String>,
    #[serde(deserialize_with = "or_default")]
    pub folder: String,
    #[serde(deserialize_with = "or_default")]
    pub has_password: bool,
    #[serde(deserialize_with = "or_default")]
    pub has_otp: bool,
    pub modified: Option<String>,
    pub sign_in_with: Option<SignIn>,
    pub passkey: Option<Passkey>,
    pub ssh: Option<SshInfo>,
    pub card: Option<CardInfo>,
    pub address: Option<Address>,
}

/// The account a login goes through ("Sign in with Google"): no secret.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct SignIn {
    #[serde(deserialize_with = "or_default")]
    pub provider: String,
    #[serde(deserialize_with = "or_default")]
    pub name: String,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct Passkey {
    #[serde(deserialize_with = "or_default")]
    pub rp_id: String,
    #[serde(deserialize_with = "or_default")]
    pub username: String,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct SshInfo {
    #[serde(deserialize_with = "or_default")]
    pub public_key: String,
    #[serde(deserialize_with = "or_default")]
    pub fingerprint: String,
    #[serde(deserialize_with = "or_default")]
    pub key_type: String,
    #[serde(deserialize_with = "or_default")]
    pub agent: bool,
    pub file: Option<String>,
    pub last_used: Option<LastUsed>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct LastUsed {
    #[serde(deserialize_with = "or_default")]
    pub at: String,
    #[serde(deserialize_with = "or_default")]
    pub program: String,
}

/// A card's summary: never the number, the security code or the PIN.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct CardInfo {
    #[serde(deserialize_with = "or_default")]
    pub brand: String,
    #[serde(deserialize_with = "or_default")]
    pub last4: String,
    #[serde(deserialize_with = "or_default")]
    pub expiry: String,
    #[serde(deserialize_with = "or_default")]
    pub holder: String,
    #[serde(deserialize_with = "or_default")]
    pub has_number: bool,
    #[serde(deserialize_with = "or_default")]
    pub has_security_code: bool,
    #[serde(deserialize_with = "or_default")]
    pub has_pin: bool,
}

/// An address: the summary's four parts, or every part (`show`).
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct Address {
    #[serde(deserialize_with = "or_default")]
    pub name: String,
    #[serde(deserialize_with = "or_default")]
    pub full_name: String,
    #[serde(deserialize_with = "or_default")]
    pub organization: String,
    #[serde(deserialize_with = "or_default")]
    pub line1: String,
    #[serde(deserialize_with = "or_default")]
    pub line2: String,
    #[serde(deserialize_with = "or_default")]
    pub city: String,
    #[serde(deserialize_with = "or_default")]
    pub region: String,
    #[serde(deserialize_with = "or_default")]
    pub postal_code: String,
    #[serde(deserialize_with = "or_default")]
    pub country: String,
    #[serde(deserialize_with = "or_default")]
    pub phone: String,
    #[serde(deserialize_with = "or_default")]
    pub email: String,
}

impl Address {
    /// A part by its protocol name (`full_name`, `line1`, …).
    pub fn part(&self, field: &str) -> &str {
        match field {
            "name" => &self.name,
            "full_name" => &self.full_name,
            "organization" => &self.organization,
            "line1" => &self.line1,
            "line2" => &self.line2,
            "city" => &self.city,
            "region" => &self.region,
            "postal_code" => &self.postal_code,
            "country" => &self.country,
            "phone" => &self.phone,
            "email" => &self.email,
            _ => "",
        }
    }
}

/// The items of a `list` reply.
pub fn items_of(r: &Reply) -> Vec<Item> {
    r.get("items")
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| serde_json::from_value::<Item>(v.clone()).ok())
                .collect()
        })
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Arguments that carry secrets
// ---------------------------------------------------------------------------

/// The keys `add` and `edit` may send (PROTOCOL.md): anything else is
/// dropped before it reaches the daemon.
pub const ITEM_KEYS: &[&str] = &[
    "kind",
    "title",
    "username",
    "sign_in_with",
    "url",
    "app",
    "tag",
    "folder",
    "generate",
    "length",
    "words",
    "clear_url",
    "remove_app",
    "remove_tag",
    "remove_passkey",
    "address",
];
/// The secrets `add` and `edit` send, each its own key.
pub const ITEM_SECRETS: &[&str] = &["password_value", "notes"];
/// A card's fields (`card: {…}`): every string in it is wiped once sent.
pub const CARD_KEYS: &[&str] = &[
    "holder",
    "number",
    "expiry",
    "security_code",
    "pin",
    "brand",
];

/// `add`'s and `edit`'s item: plain fields, the secrets apart.
#[derive(Debug, Clone, Default)]
pub struct ItemArgs {
    plain: Map<String, Value>,
    secrets: Vec<(&'static str, Secret)>,
    card: Vec<(&'static str, Secret)>,
}

impl ItemArgs {
    pub fn new() -> ItemArgs {
        ItemArgs::default()
    }

    /// A plain field; a key the protocol doesn't take (or a secret's) is
    /// refused.
    pub fn set(mut self, key: &str, value: impl Into<Value>) -> ItemArgs {
        if let Some(k) = ITEM_KEYS.iter().find(|k| **k == key) {
            self.plain.insert((*k).to_string(), value.into());
        }
        self
    }

    /// `password_value` or `notes`.
    pub fn secret(mut self, key: &str, value: Secret) -> ItemArgs {
        if let Some(k) = ITEM_SECRETS.iter().find(|k| **k == key) {
            self.secrets.push((k, value));
        }
        self
    }

    /// One field of the card object (all of it is wiped once sent).
    pub fn card(mut self, key: &str, value: Secret) -> ItemArgs {
        if let Some(k) = CARD_KEYS.iter().find(|k| **k == key) {
            self.card.push((k, value));
        }
        self
    }

    fn into_args(self) -> Map<String, Value> {
        let mut a = self.plain;
        for (k, s) in self.secrets {
            a.insert(k.to_string(), s.into_value());
        }
        if !self.card.is_empty() {
            let mut c = Map::new();
            for (k, s) in self.card {
                c.insert(k.to_string(), s.into_value());
            }
            a.insert("card".into(), Value::Object(c));
        }
        a
    }
}

/// Where a safe lives (`init`, `open`): never a secret.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PlaceArgs {
    pub place: String,
    pub location: Option<String>,
    pub url: Option<String>,
    pub user: Option<String>,
}

impl PlaceArgs {
    fn into_args(self) -> Map<String, Value> {
        with(&[
            ("place", Some(Value::from(self.place))),
            ("location", self.location.map(Value::from)),
            ("url", self.url.map(Value::from)),
            ("user", self.user.map(Value::from)),
        ])
    }
}

/// `ssh-connect`'s fields (GATE.md S24).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ConnectArgs {
    pub service: String,
    pub key: Option<String>,
    pub title: Option<String>,
    pub host: Option<String>,
    pub user: Option<String>,
    pub port: Option<u64>,
    pub alias: Option<String>,
    pub org: Option<String>,
    pub replace: Option<bool>,
    pub sign: Option<bool>,
    pub no_open: Option<bool>,
}

fn with(pairs: &[(&str, Option<Value>)]) -> Map<String, Value> {
    pairs
        .iter()
        .filter_map(|(k, v)| v.clone().map(|v| (k.to_string(), v)))
        .collect()
}

/// A field the page may send empty: empty is left out.
fn text(v: Option<String>) -> Option<Value> {
    v.map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(Value::from)
}

/// The gate's verbs save the safe and talk to `ewe-conf` (and `ssh-test`
/// waits for a server): the slow wait, whatever safe-client knows of them.
const GATE_WAIT: Duration = safe_client::SLOW;
/// `ssh-test`: ssh's own ConnectTimeout is 10 s; a minute covers the rest.
const TEST_WAIT: Duration = Duration::from_secs(60);
/// The same limit as the daemon's (`safe_core::ssh::MAX_KEY_FILE`).
const MAX_KEY_FILE: u64 = 1024 * 1024;

/// A private key file's text, as a secret; one bigger than a key is not read.
fn read_key(file: &str) -> Result<Secret, String> {
    use std::io::Read;
    let cant = |e: std::io::Error| format!("ewe Safe can’t read {file}: {e}.");
    let f = std::fs::File::open(file).map_err(cant)?;
    let size = f.metadata().map_err(cant)?.len();
    if size > MAX_KEY_FILE {
        return Err(format!("{file} is too big to be a private key."));
    }
    let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(size as usize));
    f.take(MAX_KEY_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(cant)?;
    match std::str::from_utf8(&bytes) {
        // one copy into the secret; the bytes are wiped as they go
        Ok(text) => Ok(Secret::new(text.to_string())),
        Err(_) => Err(format!("{file} isn't a private key file: it isn't text.")),
    }
}

// ---------------------------------------------------------------------------
// The API
// ---------------------------------------------------------------------------

/// The back end, real or a stand-in. Cheap to clone into a task.
#[derive(Clone)]
pub struct Api {
    t: Arc<dyn Transport>,
    /// The window's Wayland display as an absolute socket path, for `copy`
    /// (the daemon runs `wl-copy` on the display the window is on).
    display: Option<String>,
    /// The daemon's events come from this socket (`None`: the session's);
    /// absent for a stand-in.
    events: Option<Option<PathBuf>>,
}

impl std::fmt::Debug for Api {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.events.is_some() {
            "Api::Daemon"
        } else {
            "Api::StandIn"
        })
    }
}

impl Api {
    /// This session's daemon.
    pub fn session() -> Api {
        Api {
            t: Arc::new(Daemon::session()),
            display: wayland_display(),
            events: Some(None),
        }
    }

    /// A sandboxed daemon at `socket` (tests): its events too; `display`
    /// is what `copy` sends.
    pub fn sandboxed(socket: PathBuf, display: Option<String>) -> Api {
        Api {
            t: Arc::new(Daemon::sandboxed(socket.clone())),
            display,
            events: Some(Some(socket)),
        }
    }

    /// A stand-in (the demo, a recorder): no events, no display.
    pub fn stand_in(t: Arc<dyn Transport>) -> Api {
        Api {
            t,
            display: None,
            events: None,
        }
    }

    /// Where the daemon's events come from: `Some(None)` the session's
    /// socket, `Some(Some(path))` a sandbox's, `None` a stand-in (no events).
    pub fn events(&self) -> Option<Option<PathBuf>> {
        self.events.clone()
    }

    pub fn is_daemon(&self) -> bool {
        self.events.is_some()
    }

    /// One request, off the UI thread, with at least the protocol's wait.
    async fn call(&self, verb: &'static str, args: Map<String, Value>, wait: Duration) -> Value {
        let wait = wait.max(safe_client::wait_for(verb));
        let t = self.t.clone();
        let mut args = Value::Object(args);
        if t.hangs(verb) {
            safe_client::scrub(&mut args);
            std::future::pending::<()>().await;
        }
        match tokio::task::spawn_blocking(move || t.call(verb, args, wait)).await {
            Ok(v) => v,
            Err(_) => json!({
                "ok": false,
                "error": "internal",
                "message": "The call to ewe Safe’s service failed."
            }),
        }
    }

    async fn reply(&self, verb: &'static str, args: Map<String, Value>) -> Reply {
        Reply(self.call(verb, args, Duration::ZERO).await)
    }

    async fn tool(&self, name: &'static str, args: Value) -> Reply {
        let t = self.t.clone();
        if t.hangs(name) {
            std::future::pending::<()>().await;
        }
        match tokio::task::spawn_blocking(move || t.tool(name, &args)).await {
            Ok(v) => Reply(v),
            Err(_) => Reply::fail("internal", "The call failed."),
        }
    }

    // ── the daemon: the state ───────────────────────────────────────────

    pub async fn status(&self) -> Reply {
        self.reply("status", Map::new()).await
    }

    pub async fn summary(&self) -> Reply {
        self.reply("summary", Map::new()).await
    }

    pub async fn ping(&self) -> Reply {
        self.reply("ping", Map::new()).await
    }

    pub async fn version(&self) -> Reply {
        self.reply("version", Map::new()).await
    }

    pub async fn place(&self) -> Reply {
        self.reply("place", Map::new()).await
    }

    pub async fn sync(&self) -> Reply {
        self.reply("sync", Map::new()).await
    }

    // ── a safe: make, open, unlock, lock ────────────────────────────────

    pub async fn init(&self, place: PlaceArgs, password: Secret) -> Reply {
        let mut a = place.into_args();
        a.insert("password".into(), password.into_value());
        self.reply("init", a).await
    }

    pub async fn open(&self, place: PlaceArgs, password: Secret) -> Reply {
        let mut a = place.into_args();
        a.insert("password".into(), password.into_value());
        self.reply("open", a).await
    }

    pub async fn unlock(&self, password: Secret) -> Reply {
        let mut a = Map::new();
        a.insert("password".into(), password.into_value());
        self.reply("unlock", a).await
    }

    /// Login unlock (docs/SYSTEM.md §2): the login password opens the safe.
    pub async fn unlock_login(&self, login_password: Secret) -> Reply {
        let mut a = Map::new();
        a.insert("login_password".into(), login_password.into_value());
        self.reply("unlock", a).await
    }

    pub async fn lock(&self) -> Reply {
        self.reply("lock", Map::new()).await
    }

    /// `password` is the current one, needed only while the safe is locked.
    pub async fn passwd(&self, password: Option<Secret>, new_password: Secret) -> Reply {
        let mut a = Map::new();
        if let Some(p) = password {
            a.insert("password".into(), p.into_value());
        }
        a.insert("new_password".into(), new_password.into_value());
        self.reply("passwd", a).await
    }

    /// `confirm` (docs/SYSTEM.md §4): the master password, or the login
    /// password when login unlock is on.
    pub async fn confirm(&self, password: Option<Secret>, login_password: Option<Secret>) -> Reply {
        let mut a = Map::new();
        if let Some(p) = login_password {
            a.insert("login_password".into(), p.into_value());
            drop(password);
        } else if let Some(p) = password {
            a.insert("password".into(), p.into_value());
        }
        self.reply("confirm", a).await
    }

    // ── login unlock (docs/SYSTEM.md §2) ────────────────────────────────

    pub async fn login_status(&self) -> Reply {
        self.reply("login-status", Map::new()).await
    }

    /// Turn login unlock on. The window checks the login password with
    /// `unix_chkpwd` first (the daemon can't), then seals the safe under it;
    /// `password` (the master) is needed only while the safe is locked.
    pub async fn login_enable(&self, login_password: Secret, password: Option<Secret>) -> Reply {
        let check = self.check_login_password(&login_password).await;
        if !check.ok() {
            return check;
        }
        let mut a = Map::new();
        a.insert("login_password".into(), login_password.into_value());
        if let Some(p) = password {
            a.insert("password".into(), p.into_value());
        }
        self.reply("login-enable", a).await
    }

    pub async fn login_disable(&self) -> Reply {
        self.reply("login-disable", Map::new()).await
    }

    /// A login password checked on its own (Settings' feedback).
    pub async fn check_login_password(&self, login_password: &Secret) -> Reply {
        let t = self.t.clone();
        let pw = login_password.clone();
        match tokio::task::spawn_blocking(move || t.check_login(&pw)).await {
            Ok(v) => Reply(v),
            Err(_) => Reply::fail("internal", "The call failed."),
        }
    }

    // ── the items ───────────────────────────────────────────────────────

    pub async fn list(&self, kind: Option<Kind>, tag: Option<String>, deleted: bool) -> Reply {
        let a = with(&[
            ("kind", kind.map(|k| Value::from(k.word()))),
            ("tag", tag.map(Value::from)),
            ("deleted", deleted.then_some(Value::Bool(true))),
        ]);
        self.reply("list", a).await
    }

    pub async fn search(&self, text: String) -> Reply {
        self.reply("search", with(&[("text", Some(Value::from(text)))]))
            .await
    }

    /// `match`.
    pub async fn match_items(
        &self,
        class: Option<String>,
        title: Option<String>,
        url: Option<String>,
        query: Option<String>,
        limit: Option<u64>,
    ) -> Reply {
        let a = with(&[
            ("class", class.map(Value::from)),
            ("title", title.map(Value::from)),
            ("url", url.map(Value::from)),
            ("query", query.map(Value::from)),
            ("limit", limit.map(Value::from)),
        ]);
        self.reply("match", a).await
    }

    /// One item; its notes (a secret) apart. A login's notes always come;
    /// another kind's only with `reveal_notes`.
    pub async fn show(&self, id: String, reveal_notes: bool) -> Result<Shown, Reply> {
        let a = with(&[
            ("id", Some(Value::from(id))),
            ("reveal_notes", reveal_notes.then_some(Value::Bool(true))),
        ]);
        let mut v = self.call("show", a, Duration::ZERO).await;
        let notes = v
            .get_mut("item")
            .and_then(|i| Secret::take_from(i, "notes"))
            .unwrap_or_default();
        let r = Reply(v);
        if !r.ok() {
            return Err(r);
        }
        match serde_json::from_value::<Item>(r.get("item").clone()) {
            Ok(item) => Ok(Shown { item, notes }),
            Err(_) => Err(Reply::fail(
                "internal",
                "ewe Safe’s service sent an item the window can’t read.",
            )),
        }
    }

    /// The one call that returns a secret: one field of one item, on demand.
    pub async fn reveal(&self, id: String, field: String) -> Result<Revealed, Reply> {
        let a = with(&[
            ("id", Some(Value::from(id))),
            ("field", Some(Value::from(field))),
        ]);
        let mut v = self.call("reveal", a, Duration::ZERO).await;
        let value = Secret::take_from(&mut v, "value");
        let r = Reply(v);
        match value {
            Some(value) if r.ok() => Ok(Revealed {
                value,
                expires_in: r.get("expires_in").as_u64(),
            }),
            _ if r.ok() => Err(Reply::fail("internal", "ewe Safe’s service sent no value.")),
            _ => Err(r),
        }
    }

    /// The daemon copies (`wl-copy` past the clipboard history, cleared
    /// later only if the clipboard still holds it): the window never touches
    /// the clipboard with a secret. `clear_after` 0 keeps it (a public key).
    pub async fn copy(&self, id: String, field: String, clear_after: Option<u64>) -> Reply {
        let a = with(&[
            ("id", Some(Value::from(id))),
            ("field", Some(Value::from(field))),
            ("clear_after", clear_after.map(Value::from)),
            ("wayland_display", self.display.clone().map(Value::from)),
        ]);
        self.reply("copy", a).await
    }

    pub async fn add(&self, item: ItemArgs) -> Reply {
        self.reply("add", item.into_args()).await
    }

    pub async fn edit(&self, id: String, item: ItemArgs) -> Reply {
        let mut a = item.into_args();
        a.insert("id".into(), Value::from(id));
        self.reply("edit", a).await
    }

    pub async fn rm(&self, id: String) -> Reply {
        self.reply("rm", with(&[("id", Some(Value::from(id)))]))
            .await
    }

    pub async fn restore(&self, id: String) -> Reply {
        self.reply("restore", with(&[("id", Some(Value::from(id)))]))
            .await
    }

    /// `convert --from-1password`: the notes an earlier import made from
    /// 1Password's cards and identities become cards and addresses.
    pub async fn convert(&self, dry_run: bool) -> Reply {
        let a = with(&[
            ("from_1password", Some(Value::Bool(true))),
            ("dry_run", dry_run.then_some(Value::Bool(true))),
        ]);
        self.reply("convert", a).await
    }

    /// A new password (a secret from the start), or the daemon's failure.
    pub async fn generate(
        &self,
        length: Option<u64>,
        words: Option<u64>,
        no_symbols: bool,
        no_digits: bool,
    ) -> Result<Generated, Reply> {
        let a = with(&[
            ("length", length.map(Value::from)),
            ("words", words.map(Value::from)),
            ("no_symbols", no_symbols.then_some(Value::Bool(true))),
            ("no_digits", no_digits.then_some(Value::Bool(true))),
        ]);
        let mut v = self.call("generate", a, Duration::ZERO).await;
        let value = Secret::take_from(&mut v, "value");
        let r = Reply(v);
        match value {
            Some(value) if r.ok() => Ok(Generated {
                value,
                bits: r.get("bits").as_u64().unwrap_or(0),
            }),
            _ if r.ok() => Err(Reply::fail(
                "internal",
                "ewe Safe’s service sent no password.",
            )),
            _ => Err(r),
        }
    }

    /// `import` (docs/IMPORT.md): a file the daemon reads itself, or `op`
    /// with no file. It can take minutes.
    pub async fn import(
        &self,
        format: String,
        file: Option<String>,
        dry_run: bool,
        folder: Option<String>,
        skip_duplicates: bool,
        vault: Option<String>,
    ) -> Reply {
        let a = with(&[
            ("format", Some(Value::from(format))),
            ("file", file.map(Value::from)),
            ("dry_run", dry_run.then_some(Value::Bool(true))),
            ("folder", folder.map(Value::from)),
            (
                "skip_duplicates",
                skip_duplicates.then_some(Value::Bool(true)),
            ),
            // PROTOCOL.md: `vault` is a list (repeatable on the CLI)
            ("vault", vault.map(|v| Value::from(vec![v]))),
        ]);
        self.reply("import", a).await
    }

    // ── SSH keys and the gate (PROTOCOL.md "SSH keys", docs/GATE.md) ────

    /// A key file into the safe: read here (a file bigger than a key is not
    /// read at all), its text and passphrase sent as secrets.
    pub async fn ssh_add(
        &self,
        file: String,
        title: Option<String>,
        folder: Option<String>,
        passphrase: Option<Secret>,
    ) -> Reply {
        // a path typed as ~/.ssh/… is the user's home
        let file = match (
            file.strip_prefix("~/").map(str::to_string),
            std::env::var_os("HOME"),
        ) {
            (Some(rest), Some(home)) => std::path::Path::new(&home)
                .join(rest)
                .to_string_lossy()
                .into_owned(),
            _ => file,
        };
        let key = {
            let file = file.clone();
            tokio::task::spawn_blocking(move || read_key(&file))
                .await
                .unwrap_or_else(|_| Err("The key file couldn’t be read.".into()))
        };
        let key = match key {
            Ok(k) => k,
            Err(message) => {
                return Reply(json!({"ok": false, "error": "bad-request", "message": message}));
            }
        };
        let name = std::path::Path::new(&file)
            .file_name()
            .map(|n| Value::from(n.to_string_lossy().into_owned()));
        let mut a = with(&[
            ("file_name", name),
            ("title", text(title)),
            ("folder", folder.map(Value::from)),
        ]);
        a.insert("private_key".into(), key.into_value());
        if let Some(p) = passphrase.filter(|p| !p.is_empty()) {
            a.insert("passphrase".into(), p.into_value());
        }
        self.reply("ssh-add", a).await
    }

    /// `key_type`: `ed25519` | `ecdsa` | `rsa`.
    pub async fn ssh_new(
        &self,
        title: String,
        key_type: Option<String>,
        bits: Option<u64>,
        folder: Option<String>,
    ) -> Reply {
        let a = with(&[
            ("title", Some(Value::from(title))),
            ("type", key_type.map(Value::from)),
            ("bits", bits.map(Value::from)),
            ("folder", folder.map(Value::from)),
        ]);
        self.reply("ssh-new", a).await
    }

    pub async fn ssh_adopt(&self, dry_run: bool) -> Reply {
        self.reply(
            "ssh-adopt",
            with(&[("dry_run", dry_run.then_some(Value::Bool(true)))]),
        )
        .await
    }

    pub async fn ssh_enable(&self, confirm: Option<String>) -> Reply {
        self.reply("ssh-enable", with(&[("confirm", confirm.map(Value::from))]))
            .await
    }

    pub async fn ssh_disable(&self) -> Reply {
        self.reply("ssh-disable", Map::new()).await
    }

    /// The agent's state; `points_here` answers for this window's own
    /// `SSH_AUTH_SOCK`.
    pub async fn ssh_status(&self) -> Reply {
        let sock = std::env::var("SSH_AUTH_SOCK").ok().map(Value::from);
        self.reply("ssh-status", with(&[("ssh_auth_sock", sock)]))
            .await
    }

    /// `ssh-takeover` (GATE.md S23): `passphrases` maps a key file's path
    /// to its passphrase (secrets: an empty one is left out and wiped).
    pub async fn ssh_takeover(&self, dry_run: bool, passphrases: Vec<(String, Secret)>) -> Reply {
        let mut a = with(&[("dry_run", dry_run.then_some(Value::Bool(true)))]);
        let mut pass = Map::new();
        for (file, p) in passphrases {
            if !p.is_empty() && !file.is_empty() {
                pass.insert(file, p.into_value());
            }
        }
        if !pass.is_empty() {
            a.insert("passphrases".into(), Value::Object(pass));
        }
        Reply(self.call("ssh-takeover", a, GATE_WAIT).await)
    }

    pub async fn ssh_services(&self) -> Reply {
        self.reply("ssh-services", Map::new()).await
    }

    pub async fn ssh_connect(&self, c: ConnectArgs) -> Reply {
        let a = with(&[
            ("service", Some(Value::from(c.service))),
            ("key", c.key.map(Value::from)),
            ("title", text(c.title)),
            ("host", text(c.host)),
            ("user", text(c.user)),
            ("port", c.port.map(Value::from)),
            ("alias", text(c.alias)),
            ("org", text(c.org)),
            ("replace", c.replace.map(Value::from)),
            ("sign", c.sign.map(Value::from)),
            ("no_open", c.no_open.map(Value::from)),
        ]);
        Reply(self.call("ssh-connect", a, GATE_WAIT).await)
    }

    /// `target`: an alias, a service or `user@host[:port]`; `key` limits it
    /// to one key.
    pub async fn ssh_test(&self, target: String, key: Option<String>) -> Reply {
        let a = with(&[
            ("target", Some(Value::from(target))),
            ("key", key.map(Value::from)),
        ]);
        Reply(self.call("ssh-test", a, TEST_WAIT).await)
    }

    pub async fn ssh_hosts(&self) -> Reply {
        self.reply("ssh-hosts", Map::new()).await
    }

    pub async fn ssh_host_set(
        &self,
        alias: String,
        host: Option<String>,
        user: Option<String>,
        port: Option<u64>,
        key: Option<String>,
        no_key: bool,
    ) -> Reply {
        let a = with(&[
            ("alias", Some(Value::from(alias))),
            ("host", text(host)),
            ("user", text(user)),
            ("port", port.map(Value::from)),
            ("key", key.map(Value::from)),
            ("no_key", no_key.then_some(Value::Bool(true))),
        ]);
        Reply(self.call("ssh-host-set", a, GATE_WAIT).await)
    }

    pub async fn ssh_host_remove(&self, alias: String) -> Reply {
        let a = with(&[("alias", Some(Value::from(alias)))]);
        Reply(self.call("ssh-host-remove", a, GATE_WAIT).await)
    }

    /// Sign Git commits with a key (GATE.md S25), or stop (`off`).
    pub async fn ssh_sign(
        &self,
        item_id: Option<String>,
        email: Option<String>,
        off: bool,
    ) -> Reply {
        let a = with(&[
            ("item_id", item_id.map(Value::from)),
            ("email", text(email)),
            ("off", off.then_some(Value::Bool(true))),
        ]);
        Reply(self.call("ssh-sign", a, GATE_WAIT).await)
    }

    // ── the keyring (PROTOCOL.md "The keyring") ─────────────────────────

    pub async fn keyring_status(&self) -> Reply {
        self.reply("keyring-status", Map::new()).await
    }

    pub async fn keyring_repair(&self, dry_run: bool) -> Reply {
        self.reply(
            "keyring-repair",
            with(&[("dry_run", dry_run.then_some(Value::Bool(true)))]),
        )
        .await
    }

    pub async fn keyring_list(&self) -> Reply {
        self.reply("keyring-list", Map::new()).await
    }

    // ── the desktop around the window (tools.rs): never a secret ────────

    /// `[safe]` from ewe.conf (`ewe-conf get safe`): `{ok, settings}`.
    pub async fn settings_get(&self) -> Reply {
        self.tool("settings_get", Value::Null).await
    }

    /// One `[safe]` setting through ewe-conf (its only writer).
    pub async fn settings_set(&self, key: String, value: Value) -> Reply {
        self.tool("settings_set", json!({"key": key, "value": value}))
            .await
    }

    pub async fn passwords_provider(&self) -> Reply {
        self.tool("passwords_provider", Value::Null).await
    }

    pub async fn use_safe_for_passwords(&self) -> Reply {
        self.tool("use_safe_for_passwords", Value::Null).await
    }

    pub async fn cloud_status(&self) -> Reply {
        self.tool("cloud_status", Value::Null).await
    }

    pub async fn window_classes(&self) -> Reply {
        self.tool("window_classes", Value::Null).await
    }

    /// A website from an item, in the person's browser (http(s) only).
    pub async fn open_url(&self, url: String) -> Reply {
        self.tool("open_url", json!({"url": url})).await
    }

    pub async fn open_ewe_sync(&self) -> Reply {
        self.tool("open_ewe_sync", Value::Null).await
    }

    /// A service's page in ewe browser, else the default browser.
    pub async fn open_page(&self, url: String) -> Reply {
        self.tool("open_page", json!({"url": url})).await
    }

    pub async fn remote_status(&self) -> Reply {
        self.tool("remote_status", Value::Null).await
    }

    pub async fn remote_terminal(&self, id: String) -> Reply {
        self.tool("remote_terminal", json!({"id": id})).await
    }

    pub async fn ssh_terminal(&self, alias: String) -> Reply {
        self.tool("ssh_terminal", json!({"alias": alias})).await
    }
}

/// This window's Wayland display as an absolute socket path, so the daemon
/// reaches it whatever its own runtime directory is.
pub fn wayland_display() -> Option<String> {
    let d = std::env::var("WAYLAND_DISPLAY")
        .ok()
        .filter(|d| !d.is_empty())?;
    if d.starts_with('/') {
        return Some(d);
    }
    match std::env::var("XDG_RUNTIME_DIR") {
        Ok(r) if !r.is_empty() => Some(format!("{r}/{d}")),
        _ => Some(d),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn item_args_keep_only_the_protocol_keys_and_secrets_under_theirs() {
        let a = ItemArgs::new()
            .set("title", "A")
            .set("evil", 1)
            .set("password_value", "not here")
            .secret("password_value", Secret::new("p".into()))
            .secret("title", Secret::new("nope".into()))
            .card("number", Secret::new("4242".into()))
            .card("cvv", Secret::new("x".into()))
            .into_args();
        assert_eq!(
            Value::Object(a),
            json!({"title": "A", "password_value": "p", "card": {"number": "4242"}})
        );
        for k in ITEM_SECRETS {
            assert!(safe_client::SECRET_KEYS.contains(k), "{k}");
        }
        assert!(safe_client::SECRET_OBJECTS.contains(&"card"));
        for k in ITEM_KEYS {
            assert!(!safe_client::SECRET_KEYS.contains(k), "{k} is a plain key");
        }
    }

    #[test]
    fn item_args_debug_never_shows_a_secret() {
        let a = ItemArgs::new()
            .set("title", "Bank")
            .secret("password_value", Secret::new("hunter2-zz".into()))
            .card("pin", Secret::new("9876".into()));
        let d = format!("{a:?}");
        assert!(
            d.contains("Bank") && !d.contains("hunter2") && !d.contains("9876"),
            "{d}"
        );
    }

    #[test]
    fn every_secret_key_the_window_sends_is_one_safe_client_scrubs() {
        for k in [
            "password",
            "new_password",
            "login_password",
            "password_value",
            "notes",
            "passphrase",
            "private_key",
        ] {
            assert!(safe_client::SECRET_KEYS.contains(&k), "{k}");
        }
        assert!(safe_client::SECRET_OBJECTS.contains(&"passphrases"));
    }

    #[test]
    fn a_summary_reads_with_nulls_and_unknown_kinds() {
        let i: Item = serde_json::from_value(json!({
            "id": "x", "kind": "wifi", "title": "T", "username": null, "urls": null,
            "folder": null, "card": {"brand": "visa", "last4": "4242", "has_number": true},
        }))
        .unwrap();
        assert_eq!(i.kind, Kind::Other);
        assert_eq!(i.username, "");
        assert!(i.urls.is_empty());
        assert_eq!(i.card.as_ref().unwrap().last4, "4242");
        let k: Item = serde_json::from_value(json!({"kind": "ssh-key"})).unwrap();
        assert_eq!(k.kind, Kind::SshKey);
    }

    #[test]
    fn replies_say_their_error() {
        let r = Reply(json!({"ok": false, "error": "wrong-key", "message": "No."}));
        assert!(!r.ok());
        assert_eq!(r.error(), "wrong-key");
        assert_eq!(r.message(), Some("No."));
        assert_eq!(Reply(json!({"ok": true, "error": "x"})).error(), "");
        assert_eq!(Reply(Value::Null).error(), "");
    }
}
