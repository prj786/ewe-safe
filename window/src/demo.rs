//! The demo back end: the dev mock's answers (`tauri-final`'s `app/src/lib/devmock.js`,
//! "Sam", fake data only — `demo/items.json` is `app/.dev-mock/items.json`)
//! for the `--shot=` scenes and the tests. Nothing reaches the system: no
//! daemon, no tool, no clipboard. The master password is "mock", the login
//! password "login" (as the dev mock's).
//!
//! A scene is a name (`scripts/scenes.md` on the ref branch): its switches
//! (the dev mock's URL flags) set the demo up ([`Demo::for_scene`]), and
//! [`scene_start`] / [`scene`] set the window up the way the reference shot
//! clicked and typed it. A screen's own answers and scene data come first
//! (`screens::demo`, `screens::demo_scene`).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use ewe::prelude::Task;
use jiff::ZonedDateTime as Zoned;
use serde_json::{Value, json};

use crate::app::{Message, Safe, after};
use crate::back::{Api, Transport};
use crate::cx::{Filter, View};
use crate::secret::Secret;

const ITEMS: &str = include_str!("../demo/items.json");

/// The dev mock's fixed ids for the sample card, address and SSH key.
pub const MOCK_CARD: &str = "0b6d2a1c-cccc-4c3d-8e9f-0a1b2c3d4e01";
pub const MOCK_ADDRESS: &str = "0b6d2a1c-aaaa-4c3d-8e9f-0a1b2c3d4e01";
pub const MOCK_SSH: &str = "0b6d2a1c-5555-4c3d-8e9f-0a1b2c3d4e01";
/// `item-login-empty`'s login with nothing in it (mock-shots.sh's `$blank`).
pub const BLANK: &str = "0b6d2a1c-eeee-4c3d-8e9f-0a1b2c3d4e0e";

/// The shots' clock: 2026-12-13 10:30 in Tbilisi (the Settings port's).
pub fn clock() -> Zoned {
    "2026-12-13T10:30:00+04:00[Asia/Tbilisi]"
        .parse()
        .expect("a fixed time")
}

fn iso(z: &Zoned) -> String {
    z.timestamp().strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn mins_ago(m: i64) -> String {
    let t = clock().timestamp() - jiff::SignedDuration::from_secs(m * 60);
    t.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// What the dev mock's switches say (its URL flags).
#[derive(Debug, Clone, Default)]
pub struct Switches {
    pub daemon_down: bool,
    pub not_set_up: bool,
    pub locked: bool,
    pub empty: bool,
    pub read_only: bool,
    pub key_changed: bool,
    pub wrong: bool,
    pub login: bool,
    /// `sync=`: in-sync (default), pending, offline, error, local, rollback,
    /// single-writer.
    pub sync: String,
    /// `known=nextcloud`: a machine not set up whose ewe.conf names a place
    /// (the unlock prompt's offer).
    pub known: Option<String>,
    /// `gate=good`: ewe Safe's SSH agent is on.
    pub agent: bool,
    /// The file becomes KDBX 4.1 at its next save (`upgrade_from`).
    pub upgrade: bool,
}

/// The dev mock's state.
#[derive(Debug)]
pub struct Mock {
    pub sw: Switches,
    pub items: Vec<Value>,
    pub deleted: Vec<Value>,
    pub settings: Value,
    /// The login keyring (`keyring=` in the dev mock: fine, broken, locked,
    /// none, safe); a repair makes a broken one fine.
    pub keyring: String,
}

/// The demo back end (a [`Transport`]).
pub struct Demo {
    pub dark: bool,
    pub state: Mutex<Mock>,
    /// Verbs that never answer (a "…ing" state held for a shot).
    pub hung: Vec<String>,
    /// What a scene set for its own answers: `cmd:<verb>` answers that
    /// verb, `tool:<name>` that tool (`ewe-cloud status`, `ewe-remote
    /// status` …), for every call.
    pub extra: std::collections::BTreeMap<String, Value>,
}

fn base(id: &str, kind: &str, title: &str) -> Value {
    json!({
        "id": id, "kind": kind, "title": title, "username": "", "urls": [], "apps": [],
        "tags": [], "folder": "", "has_password": false, "has_otp": false,
        "modified": iso(&clock()), "passkey": null, "ssh": null, "card": null, "address": null,
        "_notes": "",
    })
}

fn ssh_key(id: &str, title: &str, ty: &str, n: u32, last_used: Value) -> Value {
    let mut v = base(id, "ssh-key", title);
    v["ssh"] = json!({
        "public_key": format!("{} AAAAC3NzaC1lZDI1NTE5AAAAIMock{n}KeyForTheWindowOnlyXXXXXXXXXXXXXXXX {title}",
            if ty == "rsa" { "ssh-rsa" } else { "ssh-ed25519" }),
        "fingerprint": format!("SHA256:mock{n}Kp3zQ9xVt1bW7uYc2nRj8eLh5aGfD0sT4oM6iN"),
        "key_type": ty,
        "agent": true,
        "file": format!("~/.ssh/ewe-safe/key-mock{n}Kp3zQ9xVt1b.pub"),
        "last_used": last_used,
    });
    v
}

fn card(id: &str, title: &str, c: Value, extra: Value) -> Value {
    let mut v = base(id, "card", title);
    let number = crate::format::digits(c["number"].as_str().unwrap_or(""));
    let brand = c["brand"]
        .as_str()
        .filter(|b| !b.is_empty())
        .map(String::from)
        .unwrap_or_else(|| crate::format::brand_of(&number).to_string());
    v["card"] = json!({
        "brand": brand,
        "last4": if number.len() >= 10 { number[number.len() - 4..].to_string() } else { String::new() },
        "expiry": c["expiry"].as_str().unwrap_or(""),
        "holder": c["holder"].as_str().unwrap_or(""),
        "has_number": !number.is_empty(),
        "has_security_code": c.get("security_code").is_some(),
        "has_pin": c.get("pin").is_some(),
    });
    v["_card"] = c;
    merge(&mut v, extra);
    v
}

fn address(id: &str, title: &str, a: Value, extra: Value) -> Value {
    let mut v = base(id, "address", title);
    let s = |k: &str| a.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    v["address"] = json!({"name": s("full_name"), "line1": s("line1"), "city": s("city"), "country": s("country")});
    v["_address"] = a;
    merge(&mut v, extra);
    v
}

fn merge(v: &mut Value, extra: Value) {
    if let (Value::Object(m), Value::Object(e)) = (v, extra) {
        for (k, x) in e {
            m.insert(k, x);
        }
    }
}

/// An item as the daemon shows it: the mock's private fields left out.
fn public(v: &Value) -> Value {
    let mut v = v.clone();
    if let Value::Object(m) = &mut v {
        m.retain(|k, _| !k.starts_with('_'));
    }
    v
}

fn fail(error: &str, message: &str) -> Value {
    json!({"ok": false, "error": error, "message": message})
}

impl Demo {
    /// The dev mock as it is (`?mock=1`): locked, Sam's items.
    pub fn new(dark: bool) -> Demo {
        Demo::with(
            dark,
            Switches {
                locked: true,
                ..Switches::default()
            },
        )
    }

    pub fn with(dark: bool, sw: Switches) -> Demo {
        let fixture: Value = serde_json::from_str(ITEMS).unwrap_or_default();
        let mut items: Vec<Value> = fixture["items"].as_array().cloned().unwrap_or_default();
        let mut deleted: Vec<Value> = fixture["deleted"].as_array().cloned().unwrap_or_default();
        if sw.empty {
            items.clear();
            deleted.clear();
        } else {
            items.push(ssh_key(
                MOCK_SSH,
                "GitHub key",
                "ed25519",
                1,
                json!({"at": mins_ago(2), "program": "ssh (from git)"}),
            ));
            items.push(ssh_key(
                "0b6d2a1c-5556-4c3d-8e9f-0a1b2c3d4e01",
                "Work laptop",
                "ed25519",
                2,
                json!({"at": mins_ago(60 * 26), "program": "ssh"}),
            ));
            items.push(ssh_key(
                "0b6d2a1c-5557-4c3d-8e9f-0a1b2c3d4e01",
                "Azure DevOps",
                "rsa",
                3,
                Value::Null,
            ));
            items.push(card(
                MOCK_CARD,
                "Visa •• 4242",
                json!({"holder": "Sam Shepherd", "number": "4242424242424242", "expiry": "08/2029", "security_code": "123", "pin": "4321"}),
                json!({"tags": ["money"], "_notes": "Daily card. Bank: Ewe Bank."}),
            ));
            items.push(card(
                "0b6d2a1c-cccd-4c3d-8e9f-0a1b2c3d4e01",
                "Work Amex",
                json!({"holder": "Sam Shepherd", "number": "378282246310005", "expiry": "03/2027", "security_code": "1234"}),
                json!({"folder": "Work"}),
            ));
            items.push(card(
                "0b6d2a1c-ccce-4c3d-8e9f-0a1b2c3d4e01",
                "Old Mastercard",
                json!({"holder": "S Shepherd", "number": "5555555555554444", "expiry": "11/2024", "security_code": "321"}),
                json!({}),
            ));
            items.push(address(
                MOCK_ADDRESS,
                "Home",
                json!({"full_name": "Sam Shepherd", "line1": "12 Rustaveli Ave", "line2": "Flat 4", "city": "Tbilisi", "postal_code": "0108", "country": "GE", "phone": "+995 555 12 34 56", "email": "sam@example.org"}),
                json!({}),
            ));
            items.push(address(
                "0b6d2a1c-aaab-4c3d-8e9f-0a1b2c3d4e01",
                "Work",
                json!({"full_name": "Sam Shepherd", "organization": "Flock Ltd", "line1": "1 Hill Rd", "city": "Ewetown", "region": "Canterbury", "postal_code": "9012", "country": "NZ", "phone": "+64 21 000 001"}),
                json!({"folder": "Work"}),
            ));
        }
        let mut settings = json!({
            "lock_after_minutes": 0, "lock_on_screen_lock": false, "lock_on_sleep": false,
            "clipboard_clear_seconds": 30, "generator_length": 20, "generator_words": 5,
            "unlock_at_login": true, "confirm_cards": true,
        });
        if let Some(k) = &sw.known {
            settings["place"] = json!(k);
            settings["location"] = json!("ewe/safe/passwords.kdbx");
        }
        Demo {
            dark,
            state: Mutex::new(Mock {
                sw,
                items,
                deleted,
                settings,
                keyring: "fine".into(),
            }),
            hung: Vec::new(),
            extra: Default::default(),
        }
    }

    /// The answers a scene runs on (mock-shots.sh's query, `pre` and
    /// `over`/`wrap` lines for it).
    pub fn for_scene(scene: &str, dark: bool) -> Demo {
        let b = scene_base(scene);
        let mut d = Demo::with(dark, switches(scene));
        let offline = fail("offline", "The place can't be reached: no route.");
        match b {
            "loading" => d.hung.push("status".into()),
            "unlock-busy" | "prompt-unlock-busy" => d.hung.push("unlock".into()),
            "unlock-error" | "prompt-unlock-error" => {
                d.extra.insert("cmd:unlock".into(), offline);
            }
            "unlock-too-many" => {
                d.extra.insert(
                    "cmd:unlock".into(),
                    fail(
                        "too-many-tries",
                        "Too many wrong login passwords. Unlock with your master password once.",
                    ),
                );
            }
            "unlock-lock-line" => {
                let mut st = d.state.lock().expect("the demo's state");
                st.settings["lock_on_screen_lock"] = json!(true);
                st.settings["lock_on_sleep"] = json!(true);
                st.settings["lock_after_minutes"] = json!(15);
            }
            "item-login-empty" => {
                let mut st = d.state.lock().expect("the demo's state");
                let mut blank = base(BLANK, "login", "School portal");
                blank["modified"] = json!("2026-12-01T09:00:00Z");
                st.items.push(blank);
            }
            "toast-error" => {
                d.extra
                    .insert("cmd:copy".into(), fail("locked", "Safe is locked."));
            }
            _ => {}
        }
        crate::screens::demo_scene(&mut d, scene);
        d
    }

    /// The demo as the window's back end.
    pub fn api(self) -> Api {
        Api::stand_in(Arc::new(self))
    }

    fn sync(sw: &Switches) -> Value {
        let k = if sw.sync.is_empty() {
            "in-sync"
        } else {
            sw.sync.as_str()
        };
        let warn = matches!(k, "rollback" | "single-writer");
        json!({
            "state": if warn { "in-sync" } else { k },
            "last": mins_ago(2),
            "by_machine": "laptop",
            "pending": k == "pending",
            "warning": if warn { json!(k) } else { Value::Null },
        })
    }

    fn place(sw: &Switches) -> Value {
        json!({
            "kind": if sw.sync == "local" { "local" } else { "nextcloud" },
            "location": "ewe/safe/passwords.kdbx",
            "guarded": sw.sync != "single-writer",
        })
    }

    /// The one-time code the reference shots show (mock-shot.py pins it).
    fn otp() -> (String, u64) {
        ("284957".into(), 21)
    }

    /// `generate`, the reference shots' fixed rule (mock-shot.py): the
    /// first N of ten words, or character i = pool[(i × 37 + 11) mod len].
    fn generate(a: &Value) -> Value {
        const WORDS: [&str; 10] = [
            "amble", "crisp", "lantern", "oyster", "velvet", "harbor", "tundra", "quill", "mosaic",
            "ember",
        ];
        if let Some(n) = a.get("words").and_then(Value::as_u64) {
            let n = (n as usize).min(WORDS.len());
            return json!({"ok": true, "value": WORDS[..n].join("-"), "bits": (n as f64 * 12.9).round() as u64});
        }
        let mut pool = String::from("abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ");
        if a.get("no_digits").and_then(Value::as_bool) != Some(true) {
            pool.push_str("23456789");
        }
        if a.get("no_symbols").and_then(Value::as_bool) != Some(true) {
            pool.push_str("!#@$%&*");
        }
        let pool: Vec<char> = pool.chars().collect();
        let n = a.get("length").and_then(Value::as_u64).unwrap_or(20) as usize;
        let v: String = (0..n).map(|i| pool[(i * 37 + 11) % pool.len()]).collect();
        let bits = (n as f64 * (pool.len() as f64).log2()).round() as u64;
        json!({"ok": true, "value": v, "bits": bits})
    }

    /// The dev mock's answer to `verb`.
    pub fn answer(&self, verb: &str, a: &Value) -> Value {
        if let Some(v) = self.extra.get(&format!("cmd:{verb}")) {
            return v.clone();
        }
        if let Some(v) = crate::screens::demo(self, verb, a) {
            return v;
        }
        let mut st = self.state.lock().expect("the demo's state");
        let sw = st.sw.clone();
        if sw.daemon_down {
            return json!({"ok": false, "error": "daemon-unavailable", "message": "Safe's service isn't running (mock).", "hint": "systemctl --user start ewe-safe.socket"});
        }
        let s = |k: &str| a.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        const NEEDS_UNLOCK: &[&str] = &[
            "list", "search", "match", "show", "reveal", "copy", "add", "edit", "rm", "restore",
            "import", "confirm", "convert",
        ];
        if NEEDS_UNLOCK.contains(&verb) && sw.not_set_up {
            return fail("not-set-up", "There's no safe on this computer yet.");
        }
        if NEEDS_UNLOCK.contains(&verb) && sw.locked {
            return fail("locked", "Safe is locked.");
        }
        match verb {
            "ping" => json!({"ok": true, "pong": true}),
            "version" => json!({"ok": true, "version": "0.5.0-beta", "protocol": 1}),
            "status" => {
                let set_up = !sw.not_set_up;
                let mut v = json!({
                    "ok": true,
                    "set_up": set_up,
                    "locked": sw.locked,
                    "read_only": sw.read_only,
                    "place": if set_up { Demo::place(&sw) } else { Value::Null },
                    "unlock_methods": if sw.login { json!(["password", "login"]) } else { json!(["password"]) },
                    "login": {"enabled": sw.login, "session_open": sw.login},
                    "items": if sw.locked { Value::Null } else { json!(st.items.len()) },
                    "sync": if set_up { Demo::sync(&sw) } else { Value::Null },
                    "version": "0.5.0-beta",
                });
                if sw.read_only {
                    v["reasons"] = json!([
                        "2 items have a field Safe can't keep (from KeePassXC's browser add-on)."
                    ]);
                }
                if !set_up && let Some(k) = &sw.known {
                    v["offer"] = json!({"place": k, "location": "ewe/safe/passwords.kdbx"});
                }
                if sw.upgrade {
                    v["upgrade_from"] = json!("KDBX 3.1");
                }
                v
            }
            "summary" => {
                json!({"ok": true, "locked": sw.locked, "items": if sw.locked { Value::Null } else { json!(st.items.len()) }, "sync_state": "in-sync"})
            }
            "unlock" => {
                if sw.not_set_up && sw.known.is_none() {
                    return fail("not-set-up", "There's no safe on this computer yet.");
                }
                if let Some(lp) = a.get("login_password").and_then(Value::as_str) {
                    if !sw.login {
                        return fail("not-enabled", "Login unlock isn't set up on this computer.");
                    }
                    if lp != "login" {
                        return fail("wrong-key", "That login password doesn't open Safe.");
                    }
                } else {
                    if sw.wrong {
                        st.sw.wrong = false;
                        return fail("wrong-key", "That password doesn't open the safe.");
                    }
                    if sw.key_changed {
                        st.sw.key_changed = false;
                        return fail(
                            "key-changed",
                            "The master password was changed on another machine.",
                        );
                    }
                    if a.get("password").and_then(Value::as_str) != Some("mock") {
                        return fail("wrong-key", "That password doesn't open the safe.");
                    }
                }
                st.sw.locked = false;
                st.sw.not_set_up = false;
                json!({"ok": true, "items": st.items.len()})
            }
            "lock" => {
                st.sw.locked = true;
                json!({"ok": true, "locked": true})
            }
            "list" => {
                let from = if a.get("deleted").and_then(Value::as_bool) == Some(true) {
                    &st.deleted
                } else {
                    &st.items
                };
                let kind = s("kind");
                let tag = s("tag");
                let mut v: Vec<Value> = from
                    .iter()
                    .filter(|i| kind.is_empty() || i["kind"] == kind.as_str())
                    .filter(|i| {
                        tag.is_empty()
                            || i["tags"]
                                .as_array()
                                .is_some_and(|t| t.iter().any(|x| x == tag.as_str()))
                    })
                    .map(public)
                    .collect();
                v.sort_by(|x, y| {
                    let (a, b) = (
                        x["title"].as_str().unwrap_or(""),
                        y["title"].as_str().unwrap_or(""),
                    );
                    a.to_lowercase()
                        .cmp(&b.to_lowercase())
                        .then_with(|| a.cmp(b))
                });
                json!({"ok": true, "items": v})
            }
            "show" => {
                let id = s("id");
                let Some(i) = st
                    .items
                    .iter()
                    .chain(&st.deleted)
                    .find(|i| i["id"] == id.as_str())
                else {
                    return fail("not-found", &format!("No item {id}."));
                };
                let mut item = public(i);
                if i["kind"] == "address" {
                    let mut full = i["address"].clone();
                    merge(&mut full, i["_address"].clone());
                    item["address"] = full;
                }
                if i["kind"] == "login"
                    || a.get("reveal_notes").and_then(Value::as_bool) == Some(true)
                {
                    item["notes"] = i["_notes"].clone();
                }
                json!({"ok": true, "item": item})
            }
            "reveal" => {
                let id = s("id");
                let field = s("field");
                let Some(i) = st
                    .items
                    .iter()
                    .chain(&st.deleted)
                    .find(|i| i["id"] == id.as_str())
                else {
                    return fail("not-found", &format!("No item {id}."));
                };
                let ok = |v: &Value| json!({"ok": true, "value": v.as_str().unwrap_or("")});
                match field.as_str() {
                    "otp" => {
                        let (code, left) = Demo::otp();
                        json!({"ok": true, "value": code, "expires_in": left})
                    }
                    "password" => ok(&i["_password"]),
                    "username" => ok(&i["username"]),
                    "notes" => ok(&i["_notes"]),
                    "public_key" => ok(&i["ssh"]["public_key"]),
                    f if i["kind"] == "card" => match i["_card"].get(f).and_then(Value::as_str) {
                        Some(v) if !v.is_empty() => json!({"ok": true, "value": v}),
                        _ => fail("not-found", &format!("{id}: no such field.")),
                    },
                    f if i["kind"] == "address" => match i["_address"].get(f) {
                        Some(v) => ok(v),
                        None => fail("not-found", &format!("No field {f}.")),
                    },
                    f => fail("not-found", &format!("No field {f}.")),
                }
            }
            "copy" => {
                let id = s("id");
                if st
                    .items
                    .iter()
                    .chain(&st.deleted)
                    .any(|i| i["id"] == id.as_str())
                {
                    let secs = st.settings["clipboard_clear_seconds"].clone();
                    let secs = match a.get("clear_after") {
                        Some(c) if !c.is_null() => c.clone(),
                        _ => secs,
                    };
                    json!({"ok": true, "copied": true, "cleared_after": secs})
                } else {
                    fail("not-found", &format!("No item {id}."))
                }
            }
            "rm" => {
                let id = s("id");
                match st.items.iter().position(|i| i["id"] == id.as_str()) {
                    Some(n) => {
                        let i = st.items.remove(n);
                        st.deleted.push(i);
                        json!({"ok": true, "sync": Demo::sync(&sw)})
                    }
                    None => fail("not-found", &format!("No item {id}.")),
                }
            }
            "restore" => {
                let id = s("id");
                match st.deleted.iter().position(|i| i["id"] == id.as_str()) {
                    Some(n) => {
                        let i = st.deleted.remove(n);
                        st.items.push(i);
                        json!({"ok": true, "sync": Demo::sync(&sw)})
                    }
                    None => fail("not-found", &format!("No item {id}.")),
                }
            }
            "edit" => {
                let id = s("id");
                let Some(i) = st.items.iter_mut().find(|i| i["id"] == id.as_str()) else {
                    return fail("not-found", &format!("No item {id}."));
                };
                if a.get("remove_passkey").and_then(Value::as_bool) == Some(true) {
                    i["passkey"] = Value::Null;
                    if let Some(t) = i["tags"].as_array_mut() {
                        t.retain(|x| x != "Passkey");
                    }
                }
                for k in ["title", "username"] {
                    if let Some(v) = a.get(k) {
                        i[k] = v.clone();
                    }
                }
                if let Some(v) = a.get("password_value") {
                    i["_password"] = v.clone();
                }
                if let Some(v) = a.get("notes") {
                    i["_notes"] = v.clone();
                }
                i["modified"] = json!(iso(&clock()));
                json!({"ok": true, "sync": Demo::sync(&sw)})
            }
            "sync" => json!({"ok": true, "sync": Demo::sync(&sw)}),
            "place" => json!({"ok": true, "place": Demo::place(&sw), "sync": Demo::sync(&sw)}),
            "ssh-status" => json!({
                "ok": true, "enabled": sw.agent, "confirm": "once", "listening": true,
                "keys": st.items.iter().filter(|i| i["kind"] == "ssh-key").count(),
                "locked": sw.locked, "points_here": false,
            }),
            "ssh-hosts" => json!({"ok": true, "hosts": [
                {"alias": "github.com", "host_name": null, "user": "git", "port": null, "source": "ewe",
                 "key": {"item_id": MOCK_SSH, "title": "GitHub key"}, "service": "github", "agent": null},
                {"alias": "work", "host_name": "work.example.com", "user": "sam", "port": null, "source": "ewe", "key": null, "agent": "~/.1password/agent.sock"},
                {"alias": "dev-vm", "host_name": "20.61.14.2", "user": "azureuser", "port": null, "source": "ewe",
                 "key": {"item_id": "0b6d2a1c-5556-4c3d-8e9f-0a1b2c3d4e01", "title": "Work laptop"}, "agent": null},
            ]}),
            "generate" => Demo::generate(a),
            _ => fail("bad-request", &format!("There is no verb \"{verb}\".")),
        }
    }

    /// The dev mock's answers for the window's own tools (a scene's own
    /// first: `extra["tool:<name>"]`).
    pub fn tool_answer(&self, name: &str) -> Value {
        if let Some(v) = self.extra.get(&format!("tool:{name}")) {
            return v.clone();
        }
        let st = self.state.lock().expect("the demo's state");
        match name {
            "settings_get" => json!({"ok": true, "settings": st.settings}),
            "settings_set" => json!({"ok": true}),
            "passwords_provider" => json!({"ok": true, "provider": "1password"}),
            "cloud_status" => {
                json!({"ok": true, "signed_in": true, "server": "https://cloud.example.org", "user": "sam", "display_name": "Sam"})
            }
            "window_classes" => {
                json!({"ok": true, "classes": ["code", "discord", "firefox", "kitty", "slack", "steam"]})
            }
            _ => json!({"ok": true}),
        }
    }
}

impl Transport for Demo {
    fn call(&self, verb: &str, args: Value, _wait: Duration) -> Value {
        let mut args = args;
        let v = self.answer(verb, &args);
        safe_client::scrub(&mut args);
        v
    }

    fn tool(&self, name: &str, _args: &Value) -> Value {
        self.tool_answer(name)
    }

    fn check_login(&self, password: &Secret) -> Value {
        if password.expose() == "login" {
            json!({"ok": true})
        } else {
            fail("wrong-key", "That isn't your login password.")
        }
    }

    fn hangs(&self, verb: &str) -> bool {
        self.hung.iter().any(|h| h == verb)
    }
}

// ── scenes ──────────────────────────────────────────────────────────────

/// A scene's name without its `-w<width>` size.
pub fn scene_base(scene: &str) -> &str {
    match scene.rsplit_once("-w") {
        Some((b, w)) if !w.is_empty() && w.chars().all(|c| c.is_ascii_digit()) => b,
        _ => scene,
    }
}

/// The dev mock's switches for a scene (its query in mock-shots.sh).
pub fn switches(scene: &str) -> Switches {
    let b = scene_base(scene);
    let unlocked = b.starts_with("main")
        || b.starts_with("item")
        || b.starts_with("toast")
        || (b.starts_with("prompt-confirm") && b != "prompt-confirm-error");
    let mut sw = Switches {
        locked: !unlocked,
        ..Switches::default()
    };
    match b {
        "daemon-unavailable" | "daemon-unavailable-details" | "prompt-unlock-down" => {
            sw.daemon_down = true
        }
        "unlock-login"
        | "unlock-login-master"
        | "unlock-too-many"
        | "prompt-unlock-login"
        | "prompt-confirm-login" => sw.login = true,
        "unlock-key-changed" | "prompt-unlock-key-changed" => sw.key_changed = true,
        "unlock-upgrade" => sw.upgrade = true,
        "prompt-unlock-offer" => {
            sw.not_set_up = true;
            sw.known = Some("nextcloud".into());
        }
        "prompt-unlock-no-safe" => sw.not_set_up = true,
        "prompt-unlock-local" => sw.sync = "local".into(),
        "main-empty"
        | "main-empty-logins"
        | "main-empty-cards"
        | "main-trash-empty"
        | "main-ssh-keys-empty" => sw.empty = true,
        "main-readonly" => sw.read_only = true,
        "main-sync-pending" => sw.sync = "pending".into(),
        "main-sync-offline" => sw.sync = "offline".into(),
        "main-sync-error" => sw.sync = "error".into(),
        "main-sync-local" => sw.sync = "local".into(),
        "main-sync-attention" => sw.sync = "rollback".into(),
        "item-ssh-key-agent" => sw.agent = true,
        _ => {}
    }
    sw
}

/// The fixture's id of the item titled `title` (any case).
fn id_of(title: &str) -> Option<String> {
    let fixture: Value = serde_json::from_str(ITEMS).ok()?;
    fixture["items"]
        .as_array()?
        .iter()
        .chain(fixture["deleted"].as_array()?.iter())
        .find(|i| {
            i["title"].as_str().map(str::to_lowercase).as_deref() == Some(&title.to_lowercase())
        })
        .and_then(|i| i["id"].as_str().map(String::from))
}

/// The window set up as the scene's reference shot had it before its steps
/// (the dev mock's `arrange`: the view, the filter, the selection).
pub fn scene_start(s: &mut Safe, scene: &str) -> Task<Message> {
    use crate::back::Kind;
    let b = scene_base(scene).to_string();
    // a prompt's caller's arguments (devmock.js `launch_args`)
    if b.starts_with("prompt-confirm") {
        let reason = if b == "prompt-confirm-generic" {
            String::new()
        } else {
            "Type your password to fill Visa •• 4242 on shop.com".to_string()
        };
        s.launch.confirm = Some(reason.clone());
        s.mode = crate::launch::Mode::Confirm(reason);
    }
    if b.starts_with("prompt-approve") {
        let all = b == "prompt-approve-all";
        let not_system = all || b == "prompt-approve-not-system";
        let a = crate::launch::Approve {
            app: "ssh (from git)".into(),
            key: "GitHub key".into(),
            path: if not_system {
                "/home/sam/.local/bin/ssh (not a system program), started by /usr/bin/git".into()
            } else {
                "/usr/bin/ssh, started by /usr/bin/git".into()
            },
            system: !not_system,
            host: if all || b == "prompt-approve-host" || b == "prompt-approve-forwarded" {
                "github.com".into()
            } else {
                String::new()
            },
            forwarded: all || b == "prompt-approve-forwarded",
            once: b == "prompt-approve",
        };
        s.launch.approve = Some(a.clone());
        s.mode = crate::launch::Mode::Approve(a);
    }
    let ui = &mut s.cx.ui;
    let kind = |k: Kind| Filter::kind(k);
    match b.as_str() {
        "main-logins" | "main-empty-logins" => ui.pick(kind(Kind::Login)),
        "main-notes" => ui.pick(kind(Kind::Note)),
        "main-cards" | "main-empty-cards" => ui.pick(kind(Kind::Card)),
        "main-addresses" => ui.pick(kind(Kind::Address)),
        "main-tag" => ui.pick(Filter {
            tag: "work".into(),
            ..Filter::default()
        }),
        "main-folder" => ui.pick(Filter {
            folder: "From KeePass".into(),
            ..Filter::default()
        }),
        "main-trash" | "main-trash-empty" | "item-trash" => ui.pick(Filter::trash()),
        "main-ssh-keys-empty" => ui.pick(kind(Kind::SshKey)),
        "main-search-empty-narrowed" => {
            ui.pick(kind(Kind::Login));
            ui.query = "zzqx".into();
        }
        "main-search" => ui.query = "git".into(),
        "main-search-empty" => ui.query = "zzqx".into(),
        // SSH keys → New (the list of SSH keys, the form in the item column)
        b if b.starts_with("ssh-key-new") && b != "ssh-key-new-sheet" => {
            ui.pick(kind(Kind::SshKey))
        }
        "connect-pick-key" => ui.pick(kind(Kind::SshKey)),
        // the page a scene opens on: its screen mounts with the first answers
        b if b.starts_with("import") => ui.go(View::Import),
        b if b.starts_with("settings") => ui.go(View::Settings),
        b if crate::screens::ssh::demo::ours(b) => ui.go(View::Ssh),
        _ => {}
    }
    // Setup's first step
    ui.setup_step = crate::screens::setup::scene_step(&b).map(String::from);
    let select = match b.as_str() {
        "item-login"
        | "item-login-revealed"
        | "item-login-end"
        | "item-passkey-remove"
        | "item-menu"
        | "toast-copied" => id_of("github"),
        "item-login-plain" | "toast-error" | "toast-trash" => id_of("discord"),
        "item-login-empty" => Some(BLANK.into()),
        "item-note" => id_of("home wi-fi"),
        "item-note-lines" => id_of("github recovery codes"),
        "item-card" | "item-card-revealed" => Some(MOCK_CARD.into()),
        "item-card-expired" => Some("0b6d2a1c-ccce-4c3d-8e9f-0a1b2c3d4e01".into()),
        "item-address" => Some(MOCK_ADDRESS.into()),
        "item-ssh-key" | "item-ssh-key-agent" => {
            ui.pick(kind(Kind::SshKey));
            Some(MOCK_SSH.into())
        }
        "connect-pick-key" => Some(MOCK_SSH.into()),
        "item-trash" => id_of("old forum"),
        _ => None,
    };
    if let Some(id) = select {
        ui.selected = Some(id);
        // `__shot.detail()`: the item column, also in a narrow window
        ui.detail = true;
    }
    // the reference shots ran their steps 0.6 s after the page was ready
    after(Duration::from_millis(600), Message::Shot) // ewe-lint: allow(raw-duration)
}

/// The scene's steps once the window has its answers (what the reference
/// shot typed and clicked), then each screen's own.
pub fn scene(s: &mut Safe, scene_name: &str) -> Task<Message> {
    use crate::parts::detail::Msg as D;
    use crate::screens::{ScreenMsg, items, unlock};
    let b = scene_base(scene_name).to_string();
    let mut steps: Vec<Message> = Vec::new();
    let typed = |pw: &str| {
        Message::Screen(ScreenMsg::Unlock(unlock::Msg::Input(Secret::new(
            pw.into(),
        ))))
    };
    let submit = || Message::Screen(ScreenMsg::Unlock(unlock::Msg::Submit));
    let detail = |m: D| Message::Screen(ScreenMsg::Items(items::Msg::Detail(m)));
    match b.as_str() {
        "daemon-unavailable-details" => steps.push(Message::ToggleDetails),
        "unlock-typed" | "prompt-unlock-typed" => steps.push(typed("correct-horse")),
        "unlock-shown" => {
            steps.push(typed("correct-horse"));
            steps.push(Message::Screen(ScreenMsg::Unlock(unlock::Msg::ToggleShow)));
        }
        "unlock-wrong" | "prompt-unlock-wrong" | "unlock-too-many" => {
            steps.push(typed("nope"));
            steps.push(submit());
        }
        "unlock-busy"
        | "prompt-unlock-busy"
        | "unlock-error"
        | "prompt-unlock-error"
        | "unlock-key-changed"
        | "prompt-unlock-key-changed" => {
            steps.push(typed("mock"));
            steps.push(submit());
        }
        "unlock-login-master" => {
            steps.push(Message::Screen(ScreenMsg::Unlock(unlock::Msg::ToggleMode)))
        }
        "main-new-menu" => steps.push(Message::Screen(ScreenMsg::Items(items::Msg::NewPressed))),
        "item-login-revealed" => steps.push(detail(D::Reveal("password".into()))),
        "item-card-revealed" => steps.push(detail(D::Reveal("number".into()))),
        "item-passkey-remove" => steps.push(detail(D::Unkey(true))),
        "item-menu" => steps.push(detail(D::Menu(true))),
        "toast-copied" | "toast-error" => steps.push(detail(D::Copy("password".into()))),
        "toast-trash" => steps.push(detail(D::Trash)),
        "item-login-end" => steps.push(Message::Screen(ScreenMsg::Items(items::Msg::ScrollEnd))),
        _ => {}
    }
    let mut tasks: Vec<Task<Message>> = steps.into_iter().map(|m| s.update(m)).collect();
    let name = scene_name.to_string();
    tasks.push(s.screens.scene(&mut s.cx, &name));
    Task::batch(tasks)
}

/// A scene's steps, `gap` apart, after `wait`: what the reference shot
/// clicked and typed, each answered before the next (the demo answers at
/// once).
pub fn steps(wait: Duration, gap: Duration, msgs: Vec<Message>) -> Task<Message> {
    crate::screens::batch(
        msgs.into_iter()
            .enumerate()
            .map(|(i, m)| after(wait + gap * i as u32, m)),
    )
}

/// A scene's scroll (or focus) once more at 1.2, 2.2 and 3.2 s: a widget
/// operation sent before the window's first layout reaches nothing (a slow
/// start in a busy cage), and the same scroll again changes nothing.
pub fn again(m: Message) -> Task<Message> {
    let s = Duration::from_millis(1200); // ewe-lint: allow(raw-duration)
    let gap = Duration::from_millis(1000); // ewe-lint: allow(raw-duration)
    steps(s, gap, vec![m.clone(), m.clone(), m])
}

/// The demo has no event stream: after a change the daemon would send
/// `changed` (and the window would read the items again); the demo's
/// window gets it here. Nothing for the real daemon, whose event comes.
pub fn echo_changed(cx: &crate::cx::Cx, changed: bool) -> Task<Message> {
    if cx.demo && changed {
        Task::done(Message::Event(crate::back::events::Event::Safe(
            crate::back::events::SafeEvent::Changed,
        )))
    } else {
        Task::none()
    }
}

/// Every verb's arguments with the secrets wiped: what a recorder may keep.
pub fn wiped(mut args: Value) -> Value {
    safe_client::scrub(&mut args);
    args
}
