//! SshConnect.svelte: connect to a service (GATE.md S24, S28) — three steps
//! on one sheet. 1. Key: a new key (recommended; RSA for Azure DevOps) or one
//! you have. 2. Add it there: the public key with Copy, the steps, Open
//! <service> (in ewe browser); a server: its address and Open a terminal
//! (ssh-copy-id); a cloud VM: its address when it is ready; GitHub and
//! GitLab: also sign Git commits with it. 3. Check: `ssh-test`, and what to
//! do next. `cx.ui.connect` = {service?, key?}: without a service, pick one
//! first. Nothing secret: a public key, names and addresses.

use std::fmt;

use ewe::iced::widget::{Column, column, container, row, space};
use ewe::prelude::*;
use ewe::theme::Text as TextClass;
use ewe::widget::{StepState, Variant, button, checkbox, icon_button, select, step, step_indicator, text_field};
use serde_json::Value;

use crate::app::Message;
use crate::parts::{kit, layer};
use crate::parts::kit::Choice;
use crate::back::{ConnectArgs, Item, Reply};
use crate::cx::{Connect, Cx};
use crate::format;

use super::host_edit::fields_row;
use super::look;
use super::words::{bad_alias, group_icon, group_label};

/// What a service asks for besides the key (SshConnect.svelte `FIELDS`).
struct Field {
    k: &'static str,
    label: &'static str,
    optional: bool,
    placeholder: &'static str,
    help: &'static str,
}

fn fields_of(svc: &str, needs: &[String], server: bool) -> Vec<Field> {
    match svc {
        "gitlab" => vec![Field {
            k: "host",
            label: "GitLab server",
            optional: true,
            placeholder: "gitlab.com",
            help: "Only for your own GitLab. Empty means gitlab.com.",
        }],
        "gitea" => vec![Field {
            k: "host",
            label: "Server",
            optional: false,
            placeholder: "git.example.org",
            help: "The address of your Gitea or Forgejo.",
        }],
        "azure-devops" => vec![Field {
            k: "org",
            label: "Organization",
            optional: true,
            placeholder: "my-company",
            help: "The name in dev.azure.com/my-company. ewe Safe then opens the right page.",
        }],
        _ => needs
            .iter()
            .filter(|n| !server && n.as_str() != "user")
            .map(|n| Field {
                k: if n == "host" { "host" } else if n == "org" { "org" } else { "alias" },
                label: if n == "host" { "Server" } else { "Organization" },
                optional: false,
                placeholder: "",
                help: "",
            })
            .collect(),
    }
}

fn sign_hint(svc: &str) -> &'static str {
    match svc {
        "github" => {
            "GitHub shows them as Verified when you add the key there once more, with Key type: Signing Key."
        }
        "gitlab" => "On GitLab, keep Usage type: Authentication & Signing.",
        _ => "Others see that your commits really come from you.",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict {
    pub alias: String,
    pub yours: bool,
    pub title: String,
}

/// What `ssh-connect` was asked for: what follows a yes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum After {
    /// Continue on step 1.
    Next,
    /// Use this name / Use this key instead.
    Retry,
    /// Open a terminal (a server).
    Terminal,
}

#[derive(Debug, Default)]
pub struct State {
    pub id: u64,
    pub from: Connect,
    pub svc: String,
    pub step: u8,
    /// "new" | "mine"
    pub way: String,
    pub key_id: String,
    pub title: String,
    pub host: String,
    pub org: String,
    pub user: String,
    pub port: String,
    pub alias: String,
    /// "connect" | "test" | "save" | "open"
    pub busy: &'static str,
    pub err: String,
    pub conflict: Option<Conflict>,
    pub second: String,
    /// `ssh-connect`'s reply.
    pub done: Option<Value>,
    pub saved: String,
    pub terminal: bool,
    pub copied: bool,
    /// `ssh-test`'s reply.
    pub test: Option<Value>,
    /// "What ssh said" is open.
    pub said: bool,
    pub sign_on: bool,
    pub sign_busy: bool,
    pub sign_ask: bool,
    pub sign_email: String,
    pub sign_error: String,
}

#[derive(Debug, Clone)]
pub enum Msg {
    Services(u64, Reply, Reply, Reply),
    Choose(String),
    Back,
    Way(String),
    Key(KeyOpt),
    Title(String),
    Field(&'static str, String),
    Next,
    Prev(u8),
    Connected(u64, After, Reply),
    Second(String),
    UseName,
    UseKey,
    OpenTerminal,
    Copy,
    Copied(u64, bool, Reply),
    OpenPage,
    Opened(u64, Reply),
    SaveAddress,
    Saved(u64, String, Reply),
    ToggleSign,
    SignEmail(String),
    SignSave,
    Signed(u64, bool, Reply),
    Check,
    Checked(u64, Reply),
    Said,
    CopyHint(String),
    Close,
}

fn m(msg: Msg) -> Message {
    super::m(super::Msg::Connect(msg))
}

/// A key to pick: "GitHub key · Ed25519 · SHA256:mock1Kp3zQ9x…".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyOpt {
    pub id: String,
    pub label: String,
}

impl fmt::Display for KeyOpt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.label)
    }
}

fn key_info(k: &Item) -> String {
    let (ty, fp) = k
        .ssh
        .as_ref()
        .map(|x| (x.key_type.as_str(), x.fingerprint.as_str()))
        .unwrap_or(("", ""));
    format!("{} · {}", format::key_type_name(ty), format::short_fp(fp))
}

fn svc<'a>(cx: &'a Cx, id: &str) -> Option<&'a Value> {
    cx.ssh
        .services
        .as_array()?
        .iter()
        .find(|s| s.get("service").and_then(Value::as_str) == Some(id))
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

fn group<'a>(cx: &'a Cx, c: &State) -> &'a str {
    svc(cx, &c.svc).map(|v| s(v, "group")).unwrap_or("")
}

fn rsa_only(cx: &Cx, c: &State) -> bool {
    svc(cx, &c.svc).is_some_and(|v| s(v, "key_type") == "rsa")
}

/// The keys this service takes (Azure DevOps: RSA only).
fn usable(cx: &Cx, rsa: bool) -> Vec<&Item> {
    super::keys(cx)
        .into_iter()
        .filter(|k| !rsa || k.ssh.as_ref().is_some_and(|x| x.key_type == "rsa"))
        .collect()
}

/// The key in use: the one connect made or used, else the one picked.
fn item_id(c: &State) -> String {
    match &c.done {
        Some(d) if !s(d, "item_id").is_empty() => s(d, "item_id").to_string(),
        _ if c.way == "mine" => c.key_id.clone(),
        _ => String::new(),
    }
}

/// The sheet opens (SshConnect's onMount): the catalogue when it isn't there
/// yet, then the service.
pub fn open(id: u64, from: &Connect, cx: &mut Cx) -> (State, Task<Message>) {
    let mut c = State {
        id,
        from: from.clone(),
        svc: from.service.clone().unwrap_or_default(),
        step: 1,
        way: if from.key.is_some() { "mine".into() } else { "new".into() },
        key_id: from.key.clone().unwrap_or_default(),
        ..State::default()
    };
    let loaded = cx.ssh.services.as_array().is_some_and(|a| !a.is_empty());
    if loaded {
        if !c.svc.is_empty() {
            let sv = c.svc.clone();
            choose(&mut c, cx, &sv);
        }
        return (c, Task::none());
    }
    let api = cx.api.clone();
    let t = Task::perform(
        async move {
            let st = api.ssh_status().await;
            let h = api.ssh_hosts().await;
            let sv = api.ssh_services().await;
            (st, h, sv)
        },
        move |(st, h, sv)| m(Msg::Services(id, st, h, sv)),
    );
    (c, t)
}

/// A service picked: step 1, its title and fields, a key it takes.
fn choose(c: &mut State, cx: &Cx, id: &str) {
    let Some(sv) = svc(cx, id).cloned() else {
        return;
    };
    c.svc = id.to_string();
    c.step = 1;
    c.err.clear();
    c.title = if id == "server" {
        "My server".into()
    } else {
        s(&sv, "name").to_string()
    };
    c.host.clear();
    c.org.clear();
    c.port.clear();
    c.alias.clear();
    let user = s(&sv, "user");
    c.user = if s(&sv, "group") == "cloud" && user != "your name" {
        user.to_string()
    } else {
        String::new()
    };
    let ok = usable(cx, s(&sv, "key_type") == "rsa");
    if !ok.iter().any(|k| k.id == c.key_id) {
        // the key this service's host uses already, else one named after it
        let there = cx.ssh.hosts.as_array().and_then(|hs| {
            hs.iter()
                .find(|h| s(h, "service") == id && !h["key"].is_null())
                .map(|h| s(&h["key"], "item_id").to_string())
        });
        let name = s(&sv, "name").to_lowercase();
        c.key_id = ok
            .iter()
            .find(|k| Some(&k.id) == there.as_ref())
            .or_else(|| ok.iter().find(|k| k.title.to_lowercase().contains(&name)))
            .or(ok.first())
            .map(|k| k.id.clone())
            .unwrap_or_default();
        if c.key_id.is_empty() {
            c.way = "new".into();
        }
    }
}

fn field_mut<'a>(c: &'a mut State, k: &str) -> &'a mut String {
    match k {
        "host" => &mut c.host,
        "org" => &mut c.org,
        "user" => &mut c.user,
        "port" => &mut c.port,
        _ => &mut c.alias,
    }
}

fn field_ref<'a>(c: &'a State, k: &str) -> &'a str {
    match k {
        "host" => &c.host,
        "org" => &c.org,
        "user" => &c.user,
        "port" => &c.port,
        _ => &c.alias,
    }
}

/// `ssh-connect` with the sheet's fields (`alias`, `replace`: a retry).
fn connect(c: &mut State, cx: &mut Cx, after: After, alias: Option<String>, replace: Option<bool>) -> Task<Message> {
    if c.busy == "connect" {
        return Task::none();
    }
    let Some(sv) = svc(cx, &c.svc).cloned() else {
        return Task::none();
    };
    c.err.clear();
    c.conflict = None;
    c.busy = "connect";
    cx.busy = "ssh-connect";
    let server = s(&sv, "group") == "server";
    let iid = item_id(c);
    let title = c.title.trim();
    let args = ConnectArgs {
        service: c.svc.clone(),
        key: (!iid.is_empty()).then(|| iid.clone()),
        title: iid
            .is_empty()
            .then(|| if title.is_empty() { s(&sv, "name").to_string() } else { title.to_string() }),
        host: Some(c.host.trim().to_string()),
        user: server.then(|| c.user.trim().to_string()),
        port: if server { c.port.trim().parse().ok() } else { None },
        alias,
        org: Some(c.org.trim().to_string()),
        replace,
        sign: None,
        // a server: ewe Safe opens the terminal (ssh-copy-id); else the page
        // opens when the person presses Open
        no_open: Some(!server),
    };
    let id = c.id;
    let api = cx.api.clone();
    Task::perform(async move { api.ssh_connect(args).await }, move |r| {
        m(Msg::Connected(id, after, r))
    })
}

fn reload() -> Task<Message> {
    Task::done(super::m(super::Msg::Reload))
}

/// The update; the bool: the sheet closes.
pub fn update(c: &mut State, cx: &mut Cx, msg: Msg) -> (Task<Message>, bool) {
    let none = (Task::none(), false);
    // every answer of an earlier sheet lands nowhere
    let stale = |id: u64, c: &State| id != c.id;
    match msg {
        Msg::Services(id, st, h, sv) => {
            if stale(id, c) {
                return none;
            }
            if st.ok() {
                cx.ssh.status = st.0;
            }
            if h.ok() {
                cx.ssh.hosts = h.get("hosts").clone();
            }
            if sv.ok() {
                cx.ssh.services = sv.get("services").clone();
            }
            if !c.svc.is_empty() {
                let sv = c.svc.clone();
                choose(c, cx, &sv);
            }
            none
        }
        Msg::Choose(id) => {
            choose(c, cx, &id);
            none
        }
        Msg::Back => {
            c.svc.clear();
            none
        }
        Msg::Way(w) => {
            c.way = w;
            c.conflict = None;
            c.err.clear();
            none
        }
        Msg::Key(k) => {
            c.key_id = k.id;
            none
        }
        Msg::Title(t) => {
            c.title = t;
            none
        }
        Msg::Field(k, v) => {
            *field_mut(c, k) = v;
            none
        }
        Msg::Next => {
            c.err.clear();
            let Some(sv) = svc(cx, &c.svc).cloned() else {
                return none;
            };
            let server = s(&sv, "group") == "server";
            if c.step == 1 {
                if c.way == "mine" && c.key_id.is_empty() {
                    c.err = "Pick a key.".into();
                    return none;
                }
                let needs: Vec<String> = sv["needs"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|n| n.as_str().map(String::from))
                    .collect();
                for x in fields_of(&c.svc, &needs, server) {
                    if !x.optional && field_ref(c, x.k).trim().is_empty() {
                        c.err = format!("{}: this is needed.", x.label);
                        return none;
                    }
                }
                if server || c.done.is_some() {
                    c.step = 2;
                    return none;
                }
                (connect(c, cx, After::Next, None, None), false)
            } else if c.step == 2 {
                if server && c.done.is_none() {
                    c.err = "Open a terminal first, and put the key on the server.".into();
                    return none;
                }
                c.step = 3;
                none
            } else {
                none
            }
        }
        Msg::Prev(n) => {
            c.step = n;
            none
        }
        Msg::Connected(id, after, r) => {
            if cx.busy == "ssh-connect" {
                cx.busy = "";
            }
            if stale(id, c) {
                return none;
            }
            c.busy = "";
            cx.take(&r);
            if !r.ok() {
                if r.error() == "conflict" {
                    let sv_host = svc(cx, &c.svc).map(|v| s(v, "host").to_string()).unwrap_or_default();
                    let a = r
                        .get("alias")
                        .as_str()
                        .map(String::from)
                        .unwrap_or_else(|| if c.host.trim().is_empty() { sv_host } else { c.host.trim().to_string() });
                    let message = r.message().unwrap_or("");
                    let yours = cx.ssh.hosts.as_array().is_some_and(|hs| {
                        hs.iter().any(|h| s(h, "alias") == a && s(h, "source") == "yours")
                    }) || message.to_lowercase().contains("yourself");
                    let title = message
                        .split_once("uses the key ")
                        .and_then(|(_, rest)| rest.split_once(". "))
                        .map(|(t, _)| t.to_string())
                        .unwrap_or_default();
                    c.conflict = Some(Conflict { alias: a, yours, title });
                    c.second = format!("{}-2", c.svc);
                } else {
                    c.err = r.message().unwrap_or("ewe Safe couldn’t do that.").to_string();
                }
                return none;
            }
            let item = s(&r.0, "item_id").to_string();
            c.sign_on = cx
                .ssh
                .status
                .get("signing")
                .and_then(|x| x.get("item_id"))
                .and_then(Value::as_str)
                == Some(item.as_str());
            c.done = Some(r.0);
            let server = group(cx, c) == "server";
            match after {
                After::Next => c.step = 2,
                After::Retry if c.step == 1 => c.step = 2,
                After::Retry | After::Terminal if server => c.terminal = true,
                _ => {}
            }
            // the keys (a new one) and the page
            (Task::batch([crate::demo::echo_changed(cx, true), reload()]), false)
        }
        Msg::Second(v) => {
            c.second = v;
            none
        }
        Msg::UseName => {
            let a = c.second.trim().to_string();
            if a.is_empty() || bad_alias(&a) {
                c.err = "A name can’t be empty, or have a space, *, ? or !.".into();
                return none;
            }
            (connect(c, cx, After::Retry, Some(a), None), false)
        }
        Msg::UseKey => (connect(c, cx, After::Retry, None, Some(true)), false),
        Msg::OpenTerminal => {
            if c.host.trim().is_empty() || c.user.trim().is_empty() {
                c.err = "Type the server’s address and your user name on it.".into();
                return none;
            }
            let p = c.port.trim();
            if !p.is_empty() && !p.parse::<u64>().is_ok_and(|n| (1..65536).contains(&n)) {
                c.err = "The port is a number from 1 to 65535.".into();
                return none;
            }
            (connect(c, cx, After::Terminal, None, None), false)
        }
        Msg::Copy => (copy(c, cx, false), false),
        Msg::Copied(id, then_open, r) => {
            if stale(id, c) {
                return none;
            }
            c.copied = r.ok();
            // no key to copy (copyKey returned early): nothing to say
            let skipped = r.get("skipped") == &Value::Bool(true);
            if !r.ok() && !skipped {
                c.err = r.message().unwrap_or("Couldn’t copy.").to_string();
            }
            if then_open {
                let page = page_of(c, cx);
                let id = c.id;
                let api = cx.api.clone();
                return (
                    Task::perform(async move { api.open_page(page).await }, move |r| m(Msg::Opened(id, r))),
                    false,
                );
            }
            none
        }
        Msg::OpenPage => {
            if c.busy == "open" {
                return none;
            }
            c.busy = "open";
            (copy(c, cx, true), false)
        }
        Msg::Opened(id, r) => {
            if stale(id, c) {
                return none;
            }
            c.busy = "";
            let name = svc(cx, &c.svc).map(|v| s(v, "name").to_string()).unwrap_or_default();
            if !r.ok() {
                c.err = r
                    .message()
                    .map(String::from)
                    .unwrap_or_else(|| format!("Couldn’t open {name}."));
            } else {
                cx.say(
                    format!("Opened {name}. Your public key is copied: paste it there."),
                    "external-link",
                    Some(6000),
                );
            }
            none
        }
        Msg::SaveAddress => {
            if c.busy == "save" {
                return none;
            }
            let a = if c.alias.trim().is_empty() {
                c.host.trim().to_string()
            } else {
                c.alias.trim().to_string()
            };
            if c.host.trim().is_empty() {
                c.err = "Type the address of your VM.".into();
                return none;
            }
            if bad_alias(&a) {
                c.err = "A name can’t have a space, *, ? or !.".into();
                return none;
            }
            c.busy = "save";
            c.err.clear();
            cx.busy = "ssh-host-set";
            let (host, user, key) = (c.host.trim().to_string(), c.user.trim().to_string(), item_id(c));
            let id = c.id;
            let api = cx.api.clone();
            let alias = a.clone();
            (
                Task::perform(
                    async move {
                        api.ssh_host_set(alias, Some(host), Some(user), None, (!key.is_empty()).then_some(key), false)
                            .await
                    },
                    move |r| m(Msg::Saved(id, a.clone(), r)),
                ),
                false,
            )
        }
        Msg::Saved(id, a, r) => {
            if cx.busy == "ssh-host-set" {
                cx.busy = "";
            }
            if stale(id, c) {
                return none;
            }
            c.busy = "";
            cx.take(&r);
            if !r.ok() {
                c.err = r.message().unwrap_or("Couldn’t save the address.").to_string();
                return none;
            }
            c.saved = a;
            (reload(), false)
        }
        Msg::ToggleSign => {
            if c.sign_busy {
                return none;
            }
            let on = !c.sign_on;
            c.sign_busy = true;
            c.sign_error.clear();
            (sign(c, cx, on, None), false)
        }
        Msg::SignEmail(e) => {
            c.sign_email = e;
            none
        }
        Msg::SignSave => {
            if c.sign_busy {
                return none;
            }
            if !c.sign_email.contains('@') {
                c.sign_error = "Type the email you use in Git.".into();
                return none;
            }
            c.sign_busy = true;
            c.sign_error.clear();
            let email = c.sign_email.trim().to_string();
            (sign(c, cx, true, Some(email)), false)
        }
        Msg::Signed(id, on, r) => {
            if cx.busy == "ssh-sign" {
                cx.busy = "";
            }
            if stale(id, c) {
                return none;
            }
            c.sign_busy = false;
            if r.ok() {
                c.sign_on = on;
                c.sign_ask = false;
                c.sign_email.clear();
                c.sign_error.clear();
                return (reload(), false);
            }
            let message = r.message().unwrap_or("").to_string();
            if on && message.to_lowercase().contains("email") && !c.sign_ask {
                c.sign_ask = true;
            } else {
                c.sign_error = if message.is_empty() {
                    if on { "Couldn’t turn it on." } else { "Couldn’t change it." }.to_string()
                } else {
                    message
                };
            }
            none
        }
        Msg::Check => {
            if c.busy == "test" {
                return none;
            }
            let Some(target) = target(c) else {
                return none;
            };
            c.busy = "test";
            c.test = None;
            c.said = false;
            let key = item_id(c);
            let id = c.id;
            let api = cx.api.clone();
            (
                Task::perform(
                    async move { api.ssh_test(target, (!key.is_empty()).then_some(key)).await },
                    move |r| m(Msg::Checked(id, r)),
                ),
                false,
            )
        }
        Msg::Checked(id, r) => {
            if stale(id, c) {
                return none;
            }
            c.busy = "";
            c.test = Some(r.0);
            none
        }
        Msg::Said => {
            c.said = !c.said;
            none
        }
        Msg::CopyHint(t) => {
            // the git address to use (no secret: 0.5.3 put it on the
            // clipboard from the page too)
            cx.say("Copied.", "clipboard-copy", None);
            (ewe::iced::clipboard::write(t), false)
        }
        Msg::Close => {
            cx.ui.connect = None;
            (Task::none(), true)
        }
    }
}

fn page_of(c: &State, cx: &Cx) -> String {
    match &c.done {
        Some(d) if !s(d, "page").is_empty() => s(d, "page").to_string(),
        _ => svc(cx, &c.svc).map(|v| s(v, "page").to_string()).unwrap_or_default(),
    }
}

fn target(c: &State) -> Option<String> {
    match &c.done {
        Some(d) if !s(d, "alias").is_empty() => Some(s(d, "alias").to_string()),
        _ if !c.saved.is_empty() => Some(c.saved.clone()),
        _ => None,
    }
}

/// The public key onto the clipboard (the daemon's `copy`, kept: `clear_after` 0).
fn copy(c: &mut State, cx: &mut Cx, then_open: bool) -> Task<Message> {
    let iid = item_id(c);
    if iid.is_empty() {
        return if then_open {
            Task::done(m(Msg::Copied(
                c.id,
                true,
                Reply(serde_json::json!({"ok": false, "skipped": true})),
            )))
        } else {
            Task::none()
        };
    }
    let id = c.id;
    let api = cx.api.clone();
    Task::perform(
        async move { api.copy(iid, "public_key".into(), Some(0)).await },
        move |r| m(Msg::Copied(id, then_open, r)),
    )
}

fn sign(c: &mut State, cx: &mut Cx, on: bool, email: Option<String>) -> Task<Message> {
    cx.busy = "ssh-sign";
    let iid = item_id(c);
    let id = c.id;
    let api = cx.api.clone();
    Task::perform(
        async move {
            if on {
                api.ssh_sign(Some(iid), email, false).await
            } else {
                api.ssh_sign(None, None, true).await
            }
        },
        move |r| m(Msg::Signed(id, on, r)),
    )
}

// ── the view ────────────────────────────────────────────────────────────

/// The service cards (`.safe-services`): three to a line (two ≤ 640px).
pub fn services_grid<'a>(cx: &'a Cx, on_pick: impl Fn(String) -> Message, connected: bool) -> Element<'a, Message> {
    let s_ = ewe::theme::tokens().size;
    let per = if cx.tier().narrow { 2 } else { 3 };
    let list: Vec<&Value> = cx.ssh.services.as_array().into_iter().flatten().collect();
    let ro = cx.read_only();
    let mut col = Column::new().spacing(s_.space_s).width(Length::Fill);
    for chunk in list.chunks(per) {
        let mut line = row![].spacing(s_.space_s);
        for sv in chunk {
            let id = s(sv, "service").to_string();
            let is_connected = connected
                && cx.ssh.hosts.as_array().is_some_and(|hs| {
                    hs.iter().any(|h| s(h, "service") == id && !h["key"].is_null())
                });
            let on = (!ro || !connected).then(|| on_pick(id.clone()));
            line = line.push(container(service_card(sv, is_connected, on)).width(Length::FillPortion(1)));
        }
        for _ in chunk.len()..per {
            line = line.push(space().width(Length::FillPortion(1)));
        }
        col = col.push(line);
    }
    col.into()
}

/// A service card (`.ewe-card--interactive.ewe-card--compact.safe-service`).
fn service_card<'a>(sv: &Value, connected: bool, on: Option<Message>) -> Element<'a, Message> {
    let t = ewe::theme::tokens();
    let s_ = t.size;
    let g = s(sv, "group").to_string();
    let lead = container(icon(group_icon(&g)).px(s_.icon_md).class(TextClass::Secondary))
        .center(s_.control_lg)
        .class(ewe::theme::Container::Tile { accent: false });
    let sub: Element<'a, Message> = if connected {
        row![
            icon("circle-check").px(s_.icon_xs).class(TextClass::Tone(Tone::Success)),
            crate::parts::kit::xs("Connected").class(TextClass::Muted)
        ]
        .spacing(s_.space_xs)
        .align_y(Alignment::Center)
        .into()
    } else {
        crate::parts::kit::xs(group_label(&g)).class(TextClass::Muted).into()
    };
    let texts = column![
        crate::parts::kit::md(s(sv, "name").to_string())
            .font(crate::parts::kit::sans(ewe::iced::font::Weight::Medium))
            .class(TextClass::Primary),
        sub
    ]
    .spacing(s_.space_xxs)
    .width(Length::Fill);
    let disabled = on.is_none();
    let b = ewe::iced::widget::button(row![lead, texts].spacing(s_.space_s).align_y(Alignment::Center))
        // border-box: the 1px edge inside the CSS padding
        .padding(s_.space_s + s_.space_xs + t.shape.border_1)
        .width(Length::Fill)
        .on_press_maybe(on.clone())
        .class(ewe::theme::Button::Custom(Box::new(move |_theme, status| {
            let t = ewe::theme::tokens();
            let c = t.color;
            let bg = match status {
                _ if disabled => c.surface_raised,
                ewe::iced::widget::button::Status::Hovered => c.surface_hover,
                ewe::iced::widget::button::Status::Pressed => c.surface_pressed,
                _ => c.surface_raised,
            };
            ewe::iced::widget::button::Style {
                background: Some(ewe::iced::Background::Color(ewe::theme::color(bg))),
                text_color: ewe::theme::color(if disabled { c.text_disabled } else { c.text_primary }),
                border: ewe::iced::Border {
                    color: ewe::theme::color(c.border_subtle),
                    width: t.shape.border_1,
                    radius: t.shape.rounded.into(),
                },
                ..Default::default()
            }
        })));
    ewe::focus::focusable(b)
        .on_activate_maybe(on)
        .ring(ewe::focus::Ring::Outside)
        .radius(t.shape.rounded)
        .into()
}

/// The sheet.
pub fn view<'a>(c: &'a State, cx: &'a Cx) -> Element<'a, Message> {
    let s_ = ewe::theme::tokens().size;
    let mut body: Vec<Element<'a, Message>> = Vec::new();
    let mut foot: Vec<Element<'a, Message>> = Vec::new();
    let sv = svc(cx, &c.svc);
    let keys = super::keys(cx);
    let iid = item_id(c);
    let item = keys.iter().find(|k| k.id == iid).copied();
    let title = match sv {
        None => "Connect".to_string(),
        Some(v) if s(v, "group") == "server" => "Connect to a server".to_string(),
        Some(v) => format!("Connect to {}", s(v, "name")),
    };
    let Some(sv) = sv else {
        // pick a service
        let from_key = c.from.key.as_ref().and_then(|k| keys.iter().find(|i| &i.id == k));
        body.push(kit::secondary(match from_key {
            Some(i) => format!("Where do you want to use {}?", i.title),
            None => "Where do you want to connect? Pick a place.".to_string(),
        }));
        if cx.ssh.services.as_array().is_some_and(|a| !a.is_empty()) {
            body.push(services_grid(cx, |id| m(Msg::Choose(id)), false));
        } else {
            body.push(look::result(None, "", "Loading…"));
        }
        foot.push(look::foot_button("Cancel", Some(m(Msg::Close))));
        return layer::sheet("link", title, body, foot, m(Msg::Close));
    };
    let name = s(sv, "name").to_string();
    let server = s(sv, "group") == "server";
    let cloud = s(sv, "group") == "cloud";
    let rsa = rsa_only(cx, c);
    let labels = [
        "Key".to_string(),
        if server {
            "Put it on the server".to_string()
        } else {
            format!("Add it to {name}")
        },
        "Check".to_string(),
    ];
    let steps = labels.iter().enumerate().map(|(n, l)| {
        let n = n as u8 + 1;
        step(
            l.clone(),
            if c.step > n {
                StepState::Done
            } else if c.step == n {
                StepState::Current
            } else {
                StepState::Upcoming
            },
        )
    });
    body.push(step_indicator(steps).into());
    match c.step {
        1 => {
            let use_ = usable(cx, rsa);
            let mut col = Column::new().spacing(s_.space_s).width(Length::Fill);
            col = col.push(
                Choice::plain(
                    "A new key (recommended)",
                    if rsa {
                        format!("{name} takes only RSA keys, so ewe Safe makes an RSA key.")
                    } else {
                        format!("One key just for {name}. ewe Safe makes it and keeps it.")
                    },
                )
                .selected(c.way == "new")
                .view(Some(m(Msg::Way("new".into())))),
            );
            if c.way == "new" {
                col = col.push(
                    text_field(name.clone(), c.title.as_str())
                        .label("Name of the key")
                        .on_input(|t| m(Msg::Title(t)))
                        .on_submit(m(Msg::Next)),
                );
            }
            col = col.push(
                Choice::plain(
                    "A key you have",
                    if !use_.is_empty() {
                        "Use a key that is in ewe Safe already."
                    } else if rsa {
                        "You have no RSA key in ewe Safe yet."
                    } else {
                        "You have no SSH key in ewe Safe yet."
                    },
                )
                .selected(c.way == "mine")
                .disabled(use_.is_empty())
                .view(Some(m(Msg::Way("mine".into())))),
            );
            if c.way == "mine" && !use_.is_empty() {
                let opts: Vec<KeyOpt> = use_
                    .iter()
                    .map(|k| KeyOpt {
                        id: k.id.clone(),
                        label: format!("{} · {}", k.title, key_info(k)),
                    })
                    .collect();
                let chosen = opts.iter().find(|o| o.id == c.key_id).cloned();
                col = col.push(select(opts, chosen).label("Key").on_change(|k| m(Msg::Key(k))));
            }
            body.push(col.into());
            let needs: Vec<String> = sv["needs"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|n| n.as_str().map(String::from))
                .collect();
            for x in fields_of(&c.svc, &needs, server) {
                let k = x.k;
                let mut f = text_field(x.placeholder, field_ref(c, x.k))
                    .label(x.label)
                    .optional(x.optional)
                    .mono(true)
                    .on_input(move |v| m(Msg::Field(k, v)))
                    .on_submit(m(Msg::Next));
                if !x.help.is_empty() {
                    f = f.helper(x.help);
                }
                body.push(f.into());
            }
            problems(c, &mut body);
            if c.from.service.is_none() {
                foot.push(
                    button("Back")
                        .icon("chevron-left")
                        .variant(Variant::Ghost)
                        .on_press(m(Msg::Back))
                        .into(),
                );
            }
            foot.push(look::foot_button("Cancel", Some(m(Msg::Close))));
            let busy = c.busy == "connect";
            foot.push(
                button(if busy {
                    if c.way == "new" && c.done.is_none() {
                        "Making the key…"
                    } else {
                        "Saving…"
                    }
                } else {
                    "Continue"
                })
                .primary()
                .on_press_maybe((!busy).then(|| m(Msg::Next)))
                .into(),
            );
        }
        2 => {
            let pubkey = c
                .done
                .as_ref()
                .map(|d| s(&d["ssh"], "public_key").to_string())
                .filter(|p| !p.is_empty())
                .or_else(|| item.and_then(|i| i.ssh.as_ref()).map(|x| x.public_key.clone()))
                .unwrap_or_default();
            let steps: Vec<String> = c
                .done
                .as_ref()
                .and_then(|d| d["steps"].as_array().cloned())
                .or_else(|| sv["steps"].as_array().cloned())
                .unwrap_or_default()
                .iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect();
            if server {
                body.push(kit::secondary(
                    "ewe Safe opens a terminal that puts your public key on the server. You need your password for the server once.",
                ));
                let locked = c.done.is_some();
                let tf = |ph: &'a str, label: &'a str, v: &'a str, k: &'static str| -> Element<'a, Message> {
                    let mut f = text_field(ph, v).label(label).mono(true);
                    if !locked {
                        f = f.on_input(move |x| m(Msg::Field(k, x)));
                    }
                    f.into()
                };
                body.push(fields_row(
                    tf("server.example.org", "Address", &c.host, "host"),
                    tf("sam", "User", &c.user, "user"),
                    tf("22", "Port", &c.port, "port"),
                ));
                if !pubkey.is_empty() {
                    body.push(key_block(c, item, pubkey));
                }
                body.push(look::numbered(&steps));
                let busy = c.busy == "connect";
                body.push(
                    row![
                        button(if busy {
                            "Opening…"
                        } else if c.terminal {
                            "Open the terminal again"
                        } else {
                            "Open a terminal"
                        })
                        .icon("square-terminal")
                        .primary()
                        .on_press_maybe((!busy).then(|| m(Msg::OpenTerminal)))
                    ]
                    .into(),
                );
                if c.terminal {
                    body.push(look::note(
                        "circle-check",
                        kit::caption(
                            "A terminal opened. Type your password for the server there. When it says the key was added, come back and press Continue.",
                        ),
                    ));
                }
                problems(c, &mut body);
            } else {
                if !pubkey.is_empty() {
                    body.push(key_block(c, item, pubkey));
                }
                body.push(look::numbered(&steps));
                if !page_of(c, cx).is_empty() {
                    body.push(
                        row![
                            button(format!("Open {name}"))
                                .icon("external-link")
                                .primary()
                                .on_press_maybe((c.busy != "open").then(|| m(Msg::OpenPage)))
                        ]
                        .into(),
                    );
                }
                if cloud {
                    let saved = !c.saved.is_empty();
                    let tf = |ph: String, label: &'a str, v: &'a str, k: &'static str, opt: bool| -> Element<'a, Message> {
                        let mut f = text_field(ph, v).label(label).optional(opt).mono(true);
                        if !saved {
                            f = f.on_input(move |x| m(Msg::Field(k, x)));
                        }
                        f.into()
                    };
                    let user_ph = match s(sv, "user") {
                        "" => "sam".to_string(),
                        u => u.to_string(),
                    };
                    let mut col = Column::new().spacing(s_.space_s).width(Length::Fill);
                    col = col.push(kit::label("When your VM is ready"));
                    col = col.push(kit::caption(
                        "Add its address, and ssh knows which key to use. You can do this later in Hosts too.",
                    ));
                    col = col.push(fields_row(
                        tf("20.61.14.2".into(), "Address", &c.host, "host", true),
                        tf(user_ph, "User", &c.user, "user", false),
                        tf("my-vm".into(), "Name", &c.alias, "alias", true),
                    ));
                    if saved {
                        col = col.push(look::note(
                            "circle-check",
                            row![
                                crate::parts::kit::xs("Saved. Use it with: ").class(TextClass::Muted),
                                crate::parts::kit::xs(format!("ssh {}", c.saved))
                                    .font(ewe::font::MONO)
                                    .class(TextClass::Muted)
                            ],
                        ));
                    } else {
                        let busy = c.busy == "save";
                        col = col.push(row![
                            button(if busy { "Saving…" } else { "Save the address" })
                                .size(ControlSize::Sm)
                                .on_press_maybe((!busy && !c.host.trim().is_empty()).then(|| m(Msg::SaveAddress)))
                        ]);
                    }
                    body.push(col.into());
                }
                if sv.get("signing").and_then(Value::as_bool) == Some(true) {
                    let mut col = Column::new().spacing(s_.space_s).width(Length::Fill);
                    let on = (!c.sign_busy && !iid.is_empty()).then_some(|_| m(Msg::ToggleSign));
                    col = col.push(
                        checkbox("Also sign my Git commits with this key", c.sign_on)
                            .description(sign_hint(&c.svc))
                            .on_toggle_maybe(on),
                    );
                    if c.sign_ask {
                        col = col.push(
                            column![
                                kit::label("Your Git email"),
                                row![
                                    container(
                                        text_field("you@example.org", c.sign_email.as_str())
                                            .on_input(|e| m(Msg::SignEmail(e)))
                                            .on_submit(m(Msg::SignSave))
                                    )
                                    .width(Length::Fill),
                                    button("Save").on_press_maybe((!c.sign_busy).then(|| m(Msg::SignSave)))
                                ]
                                .spacing(s_.space_s)
                                .align_y(Alignment::Center),
                                kit::caption(format!(
                                    "Git puts this email on your signed commits. Use the one {name} knows."
                                ))
                            ]
                            .spacing(s_.space_xs),
                        );
                    }
                    if !c.sign_error.is_empty() {
                        col = col.push(kit::error_line(c.sign_error.clone()));
                    }
                    body.push(col.into());
                }
                problems(c, &mut body);
            }
            if server && c.done.is_none() {
                foot.push(
                    button("Back")
                        .icon("chevron-left")
                        .variant(Variant::Ghost)
                        .on_press(m(Msg::Prev(1)))
                        .into(),
                );
            }
            foot.push(
                button("Continue")
                    .primary()
                    .on_press_maybe((!(server && c.done.is_none())).then(|| m(Msg::Next)))
                    .into(),
            );
        }
        _ => {
            match target(c) {
                Some(t) => {
                    body.push(
                        row![
                            crate::parts::kit::md("ewe Safe connects to ").class(TextClass::Secondary),
                            crate::parts::kit::md(t.clone()).font(ewe::font::MONO).class(TextClass::Secondary),
                            crate::parts::kit::md(" the way ssh does, to see that the key works.")
                                .class(TextClass::Secondary)
                        ]
                        .wrap()
                        .into(),
                    );
                    let busy = c.busy == "test";
                    body.push(
                        row![
                            button(if busy {
                                "Checking…"
                            } else if c.test.is_some() {
                                "Check again"
                            } else {
                                "Check"
                            })
                            .icon("plug")
                            .primary()
                            .autofocus(true)
                            .on_press_maybe((!busy).then(|| m(Msg::Check)))
                        ]
                        .into(),
                    );
                    // the answer's place (an empty live region still takes its gap)
                    body.push(match &c.test {
                        Some(test) => test_alert(c, test, &name, server),
                        None => space().width(Length::Fill).into(),
                    });
                    if let Some(d) = &c.done {
                        let hint = s(d, "remote_hint");
                        if !hint.is_empty() {
                            let mut col = Column::new().spacing(s_.space_s).width(Length::Fill);
                            col = col.push(kit::label("In git, use addresses like this"));
                            col = col.push(look::pubkey(
                                hint.to_string(),
                                icon_button("copy", "Copy the address")
                                    .variant(ewe::theme::IconVariant::Ghost)
                                    .size(ControlSize::Sm)
                                    .on_press(m(Msg::CopyHint(hint.to_string())))
                                    .into(),
                            ));
                            let alias = s(d, "alias");
                            let host = s(sv, "host");
                            if !alias.is_empty() && !host.is_empty() && alias != host {
                                col = col.push(kit::caption(format!(
                                    "{alias} is your second {name} account. Use this name instead of {host}."
                                )));
                            }
                            body.push(col.into());
                        }
                    }
                }
                None => {
                    body.push(look::gate_line(
                        "info",
                        None,
                        "Add your VM’s address first (step 2). You can also check it later in Hosts.",
                    ));
                }
            }
            foot.push(
                button("Back")
                    .icon("chevron-left")
                    .variant(Variant::Ghost)
                    .on_press(m(Msg::Prev(2)))
                    .into(),
            );
            foot.push(button("Done").primary().on_press(m(Msg::Close)).into());
        }
    }
    layer::sheet("link", title, body, foot, m(Msg::Close))
}

/// "Your public key · GitHub key", the key with Copy, the line under it.
fn key_block<'a>(c: &'a State, item: Option<&'a Item>, pubkey: String) -> Element<'a, Message> {
    let s_ = ewe::theme::tokens().size;
    let label = match item {
        Some(i) => format!("Your public key · {}", i.title),
        None => "Your public key".to_string(),
    };
    column![
        kit::label(label),
        look::pubkey(
            pubkey,
            button(if c.copied { "Copied" } else { "Copy" })
                .icon(if c.copied { "check" } else { "copy" })
                .size(ControlSize::Sm)
                .on_press(m(Msg::Copy))
                .into(),
        ),
        kit::caption("This part is safe to share. The private key stays in ewe Safe.")
    ]
    .spacing(s_.space_s)
    .into()
}

/// The check's answer: connected, what to do next, what ssh said.
fn test_alert<'a>(c: &'a State, test: &'a Value, name: &str, server: bool) -> Element<'a, Message> {
    let s_ = ewe::theme::tokens().size;
    let ok = test.get("ok").and_then(Value::as_bool) == Some(true);
    let changed = s(test, "host_key") == "changed";
    let connected = test.get("connected").and_then(Value::as_bool) == Some(true);
    let tone = if !ok {
        Tone::Warning
    } else if changed {
        Tone::Danger
    } else if connected {
        Tone::Success
    } else {
        Tone::Warning
    };
    let glyph = match tone {
        Tone::Success => "circle-check",
        Tone::Danger => "shield-alert",
        _ => "circle-alert",
    };
    let mut parts: Vec<Element<'a, Message>> = Vec::new();
    if ok && !connected && !changed {
        parts.push(kit::alert_desc(if server {
            "Did the terminal say the key was added? Then check again.".to_string()
        } else {
            format!("Did you add the key on the {name} page? Then check again.")
        }));
    }
    let detail = s(test, "detail");
    if !detail.is_empty() {
        let summary = ewe::iced::widget::button(
            row![
                icon(if c.said { "chevron-down" } else { "chevron-right" })
                    .px(s_.icon_xs)
                    .class(TextClass::Secondary),
                crate::parts::kit::xs("What ssh said").class(TextClass::Secondary)
            ]
            .spacing(s_.space_xxs)
            .align_y(Alignment::Center),
        )
        .padding(0)
        .class(ewe::theme::Button::Link { quiet: true })
        .on_press(m(Msg::Said));
        let mut col = column![summary].spacing(s_.space_xs).width(Length::Fill);
        if c.said {
            col = col.push(look::detail_text(detail.to_string()));
        }
        parts.push(col.into());
    }
    let message = test
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("The check didn’t run.")
        .to_string();
    kit::alert(tone, glyph, message, parts, Vec::new())
}

/// The conflict and the error line under step 1 (or 2).
fn problems<'a>(c: &'a State, body: &mut Vec<Element<'a, Message>>) {
    let s_ = ewe::theme::tokens().size;
    if let Some(k) = &c.conflict {
        let title = if k.yours {
            format!("You set up {} yourself", k.alias)
        } else if !k.title.is_empty() {
            format!("{} already uses the key {}", k.alias, k.title)
        } else {
            format!("{} already uses another key", k.alias)
        };
        let desc = if k.yours {
            "It is in your own lines in ~/.ssh/config, and ewe Safe doesn’t change them. Give this connection its own name:"
        } else {
            "Use this key for it instead. Or, for a second account, give this one its own name:"
        };
        let busy = c.busy == "connect";
        let mut parts: Vec<Element<'a, Message>> = vec![
            kit::alert_desc(desc.to_string()),
            container(
                row![
                    container(
                        text_field("", c.second.as_str())
                            .size(ControlSize::Sm)
                            .mono(true)
                            .on_input(|v| m(Msg::Second(v)))
                            .on_submit(m(Msg::UseName))
                    )
                    .width(Length::Fill),
                    button("Use this name")
                        .size(ControlSize::Sm)
                        .on_press_maybe((!busy).then(|| m(Msg::UseName)))
                ]
                .spacing(s_.space_s)
                .align_y(Alignment::Center),
            )
            .padding(Padding {
                top: s_.space_xs,
                ..Padding::ZERO
            })
            .into(),
        ];
        let mut actions = Vec::new();
        if !k.yours {
            actions.push(
                button("Use this key instead")
                    .size(ControlSize::Sm)
                    .on_press_maybe((!busy).then(|| m(Msg::UseKey)))
                    .into(),
            );
        }
        let _ = &mut parts;
        body.push(kit::alert(Tone::Warning, "triangle-alert", title, parts, actions));
    }
    if !c.err.is_empty() {
        body.push(kit::error_line(c.err.clone()));
    }
}
