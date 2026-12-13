//! Ssh.svelte (docs/GATE.md S28) — the SSH page, in the settings-page
//! grammar: one scroll with the gate (is ewe Safe the agent every ssh asks?
//! on, off, what still goes elsewhere), Connect (the services), your keys,
//! the hosts ssh knows, your ewe computers, and where all this lives — and
//! its sheets: SshConnect ([`connect`], also from an SSH key's Connect…),
//! SshTakeover ([`takeover`]), SshHostEdit ([`host_edit`]), SshKeyNew
//! ([`key_new`], also in the item column). Turning the agent off, removing a
//! host and the Git email ask in a dialog. **The ssh slice.**
//!
//! - **Secrets**: a key file's text (read by `api.ssh_add`, ≤ 1 MiB) and its
//!   passphrase ([`key_new`]); the takeover's passphrases ([`takeover`]).
//!   Each is a `Secret`, moved into its one request, wiped on lock and when
//!   its form goes ([`forget`]). Nothing else here is secret (public keys,
//!   names, addresses).
//! - **Late answers land nowhere**: every answer carries the number of the
//!   load, the sheet or the check it belongs to; the lock bumps them all.
//! - **No double submission**: the gate's verbs (enable, disable, a host's
//!   removal, signing, takeover, connect) are refused while one runs.

pub mod connect;
pub mod demo;
pub mod host_edit;
pub mod key_new;
pub mod look;
pub mod takeover;
pub mod words;

use std::collections::BTreeMap;
use std::time::Duration;

use ewe::iced::advanced::widget::operation::{Outcome, Scrollable};
use ewe::iced::advanced::widget::{Id as WidgetId, Operation};
use ewe::iced::widget::operation::{self as op, AbsoluteOffset, RelativeOffset};
use ewe::iced::widget::{Column, Id, column, container, row, scrollable, space};
use ewe::iced::{Rectangle, Vector};
use ewe::prelude::*;
use ewe::theme::Text as TextClass;
use ewe::widget::{
    MenuAt, Placement, Segment, Variant, badge, button, icon_button, menu, menu_at, menu_item, segmented, tag,
};
use serde_json::Value;

use crate::app::{Message, after};
use crate::back::{Item, Kind, Reply};
use crate::cx::{Connect, Cx, Editing, Filter, View};
use crate::demo::Demo;
use crate::format::{and_list, count, host_line, last_used, short_fp};
use crate::parts::kit::{self, md};
use crate::screens::{Layers, ScreenMsg, Showing};

use words::{CONFIRMS, Gate, GateKind};

/// The page's ⋯ menus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MenuOf {
    Gate,
    Key(String),
    Host(String),
}

/// A host's Check: running (its number), or answered.
#[derive(Debug, Clone, PartialEq)]
pub enum Check {
    Busy(u64),
    Done(Value),
}

/// "Your Git email" (signing needs it).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignAsk {
    pub item: String,
    pub title: String,
    pub email: String,
    pub error: String,
    pub busy: bool,
}

#[derive(Debug, Default)]
pub struct State {
    /// The page is on screen (its `$effect` ran).
    pub on_page: bool,
    /// `cx.changes` when the page last read the SSH facts.
    pub seen: u64,
    /// Numbers every load, sheet, form and check; the lock bumps it.
    pub seq: u64,
    /// The load in flight (its answer is the one that counts).
    pub load: u64,
    /// The page scrolled (the line under its title).
    pub scrolled: bool,
    /// The approval choice before Turn on.
    pub choice: String,
    pub checks: BTreeMap<String, Check>,
    pub menu: Option<MenuOf>,
    pub host_edit: Option<host_edit::State>,
    /// The host to remove (its alias).
    pub removing: Option<String>,
    pub turning_off: bool,
    pub sign_ask: Option<SignAsk>,
    pub connect: Option<connect::State>,
    pub takeover: Option<takeover::State>,
    /// SshKeyNew where it shows (`None`: nowhere).
    pub key_at: Option<key_new::Mount>,
    pub key: key_new::State,
    /// A scene's computers (the demo has no `ewe-remote`).
    pub remote_pinned: bool,
    /// Answers numbered below this were asked before the last lock.
    pub floor: u64,
}

#[derive(Debug, Clone)]
pub enum Msg {
    /// `ssh-status`, `ssh-hosts`, `ssh-services`, `ewe-remote status` (load n).
    Loaded(u64, Box<(Reply, Reply, Option<Reply>, Option<Reply>)>),
    /// Read the SSH facts again (after a change).
    Reload,
    Scrolled(bool),
    Choice(String),
    TurnOn,
    SetConfirm(String),
    Enabled(u64, bool, Reply),
    Menu(Option<MenuOf>),
    TurnOffAsk,
    TurnOff,
    Disabled(u64, Reply),
    CopyKey(String, String),
    Copied(String, Reply),
    Connect(connect::Msg),
    OpenConnect(Connect),
    Sign(String, String, bool),
    Signed(u64, String, String, bool, Reply),
    SignEmail(String),
    SignSubmit,
    SignedEmail(u64, String, Reply),
    ShowItem(String),
    Check(String),
    Checked(String, u64, Reply),
    Terminal(String),
    RemoteTerminal(String),
    Tooled(&'static str, Reply),
    HostAdd,
    HostEdit(String),
    Host(host_edit::Msg),
    RemoveAsk(String),
    Remove,
    Removed(u64, String, Reply),
    OpenTakeover,
    Takeover(takeover::Msg),
    Import,
    NewKey(String),
    Key(key_new::Msg),
    /// Close the open dialog.
    CloseDialog,
    /// A scene: a section at the top of the page, or its end.
    ScrollTo(&'static str),
    ScrolledBy(f32),
    ScrollEnd,
    /// A scene's computers (`ewe-remote` in the demo).
    Pin(Box<Value>),
}

pub fn m(msg: Msg) -> Message {
    Message::Screen(ScreenMsg::Ssh(msg))
}

pub fn page_id() -> Id {
    Id::new("safe-ssh-page")
}

fn section_id(name: &str) -> WidgetId {
    WidgetId::from(format!("safe-ssh-section-{name}"))
}

fn more_id(of: &MenuOf) -> Id {
    match of {
        MenuOf::Gate => Id::new("safe-ssh-more-gate"),
        MenuOf::Key(k) => Id::from(format!("safe-ssh-more-key-{k}")),
        MenuOf::Host(h) => Id::from(format!("safe-ssh-more-host-{h}")),
    }
}

/// Every SSH key, by title (Ssh.svelte's `keys`).
pub fn keys(cx: &Cx) -> Vec<&Item> {
    let mut v: Vec<&Item> = cx.items.iter().filter(|i| i.kind == Kind::SshKey).collect();
    v.sort_by(|a, b| {
        a.title
            .to_lowercase()
            .cmp(&b.title.to_lowercase())
            .then_with(|| a.title.cmp(&b.title))
    });
    v
}

fn hosts(cx: &Cx) -> Vec<&Value> {
    cx.ssh.hosts.as_array().into_iter().flatten().collect()
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

fn next(st: &mut State) -> u64 {
    st.seq += 1;
    st.seq
}

/// `safe.loadSsh({remote})`: the agent, the hosts, the catalogue (once), and
/// your ewe computers.
fn load(st: &mut State, cx: &Cx, remote: bool) -> Task<Message> {
    let n = next(st);
    st.load = n;
    let api = cx.api.clone();
    let services = !cx.ssh.services.as_array().is_some_and(|a| !a.is_empty());
    Task::perform(
        async move {
            let status = api.ssh_status().await;
            let hosts = api.ssh_hosts().await;
            let sv = if services { Some(api.ssh_services().await) } else { None };
            let rm = if remote { Some(api.remote_status().await) } else { None };
            (status, hosts, sv, rm)
        },
        move |r| m(Msg::Loaded(n, Box::new(r))),
    )
}

/// The gate's verbs run one at a time.
fn gate_busy(cx: &Cx) -> bool {
    matches!(
        cx.busy,
        "ssh-enable" | "ssh-disable" | "ssh-host-remove" | "ssh-sign" | "ssh-takeover" | "ssh-connect" | "ssh-host-set"
    )
}

fn done_busy(cx: &mut Cx, verb: &str) {
    if cx.busy == verb {
        cx.busy = "";
    }
}

pub fn update(st: &mut State, cx: &mut Cx, msg: Msg) -> Task<Message> {
    match msg {
        Msg::Loaded(n, r) => {
            if n != st.load {
                return Task::none();
            }
            let (status, hosts, services, remote) = *r;
            if status.ok() {
                cx.ssh.status = status.0;
            }
            if hosts.ok() {
                cx.ssh.hosts = hosts.get("hosts").clone();
            }
            if let Some(sv) = services
                && sv.ok()
            {
                cx.ssh.services = sv.get("services").clone();
            }
            if let Some(rm) = remote
                && !st.remote_pinned
            {
                cx.ssh.remote = if rm.ok() { rm.0 } else { Value::Null };
            }
            Task::none()
        }
        Msg::Reload => load(st, cx, false),
        Msg::Scrolled(v) => {
            st.scrolled = v;
            Task::none()
        }
        Msg::Choice(c) => {
            st.choice = c;
            Task::none()
        }
        Msg::TurnOn => enable(st, cx, st.choice.clone(), true),
        Msg::SetConfirm(c) => {
            if Some(c.as_str()) == cx.ssh.status.get("confirm").and_then(Value::as_str) {
                return Task::none();
            }
            enable(st, cx, c, false)
        }
        Msg::Enabled(n, turn_on, r) => {
            done_busy(cx, "ssh-enable");
            if n < st.seq_floor() {
                return Task::none();
            }
            cx.take(&r);
            if r.ok() {
                if turn_on {
                    cx.say("ewe Safe is your SSH agent now.", "circle-check", None);
                }
                load(st, cx, false)
            } else {
                let words = r.message().map(String::from).unwrap_or_else(|| {
                    if turn_on { "Couldn’t turn it on." } else { "Couldn’t change it." }.to_string()
                });
                cx.say(words, "circle-alert", if turn_on { Some(7000) } else { None });
                Task::none()
            }
        }
        Msg::Menu(of) => {
            st.menu = of;
            Task::none()
        }
        Msg::TurnOffAsk => {
            st.menu = None;
            st.turning_off = true;
            Task::none()
        }
        Msg::TurnOff => {
            st.turning_off = false;
            if gate_busy(cx) {
                return Task::none();
            }
            cx.busy = "ssh-disable";
            let n = next(st);
            let api = cx.api.clone();
            Task::perform(async move { api.ssh_disable().await }, move |r| m(Msg::Disabled(n, r)))
        }
        Msg::Disabled(n, r) => {
            done_busy(cx, "ssh-disable");
            if n < st.seq_floor() {
                return Task::none();
            }
            cx.take(&r);
            if r.ok() {
                cx.say("ewe Safe’s SSH agent is off.", "circle-check", None);
                load(st, cx, false)
            } else {
                cx.say(r.message().unwrap_or("Couldn’t turn it off."), "circle-alert", None);
                Task::none()
            }
        }
        Msg::CopyKey(id, title) => {
            let api = cx.api.clone();
            Task::perform(
                async move { api.copy(id, "public_key".into(), Some(0)).await },
                move |r| m(Msg::Copied(title.clone(), r)),
            )
        }
        Msg::Copied(title, r) => {
            if r.ok() {
                cx.say(format!("Copied the public key of {title}."), "clipboard-copy", None);
            } else {
                cx.say(r.message().unwrap_or("Couldn’t copy."), "circle-alert", None);
            }
            Task::none()
        }
        Msg::OpenConnect(c) => {
            if !cx.read_only() {
                cx.ui.connect = Some(c);
            }
            Task::none()
        }
        Msg::Connect(cm) => {
            let Some(c) = st.connect.as_mut() else {
                return Task::none();
            };
            let (t, closed) = connect::update(c, cx, cm);
            if closed {
                st.connect = None;
            }
            t
        }
        Msg::Sign(id, title, on) => {
            st.menu = None;
            if gate_busy(cx) {
                return Task::none();
            }
            cx.busy = "ssh-sign";
            let n = next(st);
            let api = cx.api.clone();
            let key = id.clone();
            Task::perform(
                async move {
                    if on {
                        api.ssh_sign(Some(key), None, false).await
                    } else {
                        api.ssh_sign(None, None, true).await
                    }
                },
                move |r| m(Msg::Signed(n, id.clone(), title.clone(), on, r)),
            )
        }
        Msg::Signed(n, id, title, on, r) => {
            done_busy(cx, "ssh-sign");
            if n < st.seq_floor() {
                return Task::none();
            }
            if r.ok() {
                cx.say(
                    if on {
                        format!("Git signs your commits with {title} now.")
                    } else {
                        "Git doesn’t sign your commits now.".to_string()
                    },
                    "signature",
                    None,
                );
                return load(st, cx, false);
            }
            let message = r.message().unwrap_or("").to_string();
            if on && message.to_lowercase().contains("email") {
                st.sign_ask = Some(SignAsk {
                    item: id,
                    title,
                    ..SignAsk::default()
                });
            } else {
                cx.say(
                    if message.is_empty() { "Couldn’t change it.".to_string() } else { message },
                    "circle-alert",
                    None,
                );
            }
            Task::none()
        }
        Msg::SignEmail(e) => {
            if let Some(a) = st.sign_ask.as_mut() {
                a.email = e;
            }
            Task::none()
        }
        Msg::SignSubmit => {
            let busy = gate_busy(cx);
            let Some(a) = st.sign_ask.as_mut() else {
                return Task::none();
            };
            if a.busy || busy {
                return Task::none();
            }
            if !a.email.contains('@') {
                a.error = "Type the email you use in Git.".into();
                return Task::none();
            }
            a.busy = true;
            a.error.clear();
            cx.busy = "ssh-sign";
            let (item, email) = (a.item.clone(), a.email.trim().to_string());
            let n = next(st);
            let api = cx.api.clone();
            let title = st.sign_ask.as_ref().map(|a| a.title.clone()).unwrap_or_default();
            Task::perform(
                async move { api.ssh_sign(Some(item), Some(email), false).await },
                move |r| m(Msg::SignedEmail(n, title.clone(), r)),
            )
        }
        Msg::SignedEmail(n, title, r) => {
            done_busy(cx, "ssh-sign");
            if n < st.seq_floor() {
                return Task::none();
            }
            let Some(a) = st.sign_ask.as_mut() else {
                return Task::none();
            };
            if r.ok() {
                st.sign_ask = None;
                cx.say(format!("Git signs your commits with {title} now."), "signature", None);
                return load(st, cx, false);
            }
            a.busy = false;
            a.error = r.message().unwrap_or("Couldn’t turn it on.").to_string();
            Task::none()
        }
        Msg::ShowItem(id) => {
            st.menu = None;
            cx.ui.pick(Filter::kind(Kind::SshKey));
            cx.ui.selected = Some(id);
            cx.ui.detail = true;
            Task::none()
        }
        Msg::Check(alias) => {
            if matches!(st.checks.get(&alias), Some(Check::Busy(_))) {
                return Task::none();
            }
            let n = next(st);
            st.checks.insert(alias.clone(), Check::Busy(n));
            let api = cx.api.clone();
            Task::perform(
                async move {
                    let r = api.ssh_test(alias.clone(), None).await;
                    (alias, r)
                },
                move |(a, r)| m(Msg::Checked(a, n, r)),
            )
        }
        Msg::Checked(alias, n, r) => {
            if st.checks.get(&alias) == Some(&Check::Busy(n)) {
                st.checks.insert(alias, Check::Done(r.0));
            }
            Task::none()
        }
        Msg::Terminal(alias) => {
            let api = cx.api.clone();
            Task::perform(async move { api.ssh_terminal(alias).await }, |r| {
                m(Msg::Tooled("ssh_terminal", r))
            })
        }
        Msg::RemoteTerminal(id) => {
            let api = cx.api.clone();
            Task::perform(async move { api.remote_terminal(id).await }, |r| {
                m(Msg::Tooled("remote_terminal", r))
            })
        }
        Msg::Tooled(what, r) => {
            if !r.ok() {
                let words = match (what, r.message()) {
                    ("remote_terminal", Some(msg)) => {
                        let w = format!("{msg}.");
                        w.strip_suffix("..").map(|x| format!("{x}.")).unwrap_or(w)
                    }
                    (_, Some(msg)) => msg.to_string(),
                    _ => "Couldn’t open a terminal.".to_string(),
                };
                cx.say(words, "circle-alert", None);
            }
            Task::none()
        }
        Msg::HostAdd => {
            let n = next(st);
            st.host_edit = Some(host_edit::State::open(n, None));
            ewe::focus::to(host_edit::alias_id())
        }
        Msg::HostEdit(alias) => {
            st.menu = None;
            let n = next(st);
            let h = hosts(cx).into_iter().find(|h| s(h, "alias") == alias).cloned();
            st.host_edit = Some(host_edit::State::open(n, h.as_ref()));
            ewe::focus::to(host_edit::address_id())
        }
        Msg::Host(hm) => {
            let Some(h) = st.host_edit.as_mut() else {
                return Task::none();
            };
            let saved = matches!(hm, host_edit::Msg::Saved(..));
            let (t, closed) = host_edit::update(h, cx, hm);
            if closed {
                st.host_edit = None;
                if saved {
                    return Task::batch([t, load(st, cx, false)]);
                }
            }
            t
        }
        Msg::RemoveAsk(alias) => {
            st.menu = None;
            st.removing = Some(alias);
            Task::none()
        }
        Msg::Remove => {
            let Some(alias) = st.removing.take() else {
                return Task::none();
            };
            if gate_busy(cx) {
                return Task::none();
            }
            cx.busy = "ssh-host-remove";
            let n = next(st);
            let api = cx.api.clone();
            let a = alias.clone();
            Task::perform(async move { api.ssh_host_remove(a).await }, move |r| {
                m(Msg::Removed(n, alias.clone(), r))
            })
        }
        Msg::Removed(n, alias, r) => {
            done_busy(cx, "ssh-host-remove");
            if n < st.seq_floor() {
                return Task::none();
            }
            cx.take(&r);
            if r.ok() {
                cx.say(format!("Removed {alias}."), "trash-2", None);
                load(st, cx, false)
            } else {
                cx.say(r.message().unwrap_or("Couldn’t remove it."), "circle-alert", None);
                Task::none()
            }
        }
        Msg::OpenTakeover => {
            if !cx.read_only() {
                cx.ui.takeover = true;
            }
            Task::none()
        }
        Msg::Takeover(tm) => {
            let Some(t) = st.takeover.as_mut() else {
                return Task::none();
            };
            let (task, closed) = takeover::update(t, cx, tm);
            if closed && let Some(mut t) = st.takeover.take() {
                t.forget();
            }
            task
        }
        Msg::Import => {
            cx.ui.go(View::Import);
            Task::none()
        }
        Msg::NewKey(way) => {
            if !cx.read_only() {
                cx.ui.editing = Some(Editing {
                    new: true,
                    id: None,
                    kind: Kind::SshKey,
                    way: Some(way),
                });
            }
            Task::none()
        }
        Msg::Key(km) => key_new::update(&mut st.key, cx, km),
        Msg::CloseDialog => {
            st.removing = None;
            st.turning_off = false;
            st.sign_ask = None;
            Task::none()
        }
        Msg::ScrollTo(name) => scroll_to(section_id(name)),
        Msg::ScrolledBy(y) => op::scroll_to(page_id(), AbsoluteOffset { x: 0.0, y }),
        Msg::ScrollEnd => op::snap_to(page_id(), RelativeOffset { x: 0.0, y: 1.0 }),
        Msg::Pin(v) => {
            st.remote_pinned = true;
            cx.ssh.remote = *v;
            Task::none()
        }
    }
}

impl State {
    /// Answers asked before the last lock land nowhere: everything numbered
    /// below this.
    fn seq_floor(&self) -> u64 {
        self.floor
    }
}

/// `ssh-enable` (Turn on, or the approval choice).
fn enable(st: &mut State, cx: &mut Cx, confirm: String, turn_on: bool) -> Task<Message> {
    if gate_busy(cx) {
        return Task::none();
    }
    cx.busy = "ssh-enable";
    let n = next(st);
    let api = cx.api.clone();
    Task::perform(
        async move { api.ssh_enable(Some(confirm)).await },
        move |r| m(Msg::Enabled(n, turn_on, r)),
    )
}

/// A section at the top of the page (a scene's `sec`): where it is in the
/// page, then the page scrolled there.
fn scroll_to(target: WidgetId) -> Task<Message> {
    struct Find {
        target: WidgetId,
        content: Option<Rectangle>,
        found: Option<Rectangle>,
    }
    impl Operation<f32> for Find {
        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation<f32>)) {
            operate(self);
        }
        fn scrollable(
            &mut self,
            id: Option<&WidgetId>,
            _bounds: Rectangle,
            content: Rectangle,
            _translation: Vector,
            _state: &mut dyn Scrollable,
        ) {
            if id == Some(&page_id()) {
                self.content = Some(content);
            }
        }
        fn container(&mut self, id: Option<&WidgetId>, bounds: Rectangle) {
            if id == Some(&self.target) {
                self.found = Some(bounds);
            }
        }
        fn finish(&self) -> Outcome<f32> {
            match (self.content, self.found) {
                (Some(c), Some(f)) => Outcome::Some(f.y - c.y),
                _ => Outcome::None,
            }
        }
    }
    ewe::iced::advanced::widget::operate(Find {
        target,
        content: None,
        found: None,
    })
    .map(|y| m(Msg::ScrolledBy(y)))
}

/// The safe locked (or the window closes): every passphrase goes, every
/// sheet and dialog closes, every answer asked before lands nowhere.
pub fn forget(st: &mut State) {
    st.key.forget();
    st.key_at = None;
    if let Some(t) = st.takeover.as_mut() {
        t.forget();
    }
    st.takeover = None;
    st.connect = None;
    st.host_edit = None;
    st.removing = None;
    st.turning_off = false;
    st.sign_ask = None;
    st.menu = None;
    st.checks.clear();
    st.on_page = false;
    st.seq += 1;
    st.floor = st.seq;
    st.load = 0;
}

/// Where SshKeyNew shows (Main.svelte, Ssh.svelte): the item column (a new
/// SSH key; SSH keys with nothing chosen), or the SSH page's sheet.
fn key_mount(cx: &Cx, on: Showing) -> Option<key_new::Mount> {
    let editing = cx
        .ui
        .editing
        .as_ref()
        .filter(|e| e.new && e.kind == Kind::SshKey);
    match on {
        Showing::Open(View::Items) => match editing {
            Some(e) => Some(key_new::Mount {
                way: e.way.clone().unwrap_or_else(|| "new".into()),
                sheet: false,
                editing: true,
            }),
            None if cx.ui.editing.is_none()
                && cx.ui.filter.kind == Some(Kind::SshKey)
                && !cx.ui.filter.trash
                && crate::screens::items::current(cx).is_none() =>
            {
                Some(key_new::Mount {
                    way: "new".into(),
                    sheet: false,
                    editing: false,
                })
            }
            None => None,
        },
        Showing::Open(View::Ssh) => editing.map(|e| key_new::Mount {
            way: e.way.clone().unwrap_or_else(|| "new".into()),
            sheet: true,
            editing: true,
        }),
        _ => None,
    }
}

/// After every update (the `$effect`s): the page reads the SSH facts when
/// it shows and when the items change; the sheets open and close with
/// `cx.ui`; the new-key form starts afresh where it shows and forgets its
/// passphrase where it goes.
pub fn follow(st: &mut State, cx: &mut Cx, on: Showing) -> Task<Message> {
    let mut tasks = Vec::new();
    let page = on == Showing::Open(View::Ssh);
    if page && (!st.on_page || st.seen != cx.changes) {
        let first = !st.on_page;
        st.on_page = true;
        st.seen = cx.changes;
        if first {
            st.choice = "once".into();
            st.scrolled = false;
        }
        tasks.push(load(st, cx, true));
    } else if !page && st.on_page {
        // the page unmounts: its own state goes
        st.on_page = false;
        st.menu = None;
        st.checks.clear();
        st.host_edit = None;
        st.removing = None;
        st.turning_off = false;
        st.sign_ask = None;
    }
    // the connect sheet (Main's: over any view of the open safe)
    let open = matches!(on, Showing::Open(_));
    match (&cx.ui.connect, st.connect.is_some()) {
        (Some(from), false) if open => {
            let n = next(st);
            let from = from.clone();
            let (c, t) = connect::open(n, &from, cx);
            st.connect = Some(c);
            // the focus leaves the page under the scrim
            tasks.push(ewe::focus::clear());
            tasks.push(t);
        }
        (None, true) => st.connect = None,
        (_, true) if !open => st.connect = None,
        _ => {}
    }
    // the takeover sheet (the SSH page's)
    match (cx.ui.takeover && page, st.takeover.is_some()) {
        (true, false) => {
            let n = next(st);
            let (t, task) = takeover::open(n, cx);
            st.takeover = Some(t);
            tasks.push(ewe::focus::clear());
            tasks.push(task);
        }
        (false, true) => {
            if let Some(mut t) = st.takeover.take() {
                t.forget();
            }
        }
        _ => {}
    }
    // SshKeyNew
    let at = key_mount(cx, on);
    if at != st.key_at {
        st.key.forget();
        if let Some(a) = &at {
            let n = next(st);
            st.key = key_new::State::new(n, &a.way);
            if a.sheet {
                // the sheet's first field (trap.js)
                tasks.push(ewe::focus::to(if a.way == "file" {
                    key_new::file_id()
                } else {
                    key_new::title_id()
                }));
            }
        } else {
            st.key = key_new::State::default();
        }
        st.key_at = at;
    }
    // nothing to do is no task (an empty batch is still a stream, and the
    // window's other answers would come in another order)
    if tasks.is_empty() {
        Task::none()
    } else {
        Task::batch(tasks)
    }
}

/// The page's timer: "Last used 2 min ago" moves on (Ssh.svelte's 30 s).
pub fn subscription(st: &State, cx: &Cx) -> Subscription<Message> {
    if st.on_page && !cx.still {
        ewe::iced::time::every(Duration::from_secs(30)).map(|_| Message::Nothing)
    } else {
        Subscription::none()
    }
}

/// The sheets (centred, over any view) and the page's dialogs.
pub fn layers<'a>(st: &'a State, cx: &'a Cx) -> Layers<'a> {
    let mut l = Layers::default();
    let page = cx.ui.view == View::Ssh;
    if let Some(c) = &st.connect {
        l.over = Some(connect::view(c, cx));
    } else if let (Some(t), true) = (&st.takeover, page) {
        l.over = Some(takeover::view(t, cx));
    } else if let (Some(h), true) = (&st.host_edit, page) {
        l.over = Some(host_edit::view(h, cx));
    } else if let (Some(a), true) = (&st.key_at, page)
        && a.sheet
    {
        let title = if a.way == "file" { "Add a key file" } else { "New key" };
        l.over = Some(look::sheet(
            "terminal",
            title.into(),
            vec![key_new::form(&st.key, cx, true)],
            Vec::new(),
            m(Msg::Key(key_new::Msg::Cancel)),
        ));
    }
    if !page {
        return l;
    }
    if let Some(alias) = &st.removing {
        l.dialog = Some(
            ewe::widget::dialog(format!("Remove {alias}?"))
                .description("ssh forgets this name on all your computers. The key stays in ewe Safe.")
                .icon("trash-2")
                .danger()
                .secondary_action("Keep it", m(Msg::CloseDialog))
                .primary_action(format!("Remove {alias}"), m(Msg::Remove))
                .on_close(m(Msg::CloseDialog)),
        );
    } else if st.turning_off {
        l.dialog = Some(
            ewe::widget::dialog("Turn off ewe Safe’s SSH agent?")
                .description("ssh and git stop asking ewe Safe, on all your computers. Your keys stay in ewe Safe.")
                .icon("terminal")
                .danger()
                .secondary_action("Keep it on", m(Msg::CloseDialog))
                .primary_action("Turn off", m(Msg::TurnOff))
                .on_close(m(Msg::CloseDialog)),
        );
    } else if let Some(a) = &st.sign_ask {
        let mut f = ewe::widget::text_field("you@example.org", a.email.as_str())
            .label("Email")
            .on_input(|e| m(Msg::SignEmail(e)))
            .on_submit(m(Msg::SignSubmit));
        if !a.error.is_empty() {
            f = f.error(a.error.clone());
        }
        l.dialog = Some(
            ewe::widget::dialog("Your Git email")
                .description("Git puts this email on your signed commits. Use the one GitHub or GitLab knows.")
                .icon("signature")
                .push(f)
                .secondary_action("Cancel", m(Msg::CloseDialog))
                .primary_action_maybe(
                    if a.busy { "Turning on…" } else { "Sign my commits" },
                    (!a.busy).then(|| m(Msg::SignSubmit)),
                )
                .on_close(m(Msg::CloseDialog)),
        );
    }
    l
}

// ── the page ────────────────────────────────────────────────────────────

/// SshKeyNew in the item column: make a key (`way` "new") or add a key file
/// (`way` "file").
pub fn key_new<'a>(st: &'a State, cx: &'a Cx, _way: &str) -> Element<'a, Message> {
    key_new::form(&st.key, cx, false)
}

/// The approval control (`.ewe-seg--sm`): Once per start … Never.
fn approval_seg<'a>(value: &str, cx: &Cx, on: fn(String) -> Message) -> Element<'a, Message> {
    let busy = cx.busy == "ssh-enable";
    let segs = CONFIRMS
        .iter()
        .map(|(v, label)| Segment::new(v.to_string(), *label).disabled(busy));
    let mut seg = segmented(segs, value.to_string()).size(ControlSize::Sm);
    if !busy {
        seg = seg.on_change(on);
    }
    seg.into()
}

/// 1. The gate.
fn gate_part<'a>(st: &'a State, cx: &'a Cx, gate: Option<Gate>) -> Vec<Element<'a, Message>> {
    let t = ewe::theme::tokens();
    let sz = t.size;
    let mut parts: Vec<Element<'a, Message>> = Vec::new();
    let Some(gate) = gate else {
        parts.push(look::result(None, "", "Looking at your SSH setup…"));
        return parts;
    };
    let ro = cx.read_only();
    if gate.kind == GateKind::Off {
        let head = row![
            container(icon("terminal").px(sz.icon_md).class(TextClass::Accent))
                .center(sz.control_lg)
                .class(ewe::theme::Container::Tile { accent: true }),
            column![
                kit::txt("Make ewe Safe your SSH agent", sz.font_lg, sz.line_lg)
                    .font(kit::sans(ewe::iced::font::Weight::Semibold))
                    .class(TextClass::Primary),
                md("Then every ssh and git on this computer asks ewe Safe for keys. Your private keys never leave ewe Safe.")
                    .class(TextClass::Secondary)
            ]
            .spacing(sz.space_xxs)
            .width(Length::Fill)
        ]
        .spacing(sz.space_s + sz.space_xs)
        .align_y(Alignment::Start);
        let approval = column![
            look::label("Ask before a key is used"),
            approval_seg(&st.choice, cx, |c| m(Msg::Choice(c))),
            look::caption(words::confirm_caption(&st.choice))
        ]
        .spacing(sz.space_s);
        let busy = cx.busy == "ssh-enable";
        let foot = row![
            space().width(Length::Fill),
            button(if busy { "Turning on…" } else { "Turn on" })
                .primary()
                .on_press_maybe((!busy).then(|| m(Msg::TurnOn)))
        ];
        parts.push(
            container(column![head, approval, foot].spacing(sz.space_s + sz.space_xs))
                // border-box: the 1px edge inside the CSS padding
                .padding(sz.space_md + t.shape.border_1)
                .width(Length::Fill)
                .class(ewe::theme::Container::CardState {
                    selected: false,
                    disabled: false,
                    pane: false,
                })
                .into(),
        );
        return parts;
    }
    if gate.kind == GateKind::Problem {
        parts.push(look::alert(
            Tone::Danger,
            "circle-alert",
            "ewe Safe can’t be your SSH agent yet",
            vec![look::alert_desc(gate.problem.clone())],
            Vec::new(),
        ));
    } else if gate.kind == GateKind::Move {
        let title = if !gate.on && !gate.hosts.is_empty() {
            format!("{} still answers ssh for {}", gate.agent, and_list(&gate.hosts))
        } else if !gate.on {
            "ssh doesn’t ask ewe Safe yet".to_string()
        } else {
            "Finish moving SSH to ewe Safe".to_string()
        };
        let mut lines: Vec<(Option<&str>, String)> = Vec::new();
        if !gate.on && gate.hosts.is_empty() {
            lines.push((None, "Another app may still answer ssh on this computer.".into()));
        }
        if gate.on && !gate.hosts.is_empty() {
            let one = gate.hosts.len() == 1;
            lines.push((
                None,
                format!(
                    "{} still {} {}. ewe Safe answers for {} now.",
                    and_list(&gate.hosts),
                    if one { "names" } else { "name" },
                    gate.agent,
                    if one { "it" } else { "them" }
                ),
            ));
        }
        if gate.missing > 0 {
            let one = gate.missing == 1;
            lines.push((
                None,
                format!(
                    "{} {} only in {}. ewe Safe doesn’t have {} yet.",
                    count(gate.missing as usize, "key", "keys"),
                    if one { "is" } else { "are" },
                    gate.agent,
                    if one { "it" } else { "them" }
                ),
            ));
        }
        if gate.files > 0 {
            lines.push((
                None,
                format!(
                    "{} in ~/.ssh {} not in ewe Safe yet.",
                    count(gate.files, "key file", "key files"),
                    if gate.files == 1 { "is" } else { "are" }
                ),
            ));
        }
        let mut actions: Vec<Element<'a, Message>> = vec![
            button("Move SSH to ewe Safe")
                .icon("arrow-right")
                .primary()
                .size(ControlSize::Sm)
                .on_press_maybe((!ro).then(|| m(Msg::OpenTakeover)))
                .into(),
        ];
        if gate.missing > 0 {
            actions.push(
                button(format!("Import from {}", gate.agent))
                    .icon("file-down")
                    .size(ControlSize::Sm)
                    .on_press_maybe((!ro).then(|| m(Msg::Import)))
                    .into(),
            );
        }
        parts.push(look::alert(
            Tone::Warning,
            "triangle-alert",
            title,
            vec![look::points(lines, true, TextClass::Primary)],
            actions,
        ));
    }
    let (tone, glyph, desc) = match gate.kind {
        GateKind::Good => (
            Tone::Success,
            "shield-check",
            "On. Every ssh and git on this computer asks ewe Safe for keys.",
        ),
        GateKind::Problem => (
            Tone::Danger,
            "circle-alert",
            "On, but it can’t take over ssh yet. See above.",
        ),
        _ => (
            Tone::Warning,
            "triangle-alert",
            "On, but ssh can still go elsewhere. See above.",
        ),
    };
    let narrow = cx.tier().narrow;
    let agent = look::row_of(
        look::tile(glyph, Some(tone)),
        column![look::row_title("SSH agent", false), look::row_desc(desc)].into(),
        vec![
            container(
                icon_button("ellipsis", "More for the SSH agent")
                    .variant(ewe::theme::IconVariant::Ghost)
                    .size(ControlSize::Sm)
                    .on_press(m(Msg::Menu(toggle(st, MenuOf::Gate)))),
            )
            .id(more_id(&MenuOf::Gate))
            .into(),
        ],
        false,
        false,
    );
    let confirm = cx
        .ssh
        .status
        .get("confirm")
        .and_then(Value::as_str)
        .unwrap_or("once")
        .to_string();
    let ask_text = column![
        look::row_title("Ask before a key is used", false),
        look::row_desc(words::confirm_row(&confirm))
    ];
    let ask: Element<'a, Message> = if narrow {
        look::row_of(
            look::tile("shield", None),
            column![ask_text, approval_seg(&confirm, cx, |c| m(Msg::SetConfirm(c)))]
                .spacing(sz.space_s)
                .into(),
            Vec::new(),
            true,
            false,
        )
    } else {
        look::row_of(
            look::tile("shield", None),
            ask_text.into(),
            vec![approval_seg(&confirm, cx, |c| m(Msg::SetConfirm(c)))],
            false,
            false,
        )
    };
    parts.push(look::well(vec![agent, ask]));
    if gate.kind == GateKind::Good && !gate.own_lines.is_empty() {
        parts.push(look::caption(format!(
            "Your own lines in ~/.ssh/config name another agent for {}. ewe Safe never changes your lines, and answers for them anyway.",
            and_list(&gate.own_lines)
        )));
    }
    parts
}

fn toggle(st: &State, of: MenuOf) -> Option<MenuOf> {
    if st.menu.as_ref() == Some(&of) { None } else { Some(of) }
}

/// A section, with an id so a scene can scroll to it.
fn section<'a>(
    name: &'static str,
    title: &'a str,
    desc: &'a str,
    actions: Vec<Element<'a, Message>>,
    narrow: bool,
) -> Element<'a, Message> {
    // the margin above stays outside: a scene's scroll puts the section's
    // own top at the page's top (scrollIntoView)
    let sz = ewe::theme::tokens().size;
    column![
        space().height(sz.space_md),
        container(look::section(title, desc, actions, true, narrow))
            .id(Id::from(format!("safe-ssh-section-{name}")))
            .width(Length::Fill)
    ]
    .width(Length::Fill)
    .into()
}

/// 3. A key's row.
fn key_row<'a>(st: &'a State, cx: &'a Cx, k: &'a Item, narrow: bool) -> Element<'a, Message> {
    let sz = ewe::theme::tokens().size;
    let info = k.ssh.clone().unwrap_or_default();
    let signing = &cx.ssh.status["signing"];
    let signs = s(signing, "item_id") == k.id;
    let mut title = row![look::row_title(k.title.clone(), false)]
        .spacing(sz.space_s)
        .align_y(Alignment::Center);
    if signs {
        title = title.push(badge("Signs commits").tone(Tone::Accent).icon("signature"));
    }
    let mut text = Column::new().spacing(sz.space_xxs).width(Length::Fill);
    text = text.push(title);
    text = text.push(
        row![
            look::row_desc(format!("{} · ", crate::format::key_type_name(&info.key_type))),
            look::row_desc(short_fp(&info.fingerprint)).font(ewe::font::MONO)
        ]
        .wrap(),
    );
    text = text.push(look::row_desc(last_used(info.last_used.as_ref(), &cx.now())));
    if signs && signing.get("active").and_then(Value::as_bool) == Some(false) {
        let why = s(signing, "reason");
        if !why.is_empty() {
            text = text.push(look::row_desc(format!("Not signing on this computer: {why}")));
        }
    }
    let used = crate::format::used_by(&cx.ssh.hosts, &k.id);
    if !used.is_empty() {
        let mut chips: Vec<Element<'a, Message>> = vec![look::row_desc("Used by").into()];
        for a in used {
            chips.push(tag(a).into());
        }
        text = text.push(
            ewe::iced::widget::Row::with_children(chips)
                .spacing(sz.space_xs)
                .align_y(Alignment::Center)
                .wrap(),
        );
    }
    let ro = cx.read_only();
    let of = MenuOf::Key(k.id.clone());
    let trail: Vec<Element<'a, Message>> = vec![
        icon_button("copy", format!("Copy the public key of {}", k.title))
            .variant(ewe::theme::IconVariant::Ghost)
            .size(ControlSize::Sm)
            .on_press(m(Msg::CopyKey(k.id.clone(), k.title.clone())))
            .into(),
        button("Connect…")
            .size(ControlSize::Sm)
            .on_press_maybe((!ro).then(|| {
                m(Msg::OpenConnect(Connect {
                    service: None,
                    key: Some(k.id.clone()),
                }))
            }))
            .into(),
        container(
            icon_button("ellipsis", format!("More for {}", k.title))
                .variant(ewe::theme::IconVariant::Ghost)
                .size(ControlSize::Sm)
                .on_press(m(Msg::Menu(toggle(st, of.clone())))),
        )
        .id(more_id(&of))
        .into(),
    ];
    look::row_of(look::tile("terminal", None), text.into(), trail, true, narrow)
}

/// 4. A host's row.
fn host_row<'a>(st: &'a State, _cx: &'a Cx, h: &'a Value, narrow: bool) -> Element<'a, Message> {
    let sz = ewe::theme::tokens().size;
    let alias = s(h, "alias").to_string();
    let mut title = row![look::row_title(alias.clone(), true)]
        .spacing(sz.space_s)
        .align_y(Alignment::Center);
    if s(h, "source") == "yours" {
        title = title.push(badge("yours"));
    }
    if h.get("readable").and_then(Value::as_bool) == Some(false) {
        title = title.push(badge("can’t read"));
    }
    let mut text = Column::new().spacing(sz.space_xxs).width(Length::Fill);
    text = text.push(title);
    text = text.push(look::row_desc(host_line(h)).font(ewe::font::MONO));
    let mut chips: Vec<Element<'a, Message>> = Vec::new();
    if !h["key"].is_null() {
        chips.push(tag(s(&h["key"], "title").to_string()).icon("key-round").into());
    } else if !s(h, "file").is_empty() {
        chips.push(tag(words::base(s(h, "file")).to_string()).icon("file-key-2").into());
    } else {
        chips.push(look::row_desc("Any key").into());
    }
    let agent = s(h, "agent");
    if !agent.is_empty() && agent != "safe" {
        let name = if agent.contains("1password") { "1Password" } else { agent };
        chips.push(look::row_desc(format!("· asks {name}")).into());
    }
    text = text.push(
        ewe::iced::widget::Row::with_children(chips)
            .spacing(sz.space_xs)
            .align_y(Alignment::Center)
            .wrap(),
    );
    match st.checks.get(&alias) {
        Some(Check::Busy(_)) => text = text.push(look::result(None, "", format!("Checking {alias}…"))),
        Some(Check::Done(r)) => {
            let (tone, glyph, words) = words::result_of(r);
            text = text.push(look::result(Some(tone), glyph, words));
        }
        None => {}
    }
    let busy = matches!(st.checks.get(&alias), Some(Check::Busy(_)));
    let mut trail: Vec<Element<'a, Message>> = vec![
        button("Open")
            .icon("square-terminal")
            .variant(Variant::Ghost)
            .size(ControlSize::Sm)
            .on_press(m(Msg::Terminal(alias.clone())))
            .into(),
        button("Check")
            .size(ControlSize::Sm)
            .on_press_maybe((!busy).then(|| m(Msg::Check(alias.clone()))))
            .into(),
    ];
    let ours = s(h, "source") == "ewe" && h.get("readable").and_then(Value::as_bool) != Some(false);
    if ours {
        let of = MenuOf::Host(alias.clone());
        trail.push(
            container(
                icon_button("ellipsis", format!("More for {alias}"))
                    .variant(ewe::theme::IconVariant::Ghost)
                    .size(ControlSize::Sm)
                    .on_press(m(Msg::Menu(toggle(st, of.clone())))),
            )
            .id(more_id(&of))
            .into(),
        );
    } else {
        trail.push(space().width(sz.control_sm).height(sz.control_sm).into());
    }
    look::row_of(look::tile("server", None), text.into(), trail, true, narrow)
}

/// 5. A computer's row.
fn remote_row<'a>(c: &'a Value) -> Element<'a, Message> {
    let sz = ewe::theme::tokens().size;
    let name = match s(c, "name") {
        "" => "A computer".to_string(),
        n => n.to_string(),
    };
    let online = c.get("online").and_then(Value::as_bool);
    let paired = c.get("paired").and_then(Value::as_bool) == Some(true);
    let state = match online {
        Some(true) => "Online",
        Some(false) => "Offline",
        None => "Not seen yet",
    };
    let desc = row![
        look::dot(online == Some(true)),
        look::row_desc(format!(
            "{state}{}",
            if paired { "" } else { " · not paired with this computer" }
        ))
    ]
    .spacing(sz.space_xs)
    .align_y(Alignment::Center);
    let mut trail: Vec<Element<'a, Message>> = Vec::new();
    if paired {
        trail.push(
            button("Open terminal")
                .icon("square-terminal")
                .variant(Variant::Ghost)
                .size(ControlSize::Sm)
                .on_press(m(Msg::RemoteTerminal(s(c, "id").to_string())))
                .into(),
        );
    }
    look::row_of(
        look::tile("laptop", None),
        column![look::row_title(name, false), desc].into(),
        trail,
        false,
        false,
    )
}

/// The SSH page.
pub fn view<'a>(st: &'a State, cx: &'a Cx) -> Element<'a, Message> {
    let t = ewe::theme::tokens();
    let sz = t.size;
    let narrow = cx.tier().narrow;
    let ro = cx.read_only();
    let gate = words::gate_of(&cx.ssh.status, &cx.ssh.hosts);
    let mut body = Column::new().spacing(sz.space_s).width(Length::Fill);
    for p in gate_part(st, cx, gate) {
        body = body.push(p);
    }

    // 2. connect
    body = body.push(section(
        "connect",
        "Connect",
        "Pick a place. ewe Safe makes a key and shows you where to add it.",
        Vec::new(),
        narrow,
    ));
    if cx.ssh.services.as_array().is_some_and(|a| !a.is_empty()) {
        body = body.push(connect::services_grid(
            cx,
            |id| {
                m(Msg::OpenConnect(Connect {
                    service: Some(id),
                    key: None,
                }))
            },
            true,
        ));
    } else {
        body = body.push(look::result(None, "", "Loading the places…"));
    }

    // 3. keys
    let key_actions: Vec<Element<'a, Message>> = vec![
        button("Add a key file")
            .icon("file-key-2")
            .variant(Variant::Ghost)
            .size(ControlSize::Sm)
            .on_press_maybe((!ro).then(|| m(Msg::NewKey("file".into()))))
            .into(),
        button("New key")
            .icon("plus")
            .size(ControlSize::Sm)
            .on_press_maybe((!ro).then(|| m(Msg::NewKey("new".into()))))
            .into(),
    ];
    body = body.push(section(
        "keys",
        "Keys",
        "The private keys stay in ewe Safe. ssh asks ewe Safe each time it needs one.",
        key_actions,
        narrow,
    ));
    let ks = keys(cx);
    if ks.is_empty() {
        body = body.push(look::well(vec![look::empty(
            "key-round",
            "No SSH keys yet",
            "Make one here, or connect to a place above and ewe Safe makes one for it.",
            Some(
                button("New key")
                    .icon("plus")
                    .size(ControlSize::Sm)
                    .on_press_maybe((!ro).then(|| m(Msg::NewKey("new".into()))))
                    .into(),
            ),
        )]));
    } else {
        body = body.push(look::well(ks.into_iter().map(|k| key_row(st, cx, k, narrow)).collect()));
    }

    // 4. hosts
    body = body.push(section(
        "hosts",
        "Hosts",
        "The names you use with ssh, and the key each one uses.",
        vec![
            button("Add a host")
                .icon("plus")
                .size(ControlSize::Sm)
                .on_press_maybe((!ro).then(|| m(Msg::HostAdd)))
                .into(),
        ],
        narrow,
    ));
    let hs = hosts(cx);
    if hs.is_empty() {
        body = body.push(look::well(vec![look::empty(
            "server",
            "No hosts yet",
            "Connect to a place above, or add a server you already use.",
            Some(
                button("Add a host")
                    .icon("plus")
                    .size(ControlSize::Sm)
                    .on_press_maybe((!ro).then(|| m(Msg::HostAdd)))
                    .into(),
            ),
        )]));
    } else {
        body = body.push(look::well(hs.into_iter().map(|h| host_row(st, cx, h, narrow)).collect()));
    }

    // 5. your ewe computers (only with ewe-remote)
    if cx.ssh.remote.is_object() {
        body = body.push(section(
            "remote",
            "Your ewe computers",
            "Each computer has its own key. It stays on that computer, so you can lock out one computer alone.",
            Vec::new(),
            narrow,
        ));
        let cs: Vec<&Value> = cx.ssh.remote["computers"].as_array().into_iter().flatten().collect();
        if cs.is_empty() {
            body = body.push(look::well(vec![look::empty(
                "laptop",
                "No other ewe computers yet",
                "Sign in to your ewe account on another computer, and it shows up here.",
                None,
            )]));
        } else {
            body = body.push(look::well(cs.into_iter().map(remote_row).collect()));
        }
    }

    // 6. where this lives
    let account = cx.place_kind() == "nextcloud";
    body = body.push(
        container(look::note(
            if account { "cloud" } else { "laptop" },
            look::caption(if account {
                "Your keys, hosts and these settings follow your ewe account to every computer you sign in to."
            } else {
                "This safe is only on this computer."
            }),
        ))
        .padding(Padding {
            top: sz.space_md,
            ..Padding::ZERO
        }),
    );

    let side = sz.space_lg - sz.space_s;
    let body = container(body.max_width(sz.panel_lg + 5.0 * sz.space_lg)).padding(Padding {
        top: 0.0,
        right: side,
        bottom: sz.space_lg,
        left: side,
    });
    let page = scrollable(body)
        .id(page_id())
        .direction(kit::thin_scrollbar())
        .on_scroll(|v| m(Msg::Scrolled(v.absolute_offset().y > 0.0)))
        .width(Length::Fill)
        .height(Length::Fill);
    let head = look::page_head(
        "SSH",
        "Your SSH keys, and the places they open.",
        button("Connect…")
            .icon("link")
            .primary()
            .on_press_maybe((!ro).then(|| m(Msg::OpenConnect(Connect::default()))))
            .into(),
        st.scrolled,
        narrow,
    );
    let col = column![head, page].width(Length::Fill).height(Length::Fill);
    menu_at(col, open_menu(st, cx))
        .placement(Placement::BelowEnd)
        .on_close(m(Msg::Menu(None)))
        .into()
}

/// The ⋯ menu open (Sign commits / Show the item; Edit / Remove…; Turn off).
fn open_menu<'a>(st: &'a State, cx: &'a Cx) -> Option<(MenuAt, ewe::widget::menu::Menu<'a, Message>)> {
    let of = st.menu.as_ref()?;
    let ro = cx.read_only();
    let mm = match of {
        MenuOf::Gate => menu().item(
            menu_item("Turn off ewe Safe’s SSH agent…")
                .icon("x")
                .danger()
                .on_press(m(Msg::TurnOffAsk)),
        ),
        MenuOf::Key(id) => {
            let k = keys(cx).into_iter().find(|k| &k.id == id)?;
            let signs = s(&cx.ssh.status["signing"], "item_id") == k.id;
            let sign = if signs {
                menu_item("Stop signing commits")
                    .icon("signature")
                    .on_press(m(Msg::Sign(k.id.clone(), k.title.clone(), false)))
            } else {
                menu_item("Sign Git commits with this key")
                    .icon("signature")
                    .on_press(m(Msg::Sign(k.id.clone(), k.title.clone(), true)))
            };
            menu().item(sign).item(
                menu_item("Show the item")
                    .icon("arrow-right")
                    .on_press(m(Msg::ShowItem(k.id.clone()))),
            )
        }
        MenuOf::Host(alias) => menu()
            .item(
                menu_item("Edit")
                    .icon("pencil")
                    .disabled(ro)
                    .on_press(m(Msg::HostEdit(alias.clone()))),
            )
            .item(
                menu_item("Remove…")
                    .icon("trash-2")
                    .danger()
                    .disabled(ro)
                    .on_press(m(Msg::RemoveAsk(alias.clone()))),
            ),
    };
    Some((MenuAt::Widget(more_id(of)), mm))
}

// ── scenes ──────────────────────────────────────────────────────────────

/// Steps `gap` apart (the reference shots ran theirs 0.6 s apart; the demo
/// answers at once, so these are shorter and the shot settles in time).
fn steps(list: Vec<Message>) -> Task<Message> {
    let gap = Duration::from_millis(100); // ewe-lint: allow(raw-duration)
    Task::batch(
        list.into_iter()
            .enumerate()
            .map(|(n, msg)| after(gap * (n as u32 + 1), msg)),
    )
}

/// What the reference shot clicked and typed (mock-shots.sh's steps).
pub fn scene(_st: &mut State, cx: &mut Cx, scene: &str) -> Task<Message> {
    use connect::Msg as C;
    use key_new::Msg as K;
    use takeover::Msg as T;
    let b = crate::demo::scene_base(scene).to_string();
    let k = |x: K| m(Msg::Key(x));
    let c = |x: C| m(Msg::Connect(x));
    let tk = |x: T| m(Msg::Takeover(x));
    let gh = crate::demo::MOCK_SSH.to_string();
    // the SSH key list's scenes: SSH keys → New
    if b.starts_with("ssh-key-new") {
        cx.ui.pick(Filter::kind(Kind::SshKey));
        let new = Message::Screen(ScreenMsg::Items(crate::screens::items::Msg::NewPressed));
        let file = k(K::Way("file".into()));
        return steps(match b.as_str() {
            "ssh-key-new" => vec![new],
            "ssh-key-new-file" => vec![new, file],
            "ssh-key-new-file-chosen" => vec![new, file, k(K::Choose)],
            "ssh-key-new-passphrase" => vec![
                new,
                file,
                k(K::Choose),
                // the daemon's sentence for a key with a passphrase (the
                // demo reads no key file)
                k(K::SceneAnswer(Reply::fail(
                    "bad-request",
                    "This key has a passphrase: give it too.",
                ))),
            ],
            "ssh-key-new-error" => vec![new, k(K::Save)],
            "ssh-key-new-busy" => vec![new, k(K::Title("Laptop key".into())), k(K::Save)],
            _ => Vec::new(),
        });
    }
    if b == "connect-pick-key" {
        cx.ui.pick(Filter::kind(Kind::SshKey));
        cx.ui.selected = Some(gh);
        cx.ui.detail = true;
        return steps(vec![Message::Screen(ScreenMsg::Items(crate::screens::items::Msg::Detail(
            crate::parts::detail::Msg::Connect,
        )))]);
    }
    if !demo::ours(&b) {
        return Task::none();
    }
    cx.ui.go(View::Ssh);
    let flags = demo::scene_flags(&b);
    let pin = m(Msg::Pin(Box::new(demo::remote(&flags))));
    if let Some(svc) = b.strip_prefix("connect-") {
        let service = match svc {
            s if s.starts_with("github") => "github",
            "azure" => "azure-devops",
            s if s.starts_with("gitea") => "gitea",
            s if s.starts_with("server") => "server",
            s if s.starts_with("cloud") => "aws",
            "busy" => "github",
            _ => "",
        };
        cx.ui.connect = Some(Connect {
            service: (!service.is_empty()).then(|| service.to_string()),
            key: None,
        });
        let mine = c(C::Way("mine".into()));
        let next = c(C::Next);
        let list = match b.as_str() {
            "connect-github-mine" => vec![mine],
            "connect-github-conflict" | "connect-gitea-error" | "connect-server" | "connect-cloud" | "connect-busy" => {
                vec![next]
            }
            "connect-github-step2" => vec![mine, next],
            "connect-github-copied" => vec![mine, next, c(C::Copy)],
            "connect-github-sign-email" => vec![mine, next, c(C::ToggleSign)],
            "connect-github-step3" => vec![mine, next.clone(), next],
            "connect-github-checked" => vec![mine, next.clone(), next, c(C::Check)],
            "connect-github-check-fail" => vec![mine, next.clone(), next, c(C::Check), c(C::Said)],
            "connect-server-error" => vec![next, c(C::OpenTerminal)],
            "connect-server-terminal" => vec![
                next,
                c(C::Field("host", "server.example.org".into())),
                c(C::Field("user", "sam".into())),
                c(C::OpenTerminal),
            ],
            "connect-cloud-saved" => vec![next, c(C::Field("host", "20.61.14.9".into())), c(C::SaveAddress)],
            "connect-cloud-check-later" => vec![next.clone(), next],
            _ => Vec::new(),
        };
        let mut all = vec![pin];
        all.extend(list);
        return steps(all);
    }
    if b.starts_with("ssh-takeover") {
        cx.ui.takeover = true;
        let file = "/home/sam/.ssh/id_rsa_work".to_string();
        let typed = tk(T::Pass(file, crate::secret::Secret::new("mock".into())));
        let list = match b.as_str() {
            "ssh-takeover-moving" => vec![typed, tk(T::SceneMoving)],
            "ssh-takeover-done" => vec![typed, tk(T::Move)],
            _ => Vec::new(),
        };
        let mut all = vec![pin];
        all.extend(list);
        return steps(all);
    }
    let keys = m(Msg::ScrollTo("keys"));
    let hosts = m(Msg::ScrollTo("hosts"));
    let end = m(Msg::ScrollEnd);
    let list = match b.as_str() {
        "ssh-keys" | "ssh-signing" => vec![keys],
        "ssh-hosts" => vec![hosts],
        "ssh-end" | "ssh-empty" | "ssh-remote-offline" | "ssh-no-remote" => vec![end],
        "ssh-approval-first-use" => vec![m(Msg::Choice("first-use".into()))],
        "ssh-key-menu" => vec![keys, m(Msg::Menu(Some(MenuOf::Key(gh))))],
        "ssh-host-menu" => vec![hosts, m(Msg::Menu(Some(MenuOf::Host("github.com".into()))))],
        "ssh-gate-menu" => vec![m(Msg::Menu(Some(MenuOf::Gate)))],
        "ssh-turn-off" => vec![m(Msg::TurnOffAsk)],
        "ssh-host-remove" => vec![hosts, m(Msg::RemoveAsk("github.com".into()))],
        "ssh-host-check-ok" | "ssh-host-check-fail" | "ssh-host-check-changed" | "ssh-host-checking" => {
            vec![hosts, m(Msg::Check("github.com".into()))]
        }
        "ssh-host-check-unreachable" => vec![hosts, m(Msg::Check("work-proxy".into()))],
        "ssh-sign-email" => vec![keys, m(Msg::Sign(gh, "GitHub key".into(), true))],
        "ssh-sign-email-error" => vec![
            keys,
            m(Msg::Sign(gh, "GitHub key".into(), true)),
            m(Msg::SignSubmit),
        ],
        "ssh-host-add" => vec![hosts, m(Msg::HostAdd)],
        "ssh-host-add-error" => vec![hosts, m(Msg::HostAdd), m(Msg::Host(host_edit::Msg::Save))],
        "ssh-host-edit" => vec![hosts, m(Msg::HostEdit("dev-vm".into()))],
        "ssh-key-new-sheet" => vec![keys, m(Msg::NewKey("new".into()))],
        "ssh-key-file-sheet" => vec![keys, m(Msg::NewKey("file".into()))],
        _ => Vec::new(),
    };
    let mut all = vec![pin];
    all.extend(list);
    steps(all)
}

pub fn demo(d: &Demo, verb: &str, args: &Value) -> Option<Value> {
    demo::answer(d, verb, args)
}

pub fn demo_scene(d: &mut Demo, scene: &str) {
    demo::scene_data(d, crate::demo::scene_base(scene));
}
