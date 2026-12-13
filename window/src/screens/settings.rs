//! Settings.svelte — **the setup slice**: where the safe lives and how it
//! syncs (shown in ewe Sync's words, never a button: house rule 6), how it
//! locks and when it clears the clipboard (`[safe]` through `ewe-conf`, its
//! only writer: `ewe-conf set safe.<key> <json>`, hooks on, as 0.5.3), login
//! unlock, the master password, the Emergency Kit, cards and addresses
//! (`convert`), the keyring (names and dates, never a secret), import and
//! export, About.
//!
//! **The secrets**: the new master password, typed twice in "Change the
//! master password" ([`Passwd`]: `passwd {new_password}`; 0.5.3 asks for the
//! current one only while the safe is locked, and Settings shows only while
//! it is open); the login password (and the master password while locked)
//! in "Unlock with my login password" ([`Login`]: checked with `unix_chkpwd`,
//! then `login-enable`). Each is a [`Secret`], moved into its one request on
//! submit — the fields are empty while the daemon answers — and wiped when
//! the dialog closes, the safe locks or the page goes. Submitting again
//! while one is in flight does nothing.

use std::time::Duration;

use ewe::iced::widget::{Id, column, container, rich_text, row, space, span};
use ewe::iced::widget::text::Span;
use ewe::prelude::*;
use ewe::theme::{Container, Text as TextClass};
use ewe::widget::{
    DialogSize, Segment, Variant, badge, button, dialog, list, list_row, segmented, select, switch,
    text_field,
};
use serde_json::{Value, json};

use crate::app::Message;
use crate::back::Reply;
use crate::cx::{Cx, View};
use crate::demo::Demo;
use crate::format;
use crate::parts::kit::{self as pkit, sm, xs};
use crate::screens::setup::kit;
use crate::screens::setup::look::{self, same};
use crate::screens::{Layers, ScreenMsg, Showing};
use crate::secret::Secret;

/// "Change the master password": the new one, typed twice.
#[derive(Debug, Default)]
pub struct Passwd {
    pub a: Secret,
    pub b: Secret,
    pub error: String,
    pub busy: bool,
}

/// "Unlock with my login password": the login password, and the master
/// password while the safe is locked.
#[derive(Debug, Default)]
pub struct Login {
    pub login: Secret,
    pub master: Secret,
    pub error: String,
    pub busy: bool,
}

/// The notes an earlier import made from cards and identities (`convert`'s
/// dry run).
#[derive(Debug, Default, Clone)]
pub struct Conv {
    pub converted: Vec<Value>,
    pub skipped: Vec<Value>,
    pub busy: bool,
}

#[derive(Debug, Default)]
pub struct State {
    /// `ewe-cloud status` (the server, the kit's name).
    pub cloud: Value,
    pub pw: Option<Passwd>,
    pub login: Option<Login>,
    /// `keyring-status` (None: no keyring verbs, the section hides).
    pub kr: Option<Value>,
    pub kr_list: Option<Value>,
    pub kr_busy: bool,
    pub conv: Option<Conv>,
    pub scrolled: bool,
    pub mounted: bool,
    /// Numbers each request: an answer to an older one lands nowhere.
    pub seq: u64,
}

#[derive(Debug, Clone)]
pub enum Msg {
    Cloud(Reply),
    /// `keyring-status` and `keyring-list` answered.
    Keyring(Reply, Reply),
    /// One `[safe]` setting changed (ewe-conf).
    Set(&'static str, Value),
    /// ewe-conf answered; the value before, for a failure.
    SetAnswered(&'static str, Value, Reply),
    LoginToggle(bool),
    LoginInput(Secret),
    MasterInput(Secret),
    LoginSubmit,
    LoginAnswered(u64, Reply),
    LoginDisabled(Reply),
    LoginClose,
    PwOpen,
    PwA(Secret),
    PwB(Secret),
    PwSubmit,
    PwAnswered(u64, Reply),
    PwClose,
    Repair,
    Repaired(Reply),
    ConvCheck,
    ConvChecked(Reply),
    ConvRun,
    ConvRan(Reply),
    ConvClose,
    Kit(bool),
    Print,
    Printed(bool),
    OpenEweSync,
    Scrolled(f32),
    /// A scene: a section at the top of the page, or its end.
    ScrollTo(&'static str),
    ScrollEnd,
    /// The 30 s tick ("today, 10:28" moves on).
    Tick,
    Nothing,
}

fn m(msg: Msg) -> Message {
    Message::Screen(ScreenMsg::Settings(msg))
}

pub fn page_id() -> Id {
    Id::new("settings-page")
}

fn section_id(name: &str) -> Id {
    Id::from(format!("settings-section-{name}"))
}

pub fn pw_a_id() -> Id {
    Id::new("settings-pw-a")
}

pub fn login_id() -> Id {
    Id::new("settings-login")
}

const MISMATCH: &str = "The two passwords are not the same.";

/// `s[k] !== false`: on unless turned off.
fn flag(cx: &Cx, k: &str) -> bool {
    cx.setting(k).as_bool() != Some(false)
}

/// `s[k] === true || s[k] === "true"`: off until turned on.
fn opt_in(cx: &Cx, k: &str) -> bool {
    let v = cx.setting(k);
    v.as_bool() == Some(true) || v.as_str() == Some("true")
}

fn num(cx: &Cx, k: &str, dflt: u64) -> u64 {
    let v = cx.setting(k);
    v.as_u64()
        .or_else(|| v.as_f64().map(|f| f as u64))
        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        .unwrap_or(dflt)
}

fn login_on(cx: &Cx) -> bool {
    cx.unlock_methods().iter().any(|x| x == "login")
}

fn server(st: &State) -> String {
    if st.cloud.get("signed_in").and_then(Value::as_bool) == Some(true) {
        st.cloud.get("server").and_then(Value::as_str).unwrap_or("").to_string()
    } else {
        String::new()
    }
}

fn load_keyring(cx: &Cx) -> Task<Message> {
    let api = cx.api.clone();
    Task::perform(
        async move {
            let st = api.keyring_status().await;
            let l = api.keyring_list().await;
            (st, l)
        },
        |(a, b)| m(Msg::Keyring(a, b)),
    )
}

/// One `[safe]` setting in `cx.settings` (Null removes it).
fn put(cx: &mut Cx, key: &str, v: Value) {
    if !cx.settings.is_object() {
        cx.settings = json!({});
    }
    if let Some(o) = cx.settings.as_object_mut() {
        if v.is_null() {
            o.remove(key);
        } else {
            o.insert(key.to_string(), v);
        }
    }
}

pub fn update(st: &mut State, cx: &mut Cx, msg: Msg) -> Task<Message> {
    match msg {
        Msg::Cloud(r) => {
            st.cloud = r.0;
            Task::none()
        }
        Msg::Keyring(a, l) => {
            if !st.mounted {
                return Task::none();
            }
            st.kr = a.ok().then_some(a.0);
            st.kr_list = l.ok().then_some(l.0);
            Task::none()
        }
        Msg::Set(key, value) => {
            // safe.setSetting: shown at once, put back if ewe-conf says no
            let before = cx.setting(key).clone();
            put(cx, key, value.clone());
            let api = cx.api.clone();
            Task::perform(
                async move { api.settings_set(key.to_string(), value).await },
                move |r| m(Msg::SetAnswered(key, before.clone(), r)),
            )
        }
        Msg::SetAnswered(key, before, r) => {
            if !r.ok() {
                put(cx, key, before);
                cx.say(
                    r.message().unwrap_or("Couldn’t change the setting.").to_string(),
                    "circle-alert",
                    None,
                );
            }
            Task::none()
        }
        Msg::LoginToggle(on) => {
            if cx.busy == "login-enable" || cx.busy == "login-disable" {
                return Task::none();
            }
            if on {
                st.login = Some(Login::default());
                return ewe::focus::to(login_id());
            }
            cx.busy = "login-disable";
            let api = cx.api.clone();
            Task::perform(async move { api.login_disable().await }, |r| {
                m(Msg::LoginDisabled(r))
            })
        }
        Msg::LoginDisabled(r) => {
            if cx.busy == "login-disable" {
                cx.busy = "";
            }
            cx.take(&r);
            if r.ok() {
                Task::done(Message::Refresh)
            } else {
                Task::none()
            }
        }
        Msg::LoginInput(s) => {
            if let Some(l) = st.login.as_mut() {
                l.login = s;
            }
            Task::none()
        }
        Msg::MasterInput(s) => {
            if let Some(l) = st.login.as_mut() {
                l.master = s;
            }
            Task::none()
        }
        Msg::LoginSubmit => {
            let locked = cx.locked();
            let Some(l) = st.login.as_mut() else {
                return Task::none();
            };
            if l.busy || cx.busy == "login-enable" || l.login.is_empty() {
                return Task::none();
            }
            if locked && l.master.is_empty() {
                l.error = "Type your master password to seal the safe.".into();
                return Task::none();
            }
            l.busy = true;
            l.error.clear();
            // moved out at once: the fields are empty while the daemon answers
            let login = std::mem::take(&mut l.login);
            let master = std::mem::take(&mut l.master);
            let master = locked.then_some(master);
            st.seq += 1;
            let seq = st.seq;
            cx.busy = "login-enable";
            let api = cx.api.clone();
            Task::perform(async move { api.login_enable(login, master).await }, move |r| {
                m(Msg::LoginAnswered(seq, r))
            })
        }
        Msg::LoginAnswered(seq, r) => {
            if cx.busy == "login-enable" {
                cx.busy = "";
            }
            cx.take(&r);
            let refresh = if r.ok() {
                Task::done(Message::Refresh)
            } else {
                Task::none()
            };
            if seq != st.seq || st.login.is_none() {
                return refresh;
            }
            if r.ok() {
                st.login = None;
                cx.say(
                    "Login unlock is on. Your login password opens ewe Safe on this computer.",
                    "circle-check",
                    Some(6000),
                );
                return refresh;
            }
            st.login = Some(Login {
                error: r.message().unwrap_or("Couldn’t turn it on.").to_string(),
                ..Login::default()
            });
            ewe::focus::to(login_id())
        }
        Msg::LoginClose => {
            st.login = None;
            Task::none()
        }
        Msg::PwOpen => {
            if cx.read_only() {
                return Task::none();
            }
            st.pw = Some(Passwd::default());
            ewe::focus::to(pw_a_id())
        }
        Msg::PwA(s) => {
            if let Some(p) = st.pw.as_mut() {
                p.a = s;
            }
            Task::none()
        }
        Msg::PwB(s) => {
            if let Some(p) = st.pw.as_mut() {
                p.b = s;
            }
            Task::none()
        }
        Msg::PwSubmit => {
            let Some(p) = st.pw.as_mut() else {
                return Task::none();
            };
            if p.busy || cx.busy == "passwd" {
                return Task::none();
            }
            if p.a.is_empty() || !same(&p.a, &p.b) {
                p.error = MISMATCH.into();
                return Task::none();
            }
            let new = std::mem::take(&mut p.a);
            p.b.clear();
            p.busy = true;
            p.error.clear();
            st.seq += 1;
            let seq = st.seq;
            cx.busy = "passwd";
            let api = cx.api.clone();
            // the current password only while locked: never from here
            Task::perform(async move { api.passwd(None, new).await }, move |r| {
                m(Msg::PwAnswered(seq, r))
            })
        }
        Msg::PwAnswered(seq, r) => {
            if cx.busy == "passwd" {
                cx.busy = "";
            }
            cx.take(&r);
            if seq != st.seq || st.pw.is_none() {
                return Task::none();
            }
            if r.ok() {
                st.pw = None;
                cx.say(
                    "The master password is changed. Your other computers will ask for it once.",
                    "circle-check",
                    Some(6000),
                );
                return Task::none();
            }
            st.pw = Some(Passwd {
                error: r.message().unwrap_or("Couldn’t change it.").to_string(),
                ..Passwd::default()
            });
            ewe::focus::to(pw_a_id())
        }
        Msg::PwClose => {
            st.pw = None;
            Task::none()
        }
        Msg::Repair => {
            if st.kr_busy {
                return Task::none();
            }
            st.kr_busy = true;
            let api = cx.api.clone();
            Task::perform(async move { api.keyring_repair(false).await }, |r| m(Msg::Repaired(r)))
        }
        Msg::Repaired(r) => {
            st.kr_busy = false;
            if !r.ok() {
                cx.say(
                    r.message().unwrap_or("Couldn’t fix the keyring.").to_string(),
                    "circle-alert",
                    Some(8000),
                );
            } else if r.get("fixed").as_bool() == Some(true) {
                let n = r.get("moved").as_u64().unwrap_or(0) + r.get("replaced").as_u64().unwrap_or(0);
                let words = if n > 0 {
                    format!(
                        "Fixed. {n} {} moved into your login keyring. The old keyring stays as a backup.",
                        if n == 1 { "password" } else { "passwords" }
                    )
                } else {
                    "Fixed. Your login keyring is the default now.".to_string()
                };
                cx.say(words, "circle-check", Some(7000));
            } else {
                cx.say(
                    r.message().unwrap_or("Nothing was changed.").to_string(),
                    "circle-alert",
                    Some(8000),
                );
            }
            load_keyring(cx)
        }
        Msg::ConvCheck => {
            if cx.read_only() || st.conv.as_ref().is_some_and(|c| c.busy) {
                return Task::none();
            }
            st.conv = Some(Conv {
                busy: true,
                ..Conv::default()
            });
            let api = cx.api.clone();
            Task::perform(async move { api.convert(true).await }, |r| m(Msg::ConvChecked(r)))
        }
        Msg::ConvChecked(r) => {
            if st.conv.is_none() {
                return Task::none();
            }
            if !r.ok() {
                st.conv = None;
                cx.say(r.message().unwrap_or("Couldn’t check.").to_string(), "circle-alert", None);
                return Task::none();
            }
            let arr = |k: &str| r.get(k).as_array().cloned().unwrap_or_default();
            st.conv = Some(Conv {
                converted: arr("converted"),
                skipped: arr("skipped"),
                busy: false,
            });
            Task::none()
        }
        Msg::ConvRun => {
            let Some(c) = st.conv.as_mut() else {
                return Task::none();
            };
            if c.busy {
                return Task::none();
            }
            c.busy = true;
            let api = cx.api.clone();
            Task::perform(async move { api.convert(false).await }, |r| m(Msg::ConvRan(r)))
        }
        Msg::ConvRan(r) => {
            st.conv = None;
            if r.ok() {
                let n = r.get("converted").as_array().map_or(0, Vec::len);
                cx.say(
                    if n == 1 {
                        "1 note is now a card or an address.".to_string()
                    } else {
                        format!("{n} notes are now cards and addresses.")
                    },
                    "circle-check",
                    None,
                );
                return Task::batch([Task::done(Message::Refresh), crate::demo::echo_changed(cx, true)]);
            }
            cx.say(r.message().unwrap_or("Couldn’t change them.").to_string(), "circle-alert", None);
            Task::none()
        }
        Msg::ConvClose => {
            st.conv = None;
            Task::none()
        }
        Msg::Kit(on) => {
            cx.ui.kit = on;
            Task::none()
        }
        Msg::Print => kit::print(cx, kit::facts(cx, &st.cloud), |ok| m(Msg::Printed(ok))),
        Msg::Printed(ok) => {
            if !ok {
                cx.say("ewe Safe couldn’t open the print dialog.", "circle-alert", None);
            }
            Task::none()
        }
        Msg::OpenEweSync => {
            let api = cx.api.clone();
            Task::perform(async move { api.open_ewe_sync().await }, |_| m(Msg::Nothing))
        }
        Msg::Scrolled(y) => {
            st.scrolled = y > 0.0;
            Task::none()
        }
        Msg::ScrollTo(name) => look::scroll_to_section(page_id(), section_id(name)),
        Msg::ScrollEnd => ewe::iced::widget::operation::snap_to_end(page_id()),
        Msg::Tick | Msg::Nothing => Task::none(),
    }
}

/// The safe locked (or the window closes): the dialogs go, and what is
/// typed in them first.
pub fn forget(st: &mut State) {
    if let Some(p) = st.pw.as_mut() {
        p.a.clear();
        p.b.clear();
    }
    if let Some(l) = st.login.as_mut() {
        l.login.clear();
        l.master.clear();
    }
    st.pw = None;
    st.login = None;
}

/// Mount (the `$effect`s): `[safe]`, the ewe account, the keyring. Unmount:
/// the dialogs and what is typed in them go, the kit closes.
pub fn follow(st: &mut State, cx: &mut Cx, on: Showing) -> Task<Message> {
    let here = on == Showing::Open(View::Settings);
    if here && !st.mounted {
        st.mounted = true;
        let api = cx.api.clone();
        let settings = Task::perform(async move { api.settings_get().await }, Message::Settings);
        let api = cx.api.clone();
        let cloud = Task::perform(async move { api.cloud_status().await }, |r| m(Msg::Cloud(r)));
        return Task::batch([settings, cloud, load_keyring(cx)]);
    }
    if !here && st.mounted {
        forget(st);
        cx.ui.kit = false;
        *st = State {
            seq: st.seq,
            ..State::default()
        };
    }
    Task::none()
}

/// "today, 10:28" moves on every 30 s while the page shows (held in a shot).
pub fn subscription(st: &State, cx: &Cx) -> Subscription<Message> {
    if st.mounted && !cx.still {
        ewe::iced::time::every(Duration::from_secs(30)).map(|_| m(Msg::Tick))
    } else {
        Subscription::none()
    }
}

// ── the dialogs ─────────────────────────────────────────────────────────

fn secret_field<'a>(
    value: &'a Secret,
    label: &'a str,
    mono: bool,
    invalid: bool,
    id: Option<Id>,
    input: fn(Secret) -> Message,
    submit: Message,
) -> Element<'a, Message> {
    let mut f = text_field("", value.expose())
        .label(label)
        .secure(true)
        .mono(mono)
        .invalid(invalid)
        .on_input(move |v| input(Secret::new(v)))
        .on_submit(submit);
    if let Some(id) = id {
        f = f.id(id);
    }
    f.into()
}

fn kit_dialog<'a>(st: &'a State, cx: &'a Cx) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let foot = row![
        space().width(Length::Fill),
        button("Close").variant(Variant::Ghost).on_press(m(Msg::Kit(false))),
        button("Print…")
            .icon("printer")
            .primary()
            .autofocus(true)
            .on_press(m(Msg::Print)),
    ]
    .spacing(s.space_s)
    .align_y(Alignment::Center);
    let card = container(
        column![kit::paper(kit::facts(cx, &st.cloud)), foot]
            .spacing(s.space_md)
            .width(Length::Fill),
    )
    .padding(s.space_md)
    .width(DialogSize::Lg.width())
    .class(Container::Dialog);
    let scrim = container(ewe::focus::scope(card))
        .center(Length::Fill)
        .padding(s.space_lg)
        .class(Container::Scrim);
    look::esc_layer(scrim.into(), m(Msg::Kit(false)))
}

/// The dialogs over the page: Change the master password, Unlock with my
/// login password, the convert question, the Emergency Kit.
pub fn layers<'a>(st: &'a State, cx: &'a Cx) -> Layers<'a> {
    let mut l = Layers::default();
    if !st.mounted {
        return l;
    }
    if let Some(p) = &st.pw {
        let mut d = dialog("Change the master password")
            .description(
                "Your other computers and phones will ask for the new one once. If you forget it, nobody can open your safe.",
            )
            .icon("key-round")
            .push(secret_field(
                &p.a,
                "New master password",
                true,
                false,
                Some(pw_a_id()),
                |v| m(Msg::PwA(v)),
                m(Msg::PwSubmit),
            ));
        if !p.a.is_empty() {
            d = d.push(look::strength(&p.a));
        }
        d = d.push(secret_field(
            &p.b,
            "Type it again",
            true,
            !p.error.is_empty(),
            None,
            |v| m(Msg::PwB(v)),
            m(Msg::PwSubmit),
        ));
        if !p.error.is_empty() {
            d = d.push(look::error_line(p.error.clone()));
        }
        l.dialog = Some(
            d.secondary_action("Cancel", m(Msg::PwClose))
                .primary_action_maybe(
                    if p.busy { "Changing…" } else { "Change password" },
                    (!p.busy).then(|| m(Msg::PwSubmit)),
                )
                .on_close(m(Msg::PwClose)),
        );
        return l;
    }
    if let Some(lg) = &st.login {
        let mut d = dialog("Unlock with my login password")
            .description(
                "With this on, ewe Safe on this computer is as strong as your login password. Your copy in Nextcloud still needs your master password.",
            )
            .icon("fingerprint-pattern")
            .push(secret_field(
                &lg.login,
                "Your login password",
                false,
                !lg.error.is_empty(),
                Some(login_id()),
                |v| m(Msg::LoginInput(v)),
                m(Msg::LoginSubmit),
            ));
        if cx.locked() {
            d = d.push(secret_field(
                &lg.master,
                "Master password for ewe Safe",
                true,
                false,
                None,
                |v| m(Msg::MasterInput(v)),
                m(Msg::LoginSubmit),
            ));
        }
        if !lg.error.is_empty() {
            d = d.push(look::error_line(lg.error.clone()));
        }
        l.dialog = Some(
            d.secondary_action("Cancel", m(Msg::LoginClose))
                .primary_action_maybe(
                    if lg.busy { "Turning on…" } else { "Turn on" },
                    (!lg.busy).then(|| m(Msg::LoginSubmit)),
                )
                .on_close(m(Msg::LoginClose)),
        );
        return l;
    }
    if let Some(c) = st.conv.as_ref().filter(|c| !c.busy) {
        let n = c.converted.len();
        let s = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let (title, desc) = if n > 0 {
            (
                format!(
                    "Turn {} into cards and addresses?",
                    if n == 1 { "1 note".to_string() } else { format!("{n} notes") }
                ),
                format!(
                    "{}. Each one keeps its name, tags and folder. The note as it was stays in the item’s history.",
                    c.converted
                        .iter()
                        .map(|x| format!(
                            "{} ({})",
                            s(x, "title"),
                            if s(x, "kind") == "card" { "card" } else { "address" }
                        ))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            )
        } else {
            (
                "Nothing to turn into cards".to_string(),
                "ewe Safe found no note an earlier 1Password import made from a card or an identity.".to_string(),
            )
        };
        let mut d = dialog(title).description(desc).icon("credit-card");
        if !c.skipped.is_empty() {
            d = d.push(
                pkit::md(format!(
                    "Left as notes: {}.",
                    c.skipped
                        .iter()
                        .map(|x| format!("{} ({})", s(x, "title"), s(x, "reason")))
                        .collect::<Vec<_>>()
                        .join("; ")
                ))
                .class(TextClass::Secondary),
            );
        }
        d = d.secondary_action(if n > 0 { "Cancel" } else { "Close" }, m(Msg::ConvClose));
        if n > 0 {
            d = d.primary_action("Turn them into cards", m(Msg::ConvRun));
        }
        l.dialog = Some(d.on_close(m(Msg::ConvClose)));
        return l;
    }
    if cx.ui.kit {
        l.over = Some(kit_dialog(st, cx));
    }
    l
}

// ── the page ────────────────────────────────────────────────────────────

/// A list row whose texts are given (a line with a danger part).
fn row_with<'a>(
    lead: Element<'a, Message>,
    texts: Element<'a, Message>,
    trail: Option<Element<'a, Message>>,
) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let mut r = row![
        space().height(s.control_lg - 2.0 * s.space_xs),
        row![lead, container(texts).width(Length::Fill)]
            .spacing(s.space_s + s.space_xs)
            .align_y(Alignment::Center)
            .width(Length::Fill)
    ]
    .align_y(Alignment::Center);
    if let Some(t) = trail {
        r = r.push(container(t).padding(Padding {
            left: s.space_s,
            ..Padding::ZERO
        }));
    }
    container(r)
        .padding(Padding::from([s.space_xs, s.space_s]))
        .width(Length::Fill)
        .into()
}

fn tile<'a>(glyph: &'a str, class: TextClass) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    container(icon(glyph).class(class))
        .center(s.control_lg)
        .class(Container::Tile { accent: false })
        .into()
}

fn small<'a>(label: &'a str) -> ewe::widget::button::Button<'a, Message> {
    button(label).size(ControlSize::Sm)
}

fn switch_row<'a>(title: &'a str, desc: &'a str, on: bool, f: Option<fn(bool) -> Message>) -> Element<'a, Message> {
    let mut r = list_row(title).wrap(true);
    if !desc.is_empty() {
        r = r.description(desc);
    }
    r.trailing(switch(on).on_toggle_maybe(f)).into()
}

fn tone_of(t: &str) -> TextClass {
    match t {
        "success" => TextClass::Tone(Tone::Success),
        "info" => TextClass::Tone(Tone::Info),
        "warning" => TextClass::Tone(Tone::Warning),
        "danger" => TextClass::Tone(Tone::Danger),
        _ => TextClass::Primary,
    }
}

/// "5 min", "1 h", "Never".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockAfter(pub u64);

impl std::fmt::Display for LockAfter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            0 => f.write_str("Never"),
            m if m < 60 => write!(f, "{m} min"),
            m => write!(f, "{} h", m / 60),
        }
    }
}

const LOCK_AFTER: [LockAfter; 6] = [
    LockAfter(5),
    LockAfter(15),
    LockAfter(30),
    LockAfter(60),
    LockAfter(240),
    LockAfter(0),
];

const KEEPERS: [(&str, &str); 4] = [
    ("gnome-keyring", "GNOME Keyring"),
    ("ewe-safe", "ewe Safe"),
    ("kwallet", "KWallet"),
    ("other", "another app"),
];

fn keyring<'a>(st: &'a State, cx: &'a Cx, kr: &'a Value) -> Vec<Element<'a, Message>> {
    let s = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let owner = s(kr, "owner");
    let needs = kr.get("needs_repair").and_then(Value::as_bool) == Some(true);
    let keeper = KEEPERS
        .iter()
        .find(|(k, _)| *k == owner)
        .map_or_else(|| "No keyring runs now".to_string(), |(_, n)| format!("Kept by {n}"));
    let line = if owner == "none" {
        "It starts when an app needs it."
    } else if needs {
        "Your apps save into a second keyring with its own password."
    } else if owner == "ewe-safe" {
        "ewe Safe keeps them, on this computer only."
    } else {
        "It opens with your login password when you sign in."
    };
    let mut parts: Vec<Element<'a, Message>> = vec![look::section(
        "Keyring",
        "Apps keep their passwords here, like ewe Sync’s account. They stay on this computer.",
        false,
        Some(section_id("keyring")),
    )];
    if needs {
        parts.push(look::alert(
            Tone::Warning,
            "triangle-alert",
            "The keyring asks for a password at every start",
            vec![look::alert_line(
                "The fix moves everything into your login keyring, which opens when you sign in. The keyring may ask for the old password one last time. The old keyring stays as a backup.",
            )],
            vec![
                button(if st.kr_busy { "Fixing…" } else { "Fix the keyring password prompt" })
                    .icon("key-round")
                    .primary()
                    .size(ControlSize::Sm)
                    .on_press_maybe((!st.kr_busy).then(|| m(Msg::Repair)))
                    .into(),
            ],
        ));
    }
    let mut head = list_row(keeper).description(line).tile("key-round").wrap(true);
    if owner != "none" {
        head = head.trailing(
            badge(if needs { "Asks at start" } else { "Opens at sign-in" })
                .tone(if needs { Tone::Warning } else { Tone::Success }),
        );
    }
    let mut rows: Vec<Element<'a, Message>> = vec![head.into()];
    let empty = Vec::new();
    let items = st
        .kr_list
        .as_ref()
        .and_then(|l| l.get("items"))
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    let locked = st
        .kr_list
        .as_ref()
        .and_then(|l| l.get("locked"))
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    let now = cx.now();
    for it in items {
        let label = s(it, "label");
        let modified = s(it, "modified");
        let when = if modified.is_empty() {
            String::new()
        } else {
            format::day(&modified, &now)
        };
        let desc = [s(it, "app"), when]
            .into_iter()
            .filter(|x| !x.is_empty())
            .collect::<Vec<_>>()
            .join(" · ");
        rows.push(
            list_row(if label.is_empty() { "No name".to_string() } else { label })
                .description(desc)
                .tile("app-window")
                .wrap(true)
                .into(),
        );
    }
    for c in locked {
        let label = s(c, "label");
        let n = c.get("items").and_then(Value::as_u64).unwrap_or(0);
        rows.push(
            list_row(if label.is_empty() { s(c, "collection") } else { label })
                .description(format!(
                    "Locked · {n} {}",
                    if n == 1 { "password" } else { "passwords" }
                ))
                .tile("lock")
                .wrap(true)
                .into(),
        );
    }
    if st.kr_list.is_some() && items.is_empty() && locked.is_empty() && owner != "none" {
        rows.push(
            row_with(
                space().width(0).into(),
                xs("No app passwords yet. Apps add one here when they first need it.")
                    .class(TextClass::Muted)
                    .into(),
                None,
            ),
        );
    }
    parts.push(list(rows));
    parts.push(look::muted("ewe Safe shows only names and dates here, never the passwords."));
    parts
}

/// The settings page.
pub fn view<'a>(st: &'a State, cx: &'a Cx) -> Element<'a, Message> {
    let t = ewe::theme::tokens();
    let s = t.size;
    let ro = cx.read_only();
    let place = cx.place();
    let kind = cx.place_kind();
    let host = if kind == "nextcloud" { server(st) } else { String::new() };
    let place_line = if place.is_object() {
        let h = host
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .trim_end_matches('/')
            .to_string();
        [h, place.get("location").and_then(Value::as_str).unwrap_or("").to_string()]
            .into_iter()
            .filter(|x| !x.is_empty())
            .collect::<Vec<_>>()
            .join(" · ")
    } else {
        String::new()
    };
    let mut parts: Vec<Element<'a, Message>> = vec![look::section("Place", "", true, None)];
    let mut place_rows: Vec<Element<'a, Message>> = vec![
        list_row(format::place_label(kind))
            .description(place_line)
            .tile(format::place_icon(kind))
            .wrap(true)
            .into(),
    ];
    if let Some((state, desc, action)) = format::sync_detail(cx.sync(), kind, &host, &cx.now()) {
        let mut r = list_row(state.word)
            .leading(tile(state.icon, tone_of(state.tone)))
            .wrap(true);
        if !desc.is_empty() {
            r = r.description(desc);
        }
        if action == Some("ewe-sync") {
            r = r.trailing(small("Open ewe Sync").on_press(m(Msg::OpenEweSync)));
        }
        place_rows.push(r.into());
    }
    parts.push(list(place_rows));
    parts.push(look::muted(
        "ewe Safe saves and syncs by itself. ewe Sync shows the same state. Moving a safe to another place comes in a later version.",
    ));

    // Security
    parts.push(look::section("Security", "", false, None));
    let lock_after = LockAfter(num(cx, "lock_after_minutes", 0));
    let clear_after = num(cx, "clipboard_clear_seconds", 30);
    let login = login_on(cx);
    let login_busy = cx.busy == "login-enable" || cx.busy == "login-disable";
    let mut sec: Vec<Element<'a, Message>> = vec![
        switch_row(
            "Lock when the screen locks",
            "",
            opt_in(cx, "lock_on_screen_lock"),
            Some(|v| m(Msg::Set("lock_on_screen_lock", json!(v)))),
        ),
        switch_row(
            "Lock before sleep",
            "",
            opt_in(cx, "lock_on_sleep"),
            Some(|v| m(Msg::Set("lock_on_sleep", json!(v)))),
        ),
        list_row("Lock after")
            .description("Time without using ewe Safe")
            .wrap(true)
            .trailing(
                select(&LOCK_AFTER[..], Some(lock_after))
                    .size(ControlSize::Sm)
                    .width(Length::Shrink)
                    .on_change(|v: LockAfter| m(Msg::Set("lock_after_minutes", json!(v.0)))),
            )
            .into(),
        list_row("Clear copied passwords after")
            .wrap(true)
            .trailing(
                segmented(
                    [10u64, 30, 90].map(|sec| Segment::new(sec, format!("{sec} s"))),
                    clear_after,
                )
                // ≤ 640 px a segmented control's items grow to `control-md`
                // (app.css, so it can take a second line)
                .size(if cx.tier().narrow {
                    ControlSize::Md
                } else {
                    ControlSize::Sm
                })
                .on_change(|v| m(Msg::Set("clipboard_clear_seconds", json!(v)))),
            )
            .into(),
        switch_row(
            "Unlock with my login password",
            "With this on, ewe Safe on this computer is as strong as your login password. Your copy in Nextcloud still needs your master password.",
            login,
            (!login_busy).then_some(|v| m(Msg::LoginToggle(v))),
        ),
    ];
    if login {
        sec.push(switch_row(
            "Unlock ewe Safe when I sign in",
            "Open your safe as the computer starts, with no extra step. Off, ewe Safe waits for your login or master password.",
            flag(cx, "unlock_at_login"),
            Some(|v| m(Msg::Set("unlock_at_login", json!(v)))),
        ));
    }
    sec.push(
        list_row("Master password")
            .description("Your other computers and phones will ask for the new one once.")
            .wrap(true)
            .trailing(small("Change…").on_press_maybe((!ro).then(|| m(Msg::PwOpen))))
            .into(),
    );
    sec.push(
        list_row("Emergency Kit")
            .description("Where your safe lives, on one printed page.")
            .wrap(true)
            .trailing(small("Print…").icon("printer").on_press(m(Msg::Kit(true))))
            .into(),
    );
    parts.push(list(sec));

    // Cards and addresses
    parts.push(look::section(
        "Cards and addresses",
        "",
        false,
        Some(section_id("cards")),
    ));
    let conv_busy = st.conv.as_ref().is_some_and(|c| c.busy);
    parts.push(list([
        switch_row(
            "Ask for my password before filling a card",
            "ewe Browser fills a card only after you type your password. Once is enough for 5 minutes.",
            flag(cx, "confirm_cards"),
            Some(|v| m(Msg::Set("confirm_cards", json!(v)))),
        ),
        list_row("Cards from an earlier import")
            .description(
                "1Password’s cards and identities that came in as notes. ewe Safe can turn them into cards and addresses.",
            )
            .wrap(true)
            .trailing(small("Check…").on_press_maybe((!ro && !conv_busy).then(|| m(Msg::ConvCheck))))
            .into(),
    ]));
    parts.push(
        row![
            container(icon("shield-check").px(s.icon_sm).class(TextClass::Tone(Tone::Success))).padding(
                Padding {
                    top: t.shape.border_1,
                    ..Padding::ZERO
                }
            ),
            xs(format!("Kept like your passwords. {}", format::ENCRYPTED_NOTE))
                .class(TextClass::Muted)
                .width(Length::Fill)
        ]
        .spacing(s.space_xs)
        .align_y(Alignment::Start)
        .into(),
    );

    // Keyring
    if let Some(kr) = &st.kr {
        parts.extend(keyring(st, cx, kr));
    }

    // Import and export
    parts.push(look::section("Import and export", "", false, None));
    let danger = ewe::theme::color(t.color.danger);
    let muted = ewe::theme::color(t.color.text_muted);
    let later: Span<'a, ()> = span("Comes in a later version. ").font(ewe::font::SANS).color(muted);
    let csv_line: Element<'a, Message> = rich_text![
        later,
        span("Anyone who gets this file can read every password.")
            .font(ewe::font::SANS)
            .color(danger),
    ]
    .size(s.font_xs)
    .line_height(ewe::iced::Pixels(s.line_xs))
    .width(Length::Fill)
    .into();
    parts.push(list([
        list_row("Import")
            .description("From 1Password: its export file, its CSV, or straight from the 1Password app.")
            .tile("file-down")
            .wrap(true)
            .trailing(small("Import…").on_press_maybe((!ro).then_some(Message::Go(View::Import))))
            .into(),
        list_row("Export a KeePass copy")
            .description("A .kdbx file. You can give it a different password. Comes in a later version.")
            .tile("file-key-2")
            .wrap(true)
            .trailing(small("Export…"))
            .into(),
        row_with(
            tile("file-up", TextClass::Primary),
            column![sm("Export as CSV").class(TextClass::Primary), csv_line]
                .width(Length::Fill)
                .into(),
            Some(small("Export CSV…").into()),
        ),
    ]));

    // About
    parts.push(look::section("About", "", false, None));
    let v = cx.version();
    parts.push(list([list_row(if v.is_empty() {
        "ewe Safe".to_string()
    } else {
        format!("ewe Safe {v}")
    })
    .description("Passwords, passkeys and SSH keys, in a standard KeePass file. Part of ewe.")
    .tile("vault")
    .wrap(true)
    .into()]));

    column![
        look::page_head(
            "Settings",
            "Where your safe lives, how it locks, and import and export.",
            None,
            st.scrolled
        ),
        look::page_body(parts, page_id(), |y| m(Msg::Scrolled(y)))
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

// ── scenes and the dev mock ─────────────────────────────────────────────

/// A settings scene's steps (mock-shots.sh's).
pub fn scene(_st: &mut State, cx: &mut Cx, scene: &str) -> Task<Message> {
    let b = crate::demo::scene_base(scene);
    if !b.starts_with("settings") {
        return Task::none();
    }
    cx.ui.go(View::Settings);
    let typed = |v: &str| Secret::new(v.into());
    let msgs: Vec<Message> = match b {
        "settings-cards" => vec![m(Msg::ScrollTo("cards"))],
        "settings-keyring"
        | "settings-keyring-broken"
        | "settings-keyring-locked"
        | "settings-keyring-none"
        | "settings-keyring-safe" => vec![m(Msg::ScrollTo("keyring"))],
        "settings-keyring-fixing" | "settings-keyring-fixed" => {
            vec![m(Msg::ScrollTo("keyring")), m(Msg::Repair)]
        }
        "settings-end" => vec![m(Msg::ScrollEnd)],
        "settings-password" => vec![m(Msg::PwOpen)],
        "settings-password-typed" => vec![
            m(Msg::PwOpen),
            m(Msg::PwA(typed("amble-crisp-lantern-oyster"))),
            m(Msg::PwB(typed("amble-crisp-lantern-oyster"))),
        ],
        "settings-password-mismatch" => vec![
            m(Msg::PwOpen),
            m(Msg::PwA(typed("amble-crisp-lantern-oyster"))),
            m(Msg::PwB(typed("amble-crisp"))),
            m(Msg::PwSubmit),
        ],
        "settings-password-busy" => vec![
            m(Msg::PwOpen),
            m(Msg::PwA(typed("amble-crisp-lantern-oyster"))),
            m(Msg::PwB(typed("amble-crisp-lantern-oyster"))),
            m(Msg::PwSubmit),
        ],
        "settings-login-dialog" => vec![m(Msg::LoginToggle(true))],
        "settings-login-dialog-error" => vec![
            m(Msg::LoginToggle(true)),
            m(Msg::LoginInput(typed("nope"))),
            m(Msg::LoginSubmit),
        ],
        "settings-convert" | "settings-convert-none" => {
            vec![m(Msg::ScrollTo("cards")), m(Msg::ConvCheck)]
        }
        "settings-kit" => vec![m(Msg::Kit(true))],
        _ => vec![],
    };
    let scroll = msgs.iter().find_map(|x| match x {
        Message::Screen(ScreenMsg::Settings(Msg::ScrollTo(n))) => Some(m(Msg::ScrollTo(n))),
        Message::Screen(ScreenMsg::Settings(Msg::ScrollEnd)) => Some(m(Msg::ScrollEnd)),
        _ => None,
    });
    Task::batch([
        look::steps(Duration::from_millis(700), Duration::from_millis(250), msgs), // ewe-lint: allow(raw-duration)
        scroll.map_or_else(Task::none, look::again),
    ])
}

fn fail(error: &str, message: &str) -> Value {
    json!({"ok": false, "error": error, "message": message})
}

fn ago(minutes: i64) -> String {
    let t = crate::demo::clock().timestamp() - jiff::SignedDuration::from_secs(minutes * 60);
    t.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// The demo's keyring (`keyring=` in the dev mock): kept with the demo's
/// `[safe]` under a key of its own, so a repair can change it.
const KEYRING: &str = "_demo_keyring";

/// The dev mock's answers to `passwd`, login unlock, `convert` and the
/// keyring verbs (devmock.js).
pub fn demo(d: &Demo, verb: &str, a: &Value) -> Option<Value> {
    if !matches!(
        verb,
        "passwd"
            | "login-enable"
            | "login-disable"
            | "convert"
            | "keyring-status"
            | "keyring-list"
            | "keyring-repair"
    ) {
        return None;
    }
    let mut st = d.state.lock().expect("the demo's state");
    if st.sw.daemon_down {
        return None;
    }
    let mode = st.settings[KEYRING].as_str().unwrap_or("fine").to_string();
    let broken = mode == "broken" || mode == "locked";
    Some(match verb {
        "passwd" => {
            if a.get("new_password").and_then(Value::as_str).unwrap_or("").is_empty() {
                fail("bad-request", "A new password is needed.")
            } else {
                json!({"ok": true})
            }
        }
        "login-enable" => {
            if st.sw.locked && a.get("password").and_then(Value::as_str) != Some("mock") {
                return Some(fail("wrong-key", "That password doesn't open the safe."));
            }
            st.sw.login = true;
            json!({"ok": true, "enabled": true})
        }
        "login-disable" => {
            st.sw.login = false;
            json!({"ok": true, "enabled": false})
        }
        "convert" => {
            if st.sw.locked {
                return Some(fail("locked", "Safe is locked."));
            }
            let found = d.extra.contains_key("setup:convert");
            let converted = if found {
                json!([
                    {"item_id": "0b6d2a1c-c0c0-4c3d-8e9f-0a1b2c3d4e01", "title": "Visa (1Password)", "kind": "card"},
                    {"item_id": "0b6d2a1c-c0c1-4c3d-8e9f-0a1b2c3d4e01", "title": "Sam Shepherd", "kind": "address"},
                ])
            } else {
                json!([])
            };
            let skipped = if found {
                json!([{"title": "Store card", "reason": "Safe found no card number in it"}])
            } else {
                json!([])
            };
            json!({"ok": true, "converted": converted, "skipped": skipped})
        }
        "keyring-status" => json!({
            "ok": true,
            "owner": match mode.as_str() { "none" => "none", "safe" => "ewe-safe", _ => "gnome-keyring" },
            "default": if mode == "none" { Value::Null } else if broken { json!("Default_keyring") } else { json!("login") },
            "needs_repair": broken,
        }),
        "keyring-list" => {
            let coll = if mode == "broken" { "Default_keyring" } else { "login" };
            let mut items = if mode == "none" {
                vec![]
            } else {
                vec![
                    json!({"label": "ewe cloud", "app": "ewe-cloud", "modified": ago(60 * 24 * 3)}),
                    json!({"label": "Chrome Safe Storage", "app": "chrome", "modified": ago(60 * 24 * 90)}),
                ]
            };
            if mode != "none" && mode != "locked" {
                items.push(json!({"label": "ewe mail (sam@example.org)", "app": "ewe-mail", "collection": coll, "modified": ago(60 * 24 * 30)}));
                items.push(json!({"label": "ewe companion: anthropic API key", "app": "ewe-companion", "collection": coll, "modified": ago(60 * 24 * 8)}));
            }
            items.sort_by(|x, y| {
                x["label"]
                    .as_str()
                    .unwrap_or("")
                    .to_lowercase()
                    .cmp(&y["label"].as_str().unwrap_or("").to_lowercase())
            });
            let locked = if mode == "locked" {
                json!([{"collection": "Default_keyring", "label": "Default keyring", "items": 2}])
            } else {
                json!([])
            };
            json!({"ok": true, "items": items, "locked": locked})
        }
        _ => {
            if mode == "none" {
                return Some(fail("source-error", "No keyring runs now."));
            }
            if !broken {
                return Some(json!({"ok": true, "already": true, "fixed": true, "moved": 0, "replaced": 0,
                    "message": "The keyring is fine: “default” already is your login keyring."}));
            }
            st.settings[KEYRING] = json!("fine");
            json!({"ok": true, "fixed": true, "moved": 2, "replaced": 0, "duplicates": 1})
        }
    })
}

/// A settings scene's data: the safe open, the switches of its query
/// (`login=`, `sync=`, `keyring=`, `convert=`, `readonly=`).
pub fn demo_scene(d: &mut Demo, scene: &str) {
    let b = crate::demo::scene_base(scene);
    if !b.starts_with("settings") {
        return;
    }
    {
        let mut st = d.state.lock().expect("the demo's state");
        st.sw.locked = false;
        match b {
            "settings-login-on" => st.sw.login = true,
            "settings-readonly" => st.sw.read_only = true,
            _ => {}
        }
        if let Some(sync) = b.strip_prefix("settings-sync-") {
            st.sw.sync = sync.into();
        }
        let keyring = match b {
            "settings-keyring-broken" | "settings-keyring-fixing" | "settings-keyring-fixed" => Some("broken"),
            "settings-keyring-locked" => Some("locked"),
            "settings-keyring-none" => Some("none"),
            "settings-keyring-safe" => Some("safe"),
            _ => None,
        };
        if let Some(k) = keyring {
            st.settings[KEYRING] = json!(k);
        }
    }
    match b {
        "settings-convert" => {
            d.extra.insert("setup:convert".into(), json!(true));
        }
        "settings-password-busy" => d.hung.push("passwd".into()),
        "settings-keyring-fixing" => d.hung.push("keyring-repair".into()),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_after_reads_as_0_5_3_wrote_it() {
        let words: Vec<String> = LOCK_AFTER.iter().map(ToString::to_string).collect();
        assert_eq!(words, ["5 min", "15 min", "30 min", "1 h", "4 h", "Never"]);
    }

    #[test]
    fn the_flags_read_strings_and_booleans() {
        let mut cx = Cx::new(
            crate::back::Api::stand_in(std::sync::Arc::new(Demo::new(true))),
            true,
        );
        cx.settings = json!({"lock_on_sleep": "true", "confirm_cards": false, "lock_after_minutes": "15"});
        assert!(opt_in(&cx, "lock_on_sleep") && !opt_in(&cx, "lock_on_screen_lock"));
        assert!(!flag(&cx, "confirm_cards") && flag(&cx, "unlock_at_login"));
        assert_eq!(num(&cx, "lock_after_minutes", 0), 15);
        assert_eq!(num(&cx, "clipboard_clear_seconds", 30), 30);
    }
}
