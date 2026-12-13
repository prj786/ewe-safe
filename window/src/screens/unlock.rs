//! Unlock (Unlock.svelte) — in the window's pane, or `compact`: the
//! `--unlock` process the Passwords plugin opens (560×200, floated by
//! hyprland.lua), which exits 0 once the safe is open and 1 when closed.
//! The master password is typed here, never into the shell.
//!
//! Login unlock (docs/SYSTEM.md §2): when it is on, the field asks for the
//! login password, with "Use master password instead". "The master
//! password was changed" (`key-changed`) asks for the new one.
//!
//! **The secret**: what is typed lives in [`State::password`] (a
//! [`Secret`]: never printed, wiped on drop). Submit moves it into the
//! request at once — the field is empty while the daemon answers — and
//! `safe_client` wipes it once sent. Locking, closing and leaving the screen
//! wipe a half-typed one.

use ewe::iced::widget::{Id, column, container, row};
use ewe::prelude::*;
use ewe::theme::{Container, Text as TextClass};
use ewe::widget::{Variant, button, text_field};
use serde_json::Value;

use crate::app::{KeyAct, Message};
use crate::back::Reply;
use crate::cx::Cx;
use crate::demo::Demo;
use crate::format;
use crate::parts::kit::{self, xs};
use crate::screens::{Layers, Prompt, ScreenMsg, Showing};
use crate::secret::Secret;

#[derive(Debug, Default)]
pub struct State {
    pub password: Secret,
    /// The password shows as typed (the eye).
    pub show: bool,
    pub wrong: bool,
    pub error: String,
    /// None = follow whether login unlock is on; Some = the person chose.
    pub use_login: Option<bool>,
    /// On screen: settings read and the field focused once per showing.
    pub mounted: bool,
    /// Numbers each submit.
    pub seq: u64,
}

#[derive(Debug, Clone)]
pub enum Msg {
    Input(Secret),
    ToggleShow,
    Submit,
    /// The daemon answered submit `seq`.
    Answered(u64, Reply),
    ToggleMode,
    /// "Later" on the changed-key dialog.
    Later,
}

fn m(msg: Msg) -> Message {
    Message::Screen(ScreenMsg::Unlock(msg))
}

pub fn field_id() -> Id {
    Id::new("unlock-password")
}

fn login_on(cx: &Cx) -> bool {
    cx.unlock_methods().iter().any(|x| x == "login")
}

/// The login field, unless the master key changed or the person chose.
pub fn login_mode(st: &State, cx: &Cx) -> bool {
    !cx.key_changed && st.use_login.unwrap_or_else(|| login_on(cx))
}

fn label(st: &State, cx: &Cx) -> &'static str {
    if cx.key_changed {
        "New master password"
    } else if login_mode(st, cx) {
        "Your login password"
    } else {
        "Master password"
    }
}

/// The place (`status.place`, or the offered one), its kind and location.
fn place(cx: &Cx) -> Option<(String, String)> {
    let s = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let p = cx.place();
    if p.is_object() {
        return Some((s(p, "kind"), s(p, "location")));
    }
    let o = cx.offer();
    o.is_object().then(|| (s(o, "place"), s(o, "location")))
}

/// "Your ewe account · ewe/safe/passwords.kdbx"; a This-computer safe's
/// location is a full path: its file name says enough.
pub fn where_line(cx: &Cx) -> String {
    let Some((kind, loc)) = place(cx) else {
        return String::new();
    };
    let loc = if kind == "local" {
        loc.rsplit('/').next().unwrap_or("").to_string()
    } else {
        loc
    };
    [format::place_label(&kind).to_string(), loc]
        .into_iter()
        .filter(|x| !x.is_empty())
        .collect::<Vec<_>>()
        .join(" · ")
}

fn truthy(v: &Value) -> bool {
    v.as_bool() == Some(true) || v.as_str() == Some("true")
}

/// When the safe locks by itself, from `[safe]`.
pub fn lock_line(cx: &Cx) -> String {
    let minutes = cx
        .setting("lock_after_minutes")
        .as_f64()
        .or_else(|| cx.setting("lock_after_minutes").as_str().and_then(|s| s.parse().ok()))
        .unwrap_or(0.0);
    let mut when = Vec::new();
    if truthy(cx.setting("lock_on_screen_lock")) {
        when.push("when the screen locks".to_string());
    }
    if truthy(cx.setting("lock_on_sleep")) {
        when.push("before sleep".to_string());
    }
    if minutes > 0.0 {
        let t = if minutes < 60.0 {
            format!("{} min", js_num(minutes))
        } else {
            format!("{} h", js_num(minutes / 60.0))
        };
        when.push(format!("after {t} without use"));
    }
    if when.is_empty() {
        return "ewe Safe stays open until this computer turns off, or until you lock it.".into();
    }
    format!("ewe Safe locks {}.", when.join(", "))
}

/// A number as JavaScript prints it (`90 / 60` is `1.5`, `60 / 60` is `1`).
fn js_num(n: f64) -> String {
    if n.fract() == 0.0 {
        format!("{}", n as i64)
    } else {
        format!("{n}")
    }
}

pub fn update(st: &mut State, cx: &mut Cx, msg: Msg) -> Task<Message> {
    match msg {
        Msg::Input(s) => {
            st.password = s;
            st.wrong = false;
            Task::none()
        }
        Msg::ToggleShow => {
            st.show = !st.show;
            Task::none()
        }
        Msg::Submit => {
            if cx.busy == "unlock" {
                return Task::none();
            }
            if st.password.is_empty() {
                return ewe::focus::to(field_id());
            }
            // moved out of the field at once: it is empty while the daemon answers
            let pw = std::mem::take(&mut st.password);
            st.wrong = false;
            st.error.clear();
            st.seq += 1;
            let seq = st.seq;
            let login = login_mode(st, cx);
            cx.busy = "unlock";
            let api = cx.api.clone();
            Task::perform(
                async move {
                    if login {
                        api.unlock_login(pw).await
                    } else {
                        api.unlock(pw).await
                    }
                },
                move |r| m(Msg::Answered(seq, r)),
            )
        }
        Msg::Answered(seq, r) => {
            cx.busy = "";
            cx.take(&r);
            if seq != st.seq {
                return Task::none();
            }
            if r.ok() {
                cx.key_changed = false;
                if cx.compact {
                    // the `--unlock` prompt: the daemon said yes, the answer is 0
                    return Task::batch([Task::done(Message::Refresh), Task::done(Message::Quit(0))]);
                }
                return Task::done(Message::Refresh);
            }
            match r.error() {
                "wrong-key" => {
                    st.wrong = true;
                    ewe::focus::to(field_id())
                }
                "too-many-tries" => {
                    // the login password is locked out: the master password
                    st.use_login = Some(false);
                    st.error = r
                        .message()
                        .unwrap_or("Too many tries. Use your master password.")
                        .to_string();
                    ewe::focus::to(field_id())
                }
                "not-enabled" => {
                    st.use_login = Some(false);
                    ewe::focus::to(field_id())
                }
                "key-changed" => Task::none(),
                _ => {
                    st.error = r.message().unwrap_or("Couldn’t unlock.").to_string();
                    Task::none()
                }
            }
        }
        Msg::ToggleMode => {
            st.use_login = Some(!login_mode(st, cx));
            st.password.clear();
            st.wrong = false;
            st.error.clear();
            ewe::focus::to(field_id())
        }
        Msg::Later => {
            cx.key_changed = false;
            Task::none()
        }
    }
}

/// On screen (the window's lock, or the `--unlock` prompt): read `[safe]`
/// and put the focus in the field, once per showing. Off screen: a
/// half-typed password goes. Only the `--unlock` prompt is this screen's: a
/// focus asked for in `--confirm` or `--approve` would take theirs (iced's
/// focus unfocuses every other control, even when the id isn't there).
pub fn follow(st: &mut State, cx: &mut Cx, on: Showing) -> Task<Message> {
    let prompt = on == Showing::Prompt(Prompt::Unlock);
    let here = on == Showing::Unlock || (prompt && cx.status.is_some());
    if here && !st.mounted {
        st.mounted = true;
        if prompt {
            // the prompt shows no lock line: no `[safe]` read, the focus at once
            crate::trace::mark("field");
            return ewe::focus::to(field_id());
        }
        let api = cx.api.clone();
        let settings = Task::perform(async move { api.settings_get().await }, Message::Settings);
        return Task::batch([settings, ewe::focus::to(field_id())]);
    }
    if !here && st.mounted {
        st.mounted = false;
        forget(st);
    }
    Task::none()
}

pub fn forget(st: &mut State) {
    st.password.clear();
    st.show = false;
}

/// Esc closes the prompt: the answer is no.
pub fn escape(st: &mut State, _cx: &mut Cx) -> Task<Message> {
    forget(st);
    Task::done(Message::Quit(1))
}

/// Keys in the window's lock screen (nothing beyond the field's own).
pub fn key(_st: &mut State, _cx: &mut Cx, _k: KeyAct) -> Task<Message> {
    Task::none()
}

pub fn subscription(_st: &State, _cx: &Cx) -> Subscription<Message> {
    Subscription::none()
}

/// The password field (`ph`: the compact window has no label, so the field
/// says what it wants).
fn field<'a>(st: &'a State, cx: &'a Cx, lg: bool, ph: bool) -> ewe::widget::TextField<'a, Message> {
    let l = label(st, cx);
    let mut f = text_field(if ph { l } else { "" }, st.password.expose())
        .id(field_id())
        .secure(!st.show)
        .mono(st.show)
        .on_input(|s| m(Msg::Input(Secret::new(s))))
        .on_submit(m(Msg::Submit))
        .trailing_action(
            if st.show { "eye-off" } else { "eye" },
            if st.show { "Hide password" } else { "Show password" },
            m(Msg::ToggleShow),
        )
        .invalid(st.wrong);
    if lg {
        f = f.size(ControlSize::Lg);
    }
    f
}

fn switcher<'a>(st: &'a State, cx: &'a Cx) -> Option<Element<'a, Message>> {
    if !login_on(cx) || cx.key_changed {
        return None;
    }
    let words = if login_mode(st, cx) {
        "Use master password instead"
    } else {
        "Use your login password instead"
    };
    Some(
        button(words)
            .variant(Variant::Ghost)
            .size(ControlSize::Sm)
            .on_press(m(Msg::ToggleMode))
            .into(),
    )
}

fn helper_error<'a>(words: String) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    row![
        icon("circle-x").px(s.icon_sm).class(TextClass::Tone(Tone::Danger)),
        xs(words).class(TextClass::Tone(Tone::Danger))
    ]
    .spacing(s.space_xs)
    .align_y(Alignment::Center)
    .into()
}

const WRONG: &str = "Wrong password. Check Caps Lock and try again.";

/// In the window's pane: the rail stays, so unlocking moves nothing.
pub fn view<'a>(st: &'a State, cx: &'a Cx) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let busy = cx.busy == "unlock";
    let w = where_line(cx);
    let mut head = column![
        kit::ty(Type::H2, "ewe Safe is locked")
            .class(TextClass::Primary)
            .align_x(Alignment::Center)
    ]
    .spacing(s.space_xs)
    .align_x(Alignment::Center);
    if !w.is_empty() {
        head = head.push(xs(w).class(TextClass::Muted).align_x(Alignment::Center));
    }
    let mut f = field(st, cx, true, false).label(label(st, cx));
    if st.wrong {
        f = f.error(WRONG);
    } else if !st.error.is_empty() {
        f = f.error(st.error.clone());
    }
    let unlock = button(if busy { "Unlocking…" } else { "Unlock" })
        .primary()
        .size(ControlSize::Lg)
        .block()
        .on_press_maybe((!busy).then(|| m(Msg::Submit)));
    let mut parts: Vec<Element<'a, Message>> = vec![
        kit::tile("lock", s.icon_4xl),
        head.into(),
        container(f).width(Length::Fill).into(),
        container(unlock).width(Length::Fill).into(),
    ];
    if let Some(sw) = switcher(st, cx) {
        parts.push(sw);
    }
    parts.push(
        xs(lock_line(cx))
            .class(TextClass::Muted)
            .align_x(Alignment::Center)
            .into(),
    );
    if let Some(u) = cx.upgrade_from() {
        parts.push(
            xs(format!(
                "This file is {u}. ewe Safe saves it as KDBX 4.1 and keeps a copy of the original in its backups."
            ))
            .class(TextClass::Muted)
            .align_x(Alignment::Center)
            .into(),
        );
    }
    kit::centred(parts, true, s.space_md)
}

/// "The master password was changed" over the lock screen.
pub fn layers<'a>(st: &'a State, cx: &'a Cx) -> Layers<'a> {
    let mut l = Layers::default();
    if !cx.key_changed || st.mounted.then_some(()).is_none() {
        return l;
    }
    let by = cx
        .sync()
        .get("by_machine")
        .and_then(Value::as_str)
        .filter(|b| !b.is_empty())
        .unwrap_or("another computer");
    let busy = cx.busy == "unlock";
    let mut f = field(st, cx, false, false).label("New master password");
    if st.wrong {
        f = f.error(WRONG);
    }
    l.dialog = Some(
        ewe::widget::dialog("The master password was changed")
            .description(format!(
                "It was changed on {by}. Type the new password to keep using your safe. Changes on this computer are kept."
            ))
            .icon("key-round")
            .push(f)
            .secondary_action("Later", m(Msg::Later))
            .primary_action_maybe("Unlock", (!busy).then(|| m(Msg::Submit)))
            .on_close(m(Msg::Later)),
    );
    l
}

/// `.safe-compact`, every prompt's window: the app tile with `glyph`
/// beside the body, on `surface-raised` with a 1px `border-subtle` edge.
/// The CSS centres the body in `space-md` padding and lets a body taller
/// than that run out over it, as much above as below (`prompt-approve-all`):
/// centring in the whole height with no padding is the same, and never
/// squeezes the buttons.
pub fn compact_shell<'a>(glyph: &'a str, body: Element<'a, Message>) -> Element<'a, Message> {
    let t = ewe::theme::tokens();
    let s = t.size;
    container(
        row![kit::tile(glyph, s.icon_3xl), container(body).width(Length::Fill)]
            .spacing(s.space_md)
            .align_y(Alignment::Center),
    )
    .padding(Padding::from([0.0, s.space_lg]))
    .center_y(Length::Fill)
    .width(Length::Fill)
    .class(Container::Custom(Box::new(|_| {
        let t = ewe::theme::tokens();
        ewe::iced::widget::container::Style {
            background: Some(ewe::iced::Background::Color(ewe::theme::color(t.color.surface_raised))),
            text_color: Some(ewe::theme::color(t.color.text_primary)),
            border: ewe::iced::Border {
                color: ewe::theme::color(t.color.border_subtle),
                width: t.shape.border_1,
                radius: 0.0.into(),
            },
            ..Default::default()
        }
    })))
    .into()
}

/// The compact prompts' frame, for `--confirm` and `--approve` too: the app
/// tile with `glyph`, then `head` (a title and a line), then the rest, `space-s`
/// apart.
pub fn compact_frame<'a>(
    glyph: &'a str,
    title: String,
    line: String,
    rest: Vec<Element<'a, Message>>,
) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let head = column![
        kit::ty(Type::H3, title).class(TextClass::Primary),
        xs(line).class(TextClass::Muted)
    ]
    .spacing(s.space_xs);
    let mut body = column![head].spacing(s.space_s).width(Length::Fill);
    for r in rest {
        body = body.push(r);
    }
    compact_shell(glyph, body.into())
}

/// The `--unlock` window.
pub fn compact<'a>(st: &'a State, cx: &'a Cx) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let offer = cx.offer().is_object();
    if !cx.daemon.available || (cx.status.is_some() && !cx.set_up() && !offer) {
        // nothing to unlock: say why, and Close (exit 1)
        let up = cx.daemon.available;
        let close = button("Close").on_press(Message::Quit(1));
        return compact_frame(
            if up { "vault" } else { "power" },
            if up {
                "There’s no safe on this computer yet".into()
            } else {
                "ewe Safe isn’t running".into()
            },
            if up {
                "Open ewe Safe to create one or open one.".into()
            } else {
                "Its background service doesn’t answer. Open ewe Safe to try again.".into()
            },
            vec![row![close].into()],
        );
    }
    if cx.status.is_none() {
        return crate::app::blank();
    }
    let busy = cx.busy == "unlock";
    let login = login_mode(st, cx);
    let title = if cx.key_changed {
        "The master password was changed".to_string()
    } else if offer {
        let kind = cx.offer().get("place").and_then(Value::as_str).unwrap_or("");
        format!("Open your safe from {}", format::place_name(kind))
    } else {
        "Unlock ewe Safe".to_string()
    };
    let line = if cx.key_changed {
        "Type the new one. Changes on this computer are kept.".to_string()
    } else if login {
        "Type your login password.".to_string()
    } else {
        where_line(cx)
    };
    let unlock = button(if busy { "Unlocking…" } else { "Unlock" })
        .primary()
        .on_press_maybe((!busy).then(|| m(Msg::Submit)));
    let fieldrow = row![container(field(st, cx, false, true)).width(Length::Fill), unlock]
        .spacing(s.space_s)
        .align_y(Alignment::Center);
    let mut rest: Vec<Element<'a, Message>> = vec![fieldrow.into()];
    if st.wrong {
        rest.push(helper_error(WRONG.into()));
    } else if !st.error.is_empty() {
        rest.push(helper_error(st.error.clone()));
    } else {
        rest.push(
            xs("Esc closes this. The Super+P picker opens again once ewe Safe is unlocked.")
                .class(TextClass::Muted)
                .into(),
        );
    }
    if let Some(sw) = switcher(st, cx) {
        // `.safe-switcher`: pulled back by its own padding to line up
        rest.push(
            container(sw)
                .padding(Padding::ZERO)
                .into(),
        );
    }
    compact_frame("lock", title, line, rest)
}

pub fn scene(_st: &mut State, _cx: &mut Cx, _scene: &str) -> Task<Message> {
    Task::none()
}

pub fn demo(_d: &Demo, _verb: &str, _args: &Value) -> Option<Value> {
    None
}

pub fn demo_scene(_d: &mut Demo, _scene: &str) {}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn cx_with(status: Value, settings: Value) -> Cx {
        let mut cx = Cx::new(
            crate::back::Api::stand_in(std::sync::Arc::new(Demo::new(true))),
            true,
        );
        cx.status = Some(Reply(status));
        cx.settings = settings;
        cx
    }

    #[test]
    fn the_lock_line_reads_the_settings() {
        let cx = cx_with(json!({"ok": true}), json!({}));
        assert_eq!(
            lock_line(&cx),
            "ewe Safe stays open until this computer turns off, or until you lock it."
        );
        let cx = cx_with(
            json!({"ok": true}),
            json!({"lock_on_screen_lock": true, "lock_on_sleep": "true", "lock_after_minutes": 90}),
        );
        assert_eq!(
            lock_line(&cx),
            "ewe Safe locks when the screen locks, before sleep, after 1.5 h without use."
        );
    }

    #[test]
    fn where_the_safe_is() {
        let cx = cx_with(
            json!({"ok": true, "place": {"kind": "local", "location": "/home/sam/.local/share/ewe/safe/passwords.kdbx"}}),
            json!({}),
        );
        assert_eq!(where_line(&cx), "This computer only · passwords.kdbx");
        let cx = cx_with(
            json!({"ok": true, "place": null, "offer": {"place": "nextcloud", "location": "ewe/safe/passwords.kdbx"}}),
            json!({}),
        );
        assert_eq!(where_line(&cx), "Your ewe account · ewe/safe/passwords.kdbx");
    }

    #[test]
    fn login_mode_follows_the_methods_until_chosen() {
        let mut cx = cx_with(json!({"ok": true, "unlock_methods": ["password", "login"]}), json!({}));
        let mut st = State::default();
        assert!(login_mode(&st, &cx));
        st.use_login = Some(false);
        assert!(!login_mode(&st, &cx));
        st.use_login = None;
        cx.key_changed = true;
        assert!(!login_mode(&st, &cx));
    }
}
