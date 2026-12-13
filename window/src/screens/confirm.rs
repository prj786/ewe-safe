//! Confirm.svelte: `--confirm --reason TEXT`, a card fill's fresh check
//! (docs/SYSTEM.md §4) — **the items slice**. The same compact process as
//! the unlock prompt (`ewe-safe-unlock`, floated 560×200 by hyprland.lua):
//! the reason is the title ("Type your password to continue" without one);
//! type your password — the login password when login unlock is on, the
//! master password otherwise; the daemon takes either. The safe is already
//! unlocked: this is only a presence check.
//!
//! **Fail closed**: `Message::Quit(0)` only once the daemon's `confirm`
//! answered yes for the password typed last (`app::prompt_outcome` turns
//! anything else into 1): Esc, a close request by the compositor, an error,
//! a wrong password left there — all no. The prompt reads `status` (login
//! unlock on?), no items, no events.
//!
//! **The secret**: what is typed lives in [`State::password`] (a
//! [`Secret`]). Confirm moves it into the one `confirm` request at once —
//! the field is empty while the daemon answers — and `safe_client` wipes it
//! once sent. Esc and closing wipe a half-typed one.

use std::cell::Cell;

use ewe::iced::advanced::widget::operation::{Focusable, Operation, Outcome};
use ewe::iced::advanced::widget::{self as adv, Id};
use ewe::iced::widget::{container, row};
use ewe::iced::{Rectangle, Task as IcedTask};
use ewe::prelude::*;
use ewe::theme::Text as TextClass;
use ewe::widget::{button, text_field};
use serde_json::{Value, json};

use crate::app::Message;
use crate::back::Reply;
use crate::cx::Cx;
use crate::demo::Demo;
use crate::parts::kit::xs;
use crate::screens::{Layers, ScreenMsg, Showing};
use crate::secret::Secret;

#[derive(Debug, Default)]
pub struct State {
    pub password: Secret,
    /// The password shows as typed (the eye).
    pub show: bool,
    pub wrong: bool,
    pub error: String,
    /// `confirm` is on its way.
    pub busy: bool,
    /// Numbers each submit: only the last one's answer counts.
    pub seq: u64,
    /// The field was focused once (Confirm.svelte's `$effect`).
    pub mounted: bool,
    /// The prompt's view was drawn: this process is `--confirm` (a screen's
    /// `follow` doesn't know the mode; a prompt draws only its own view).
    pub drawn: Cell<bool>,
}

#[derive(Debug, Clone)]
pub enum Msg {
    Input(Secret),
    ToggleShow,
    Submit,
    /// The daemon answered submit `seq`.
    Answered(u64, Reply),
}

fn m(msg: Msg) -> Message {
    Message::Screen(ScreenMsg::Confirm(msg))
}

pub fn field_id() -> Id {
    Id::new("confirm-password")
}

/// Login unlock is on: the field asks for the login password.
fn login_on(cx: &Cx) -> bool {
    cx.unlock_methods().iter().any(|x| x == "login")
}

/// "name the password it wants: either works, the one most people know first"
fn label(cx: &Cx) -> &'static str {
    if login_on(cx) {
        "Your login password"
    } else {
        "Your ewe Safe master password"
    }
}

const WRONG: &str = "Wrong password. Check Caps Lock and try again.";
const WHY: &str =
    "ewe Safe asks again before it fills a card. Nothing is saved; this only checks it’s you.";

/// Focus `target` if it is on screen, and touch nothing otherwise: iced's
/// focus operation unfocuses every other control, so a focus for a field
/// another prompt doesn't have would take theirs.
fn focus_if_there(target: Id) -> IcedTask<Message> {
    struct Find {
        target: Id,
        found: bool,
    }
    impl Operation<()> for Find {
        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation<()>)) {
            operate(self);
        }
        fn focusable(&mut self, id: Option<&Id>, _b: Rectangle, _s: &mut dyn Focusable) {
            if id == Some(&self.target) {
                self.found = true;
            }
        }
        fn finish(&self) -> Outcome<()> {
            if self.found {
                Outcome::Chain(Box::new(adv::operation::focusable::focus(
                    self.target.clone(),
                )))
            } else {
                Outcome::None
            }
        }
    }
    adv::operate(Find {
        target,
        found: false,
    })
    .discard()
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
            if st.busy || st.password.is_empty() {
                return focus_if_there(field_id());
            }
            // moved out of the field at once: it is empty while the daemon answers
            let pw = std::mem::take(&mut st.password);
            st.wrong = false;
            st.error.clear();
            st.busy = true;
            st.seq += 1;
            let seq = st.seq;
            // the daemon takes either; send it as the login password when that's on
            let login = login_on(cx);
            let api = cx.api.clone();
            Task::perform(
                async move {
                    if login {
                        api.confirm(None, Some(pw)).await
                    } else {
                        api.confirm(Some(pw), None).await
                    }
                },
                move |r| m(Msg::Answered(seq, r)),
            )
        }
        Msg::Answered(seq, r) => {
            if seq != st.seq {
                return Task::none();
            }
            st.busy = false;
            cx.take(&r);
            if r.ok() {
                // the daemon said yes to this password: the only 0 this prompt gives
                if cx.compact {
                    return Task::done(Message::Quit(0));
                }
                return Task::none();
            }
            if r.error() == "wrong-key" {
                st.wrong = true;
                focus_if_there(field_id())
            } else {
                st.error = r.message().unwrap_or("Couldn’t confirm.").to_string();
                Task::none()
            }
        }
    }
}

/// Esc closes the prompt: the answer is no.
pub fn escape(st: &mut State, _cx: &mut Cx) -> Task<Message> {
    forget(st);
    Task::done(Message::Quit(1))
}

/// The prompt closes (or the safe locks): a half-typed password goes.
pub fn forget(st: &mut State) {
    st.password.clear();
    st.show = false;
}

/// The field takes the focus once the prompt shows (Confirm.svelte's
/// `$effect`), after any other screen's start-up focus.
pub fn follow(st: &mut State, cx: &mut Cx, on: Showing) -> Task<Message> {
    if on != Showing::Prompt || !st.drawn.get() || st.mounted || cx.status.is_none() {
        return Task::none();
    }
    st.mounted = true;
    // a turn later: the unlock screen's own start-up focus (for a field that
    // isn't in this prompt) runs first and would take ours
    Task::perform(async { tokio::task::yield_now().await }, |_| ())
        .then(|_| focus_if_there(field_id()))
}

pub fn subscription(_st: &State, _cx: &Cx) -> Subscription<Message> {
    Subscription::none()
}

pub fn layers<'a>(_st: &'a State, _cx: &'a Cx) -> Layers<'a> {
    Layers::default()
}

fn helper_error<'a>(words: String) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    row![
        icon("circle-x")
            .px(s.line_xs)
            .class(TextClass::Tone(Tone::Danger)),
        xs(words).class(TextClass::Tone(Tone::Danger))
    ]
    .spacing(s.space_xs)
    .align_y(Alignment::Start)
    .into()
}

/// The `--confirm` window (`.safe-compact`): the shield tile, the reason as
/// the title, the field and Confirm, a line under them.
pub fn view<'a>(st: &'a State, cx: &'a Cx, reason: &'a str) -> Element<'a, Message> {
    st.drawn.set(true);
    let s = ewe::theme::tokens().size;
    let l = label(cx);
    let field = text_field(l, st.password.expose())
        .id(field_id())
        .secure(!st.show)
        .mono(st.show)
        .on_input(|v| m(Msg::Input(Secret::new(v))))
        .on_submit(m(Msg::Submit))
        .trailing_action(
            if st.show { "eye-off" } else { "eye" },
            if st.show {
                "Hide password"
            } else {
                "Show password"
            },
            m(Msg::ToggleShow),
        )
        .invalid(st.wrong);
    let confirm = button(if st.busy { "Checking…" } else { "Confirm" })
        .primary()
        .on_press_maybe((!st.busy).then(|| m(Msg::Submit)));
    let fieldrow = row![container(field).width(Length::Fill), confirm]
        .spacing(s.space_s)
        .align_y(Alignment::Center);
    let under: Element<'a, Message> = if st.wrong {
        helper_error(WRONG.into())
    } else if !st.error.is_empty() {
        helper_error(st.error.clone())
    } else {
        xs("Esc cancels.").class(TextClass::Muted).into()
    };
    let title = if reason.is_empty() {
        "Type your password to continue".to_string()
    } else {
        reason.to_string()
    };
    crate::screens::unlock::compact_frame(
        "shield-check",
        title,
        WHY.into(),
        vec![fieldrow.into(), under],
    )
}

/// A scene's steps (mock-shots.sh: what the reference shot typed and pressed).
pub fn scene(_st: &mut State, _cx: &mut Cx, scene: &str) -> Task<Message> {
    let b = crate::demo::scene_base(scene);
    let typed = |pw: &str| m(Msg::Input(Secret::new(pw.into())));
    let steps: Vec<Message> = match b {
        "prompt-confirm-typed" => vec![typed("correct-horse")],
        "prompt-confirm-wrong" => vec![typed("nope"), m(Msg::Submit)],
        "prompt-confirm-busy" | "prompt-confirm-error" => vec![typed("mock"), m(Msg::Submit)],
        _ => return Task::none(),
    };
    Task::batch(steps.into_iter().map(Task::done))
}

/// devmock.js `confirm`: the master password "mock", or the login password
/// "login" when login unlock is on; a locked safe says so.
pub fn demo(d: &Demo, verb: &str, args: &Value) -> Option<Value> {
    if verb != "confirm" {
        return None;
    }
    let st = d.state.lock().expect("the demo's state");
    let fail = |e: &str, msg: &str| json!({"ok": false, "error": e, "message": msg});
    if st.sw.daemon_down {
        return Some(json!({"ok": false, "error": "daemon-unavailable", "message": "Safe's service isn't running (mock)."}));
    }
    if st.sw.not_set_up {
        return Some(fail("not-set-up", "There's no safe on this computer yet."));
    }
    if st.sw.locked {
        return Some(fail("locked", "Safe is locked."));
    }
    let ok = match args.get("login_password").and_then(Value::as_str) {
        Some(lp) => lp == "login",
        None => args.get("password").and_then(Value::as_str) == Some("mock"),
    };
    Some(if ok {
        json!({"ok": true, "confirmed_for": 300})
    } else {
        fail("wrong-key", "That password is wrong.")
    })
}

pub fn demo_scene(d: &mut Demo, scene: &str) {
    if crate::demo::scene_base(scene) == "prompt-confirm-busy" {
        d.hung.push("confirm".into());
    }
}
