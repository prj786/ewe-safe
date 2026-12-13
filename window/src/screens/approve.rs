//! Approve.svelte: `--approve`, the SSH agent's question — "Allow ssh (from
//! git) to use GitHub key?" — a compact process like the unlock prompt (app
//! id `ewe-safe-unlock`, 560×200). The daemon names the program, the key, the
//! paths and the server in `EWE_SAFE_APPROVE_*` ([`crate::launch::Approve`]);
//! the prompt asks the daemon nothing (`Safe::start`).
//!
//! **Fail closed.** The only way to a yes is the Allow button, which sends
//! [`Message::Allow`]: the process prints `allow` and exits 0 (the daemon
//! requires both; `app::prompt_outcome`). Deny, Esc, the 60 s running out,
//! the window closed by the compositor, an error, a panic → exit 1 and
//! nothing printed. **Deny has the focus** from the first frame (an Enter
//! meant for a terminal lands on Deny, never on Allow); Allow is reachable
//! only by the pointer or by moving the focus to it (Tab). The countdown is
//! held in a screenshot (`cx.still`), as the reference shots froze it.
//!
//! Any program running as you can take any name, so the full paths are
//! shown and a program outside the system's folders is called out; a
//! forwarded connection (the key used from another computer) too. `once`
//! (`ssh_confirm = once`): the answer holds for every app and key until the
//! computer turns off, and the question says so.

use std::cell::Cell;
use std::time::Duration;

use ewe::iced::font::Weight;
use ewe::iced::widget::{Id, column, container, row, span, text};
use ewe::iced::Pixels;
use ewe::prelude::*;
use ewe::theme::Text as TextClass;
use ewe::widget::{button, rich_text};
use serde_json::Value;

use crate::app::Message;
use crate::cx::Cx;
use crate::demo::Demo;
use crate::launch::Approve;
use crate::parts::kit::{self, sans};
use crate::screens::{Layers, Prompt, ScreenMsg, Showing};

/// No answer in this many seconds is a Deny (the daemon kills the prompt
/// then too: `PROMPT_WAIT`).
pub const WAIT: u32 = 60;

#[derive(Debug)]
pub struct State {
    /// Seconds left before no answer is a Deny.
    pub left: u32,
    /// The question is on screen (set by its view: only the `--approve`
    /// process draws it), so the countdown runs only there.
    pub shown: Cell<bool>,
    /// Deny was given the focus once the question showed.
    pub focused: bool,
    /// A `status` was seen (none is asked in `--approve`; one that came
    /// anyway): Deny takes the focus again after that round, whatever else
    /// asked for it — a belt to `unlock::follow`'s braces (it focuses only
    /// in `--unlock`).
    pub saw_status: bool,
    /// Allow takes a press: [`ARM`] after the question first showed (a
    /// press meant for whatever was under the pointer when the prompt
    /// appeared is no Allow — polkit agents do the same).
    pub armed: bool,
}

/// How long Allow waits after the question shows before it takes a press.
pub const ARM: Duration = Duration::from_millis(500); // ewe-lint: allow(raw-duration)

impl Default for State {
    fn default() -> Self {
        State {
            left: WAIT,
            shown: Cell::new(false),
            focused: false,
            saw_status: false,
            armed: false,
        }
    }
}

#[derive(Debug, Clone)]
pub enum Msg {
    /// A second went by.
    Tick,
    /// Deny (the button, or Enter on it: it has the focus).
    Deny,
    /// Give Deny the focus (after anything else that asked for it in the
    /// same round).
    FocusDeny,
    /// [`ARM`] went by since the question showed: Allow takes a press.
    Arm,
}

fn m(msg: Msg) -> Message {
    Message::Screen(ScreenMsg::Approve(msg))
}

/// Deny's id: the focus is there first.
pub fn deny_id() -> Id {
    Id::new("safe-approve-deny")
}

/// "Allow ssh (from git) to use GitHub key for github.com?" — the names in
/// semibold; `once`: "Allow SSH keys until this computer turns off?". The
/// names fit the question in [`lines`] lines ([`names`]).
pub fn question(a: &Approve) -> String {
    if a.once {
        return "Allow SSH keys until this computer turns off?".into();
    }
    let (app, key, host) = names(a, lines(a));
    let host = if host.is_empty() {
        String::new()
    } else {
        format!(" for {host}")
    };
    format!("Allow {app} to use {key}{host}?")
}

/// The question's lines at most: three, or two when both warnings show —
/// with the paths (two lines at most), the warnings, the countdown and the
/// buttons it always fits the 200 px that hyprland.lua gives the prompt.
pub fn lines(a: &Approve) -> usize {
    if a.forwarded && !a.system { 2 } else { 3 }
}

/// Characters of the question one line holds (`h3`, 18 px, in the prompt's
/// 432 px of body: Geist runs ~10 px a character), kept a little short.
const PER_LINE: usize = 38;
/// A name is never shortened below this.
const NAME_MIN: usize = 12;

/// The app, the key and the host as the question shows them: each already
/// one clean line of at most `launch::NAME_MAX` characters (`launch::clean`),
/// then the longest shortened ("…") until the sentence fits `lines` lines.
pub fn names(a: &Approve, lines: usize) -> (String, String, String) {
    use crate::launch::{NAME_MAX, clean};
    // clean again: an `Approve` made anywhere but `Launch::parse` shows as safely
    let mut v = [
        clean(app_of(a), NAME_MAX),
        clean(key_of(a), NAME_MAX),
        clean(&a.host, NAME_MAX),
    ];
    let fixed = "Allow  to use ?".len() + if a.host.is_empty() { 0 } else { " for ".len() };
    let budget = (lines * PER_LINE).saturating_sub(fixed);
    loop {
        let len = |s: &String| s.chars().count();
        let total: usize = v.iter().map(len).sum();
        let Some((i, n)) = v.iter().map(len).enumerate().max_by_key(|(_, n)| *n) else {
            break;
        };
        if total <= budget || n <= NAME_MIN {
            break;
        }
        let to = n.saturating_sub(total - budget).max(NAME_MIN);
        v[i] = crate::launch::cut(&v[i], to);
    }
    let [app, key, host] = v;
    (app, key, host)
}

/// The props' defaults (Approve.svelte): a prompt without its environment
/// still reads as a question.
fn app_of(a: &Approve) -> &str {
    if a.app.is_empty() { "An app" } else { &a.app }
}

fn key_of(a: &Approve) -> &str {
    if a.key.is_empty() { "an SSH key" } else { &a.key }
}

/// "No answer is a Deny, in 60 s."
pub fn countdown(left: u32) -> String {
    format!("No answer is a Deny, in {left} s.")
}

pub fn update(st: &mut State, cx: &mut Cx, msg: Msg) -> Task<Message> {
    match msg {
        Msg::Tick => {
            if cx.still {
                return Task::none();
            }
            st.left = st.left.saturating_sub(1);
            if st.left == 0 {
                // no answer is a Deny
                return Task::done(Message::Quit(1));
            }
            Task::none()
        }
        Msg::Deny => Task::done(Message::Quit(1)),
        Msg::FocusDeny => ewe::focus::to(deny_id()),
        Msg::Arm => {
            st.armed = true;
            Task::none()
        }
    }
}

/// Esc closes the prompt: the answer is no.
pub fn escape(st: &mut State, _cx: &mut Cx) -> Task<Message> {
    forget(st);
    Task::done(Message::Quit(1))
}

/// Nothing secret here (the names come from the daemon's environment).
pub fn forget(_st: &mut State) {}

/// Deny keeps the focus: it starts focused (`autofocus`), and whenever
/// another screen could have taken it in this prompt — the question's first
/// round, a first `status` — Deny is focused again a moment later, after
/// whatever asked in that round. Never otherwise: Tab to Allow stays.
pub fn follow(st: &mut State, cx: &mut Cx, on: Showing) -> Task<Message> {
    if on != Showing::Prompt(Prompt::Approve) || !st.shown.get() {
        return Task::none();
    }
    let first = !st.focused;
    let status = cx.status.is_some() && !st.saw_status;
    st.focused = true;
    st.saw_status |= cx.status.is_some();
    let focus = if first || status {
        crate::app::after(Duration::from_millis(1), m(Msg::FocusDeny)) // ewe-lint: allow(raw-duration)
    } else {
        Task::none()
    };
    if first {
        // Allow takes a press only a moment after the question showed
        Task::batch([focus, crate::app::after(ARM, m(Msg::Arm))])
    } else {
        focus
    }
}

/// The countdown, a tick a second while the question shows (held in a
/// screenshot).
pub fn subscription(st: &State, cx: &Cx) -> Subscription<Message> {
    if st.shown.get() && cx.compact && !cx.still {
        ewe::iced::time::every(Duration::from_secs(1)).map(|_| m(Msg::Tick))
    } else {
        Subscription::none()
    }
}

pub fn layers<'a>(_st: &'a State, _cx: &'a Cx) -> Layers<'a> {
    Layers::default()
}

pub fn scene(_st: &mut State, _cx: &mut Cx, _scene: &str) -> Task<Message> {
    Task::none()
}

pub fn demo(_d: &Demo, _verb: &str, _args: &Value) -> Option<Value> {
    None
}

pub fn demo_scene(_d: &mut Demo, _scene: &str) {}

/// A warning line (`.ewe-field__helper--error`): the glyph and the words in
/// `danger`, `caption`.
fn warning<'a>(words: &'static str) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    row![
        icon("triangle-alert")
            .px(s.line_xs)
            .class(TextClass::Tone(Tone::Danger)),
        kit::xs(words)
            .class(TextClass::Tone(Tone::Danger))
            .width(Length::Fill)
    ]
    .spacing(s.space_xs)
    .align_y(Alignment::Start)
    .into()
}

/// The `--approve` window (`.safe-compact`): the tile, the question, the
/// paths, the warnings, the countdown, then Deny (focused) and Allow.
pub fn view<'a>(st: &'a State, _cx: &'a Cx, a: &'a Approve) -> Element<'a, Message> {
    st.shown.set(true);
    let t = ewe::theme::tokens();
    let s = t.size;
    let h3 = Type::H3.style();
    // `.h3.safe-ask`: the sentence in medium, the names in semibold
    let medium = sans(Weight::Medium);
    let strong = sans(Weight::Semibold);
    let title: Element<'a, Message> = if a.once {
        text(question(a))
            .size(h3.size)
            .line_height(Pixels(h3.line_height))
            .font(medium)
            .class(TextClass::Primary)
            .width(Length::Fill)
            .into()
    } else {
        let (app, key, host) = names(a, lines(a));
        let mut spans: Vec<ewe::iced::widget::text::Span<'a, ()>> = vec![
            span("Allow ").font(medium),
            span(app).font(strong),
            span(" to use ").font(medium),
            span(key).font(strong),
        ];
        if !host.is_empty() {
            spans.push(span(" for ").font(medium));
            spans.push(span(host).font(strong));
        }
        spans.push(span("?").font(medium));
        rich_text(spans)
            .size(h3.size)
            .line_height(Pixels(h3.line_height))
            .class(TextClass::Primary)
            .width(Length::Fill)
            .into()
    };
    // the question and the paths never take more than their lines (wide
    // glyphs could still run over the character budget): the warnings,
    // the countdown and the buttons always show
    let title = container(title)
        .max_height(lines(a) as f32 * h3.line_height)
        .clip(true)
        .width(Length::Fill);
    let mut head = column![title].spacing(s.space_xs).width(Length::Fill);
    if !a.path.is_empty() {
        let mono = Type::Mono.style();
        head = head.push(
            container(
                kit::ty(Type::Mono, a.path.clone())
                    .class(TextClass::Primary)
                    .wrapping(ewe::iced::widget::text::Wrapping::WordOrGlyph)
                    .width(Length::Fill),
            )
            .max_height(2.0 * mono.line_height)
            .clip(true)
            .width(Length::Fill),
        );
    }
    if a.forwarded {
        head = head.push(warning(
            "Through a forwarded connection: the key is used from another computer.",
        ));
    }
    if !a.system {
        head = head.push(warning(
            "Not a system app. Allow it only if you started it yourself.",
        ));
    }
    head = head.push(kit::xs(countdown(st.left)).class(TextClass::Muted));
    // Deny has the focus from the first frame: Enter there is a no
    let deny = button("Deny")
        .id(deny_id())
        .autofocus(true)
        .on_press(m(Msg::Deny));
    // the one way to a yes, once the question has shown for a moment
    let allow = button("Allow")
        .icon("check")
        .primary()
        .on_press_maybe(st.armed.then_some(Message::Allow));
    let body = column![head, row![deny, allow].spacing(s.space_s)]
        .spacing(s.space_s)
        .width(Length::Fill);
    crate::screens::unlock::compact_shell("terminal", body.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a() -> Approve {
        Approve {
            app: "ssh (from git)".into(),
            key: "GitHub key".into(),
            path: "/usr/bin/ssh, started by /usr/bin/git".into(),
            system: true,
            ..Approve::default()
        }
    }

    #[test]
    fn the_question_names_the_app_the_key_and_the_server() {
        assert_eq!(question(&a()), "Allow ssh (from git) to use GitHub key?");
        let host = Approve {
            host: "github.com".into(),
            ..a()
        };
        assert_eq!(
            question(&host),
            "Allow ssh (from git) to use GitHub key for github.com?"
        );
        let once = Approve { once: true, ..a() };
        assert_eq!(
            question(&once),
            "Allow SSH keys until this computer turns off?"
        );
        // without its environment it still asks
        assert_eq!(
            question(&Approve::default()),
            "Allow An app to use an SSH key?"
        );
        assert_eq!(countdown(60), "No answer is a Deny, in 60 s.");
    }
}
