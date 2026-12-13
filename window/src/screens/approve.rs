//! Approve.svelte: `--approve`, the SSH agent's question — **the ssh
//! slice**. The compact frame is `unlock::compact_frame`. **Fail closed**:
//! Allow is `Message::Allow` (the process prints `allow` and exits 0 — the
//! daemon requires both); Deny, Esc, the 60 s, a close request, anything
//! else exits 1 and prints nothing (`app::prompt_outcome`; `Quit(0)` here
//! is a no). Focus Deny first (an Enter meant for a terminal never allows).
//! The prompt asks the daemon nothing (`Safe::start`).

use ewe::prelude::*;
use serde_json::Value;

use crate::app::Message;
use crate::cx::Cx;
use crate::demo::Demo;
use crate::screens::{Layers, Showing};

#[derive(Debug, Default)]
pub struct State {}

#[derive(Debug, Clone)]
pub enum Msg {}

/// The `--approve` window.
pub fn view<'a>(_st: &'a State, _cx: &'a Cx, a: &'a crate::launch::Approve) -> Element<'a, Message> {
    crate::screens::unlock::compact_frame(
        "key-round",
        format!("Allow {} to use {}?", a.app, a.key),
        a.path.clone(),
        vec![crate::parts::kit::placeholder("Approve", "ssh")],
    )
}

/// Esc closes the prompt: the answer is no.
pub fn escape(st: &mut State, _cx: &mut Cx) -> Task<Message> {
    forget(st);
    Task::done(Message::Quit(1))
}

pub fn update(_st: &mut State, _cx: &mut Cx, _msg: Msg) -> Task<Message> {
    Task::none()
}

/// The safe locked (or the window closes): drop every secret this screen
/// holds.
pub fn forget(_st: &mut State) {}

pub fn follow(_st: &mut State, _cx: &mut Cx, _on: Showing) -> Task<Message> {
    Task::none()
}

pub fn subscription(_st: &State, _cx: &Cx) -> Subscription<Message> {
    Subscription::none()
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
