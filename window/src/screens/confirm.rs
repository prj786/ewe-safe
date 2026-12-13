//! Confirm.svelte: `--confirm --reason TEXT`, a card fill's fresh check
//! (docs/SYSTEM.md §4) — **the items slice**. The compact frame is
//! `unlock::compact_frame`. **Fail closed**: `Message::Quit(0)` only once the
//! daemon's `confirm` succeeded; Esc, a close request, an error exit 1
//! (`app::prompt_outcome`). The prompt has `status` (login unlock on?), no
//! items, no events.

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

/// The `--confirm` window.
pub fn view<'a>(_st: &'a State, _cx: &'a Cx, reason: &'a str) -> Element<'a, Message> {
    crate::screens::unlock::compact_frame(
        "lock",
        "Confirm it’s you".into(),
        reason.to_string(),
        vec![crate::parts::kit::placeholder("Confirm", "items")],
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
