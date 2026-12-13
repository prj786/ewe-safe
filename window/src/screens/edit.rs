//! ItemEdit.svelte + Generator.svelte (and cards.js' card and address
//! forms) — **the items slice** (docs/SAFE-LIBEWE.md, "Phase 2: the
//! split"). Shown in the item column while `cx.ui.editing` is set (a new
//! item of a kind, or an item being changed); `Esc` closes it (items.rs).
//! Secrets typed here (`password_value`, `notes`, a card's number, code and
//! PIN) are `Secret`s sent through `back::ItemArgs` and wiped in `forget`.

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

/// The editor in the item column.
pub fn view<'a>(_st: &'a State, cx: &'a Cx) -> Element<'a, Message> {
    let what = match cx.ui.editing.as_ref() {
        Some(e) if e.new => "New item",
        _ => "Edit item",
    };
    crate::parts::kit::placeholder(what, "items")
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
