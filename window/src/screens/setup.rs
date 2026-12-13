//! Setup.svelte (and the Emergency Kit) — **the setup slice**. Shown while
//! no safe is set up, or `cx.ui.setup` keeps it until the kit is done.
//! Secrets: the new master password (twice) and the master password that
//! opens an existing safe (`api.init`, `api.open`).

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

/// The setup screens in the pane.
pub fn view<'a>(_st: &'a State, _cx: &'a Cx) -> Element<'a, Message> {
    crate::parts::kit::placeholder("Set up ewe Safe", "setup")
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
