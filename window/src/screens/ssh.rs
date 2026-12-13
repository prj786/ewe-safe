//! Ssh.svelte (the SSH page: the gate, services, keys, hosts) and its
//! sheets — SshConnect, SshKeyNew, SshTakeover, SshHostEdit — **the ssh
//! slice**. `cx.ui.connect` / `cx.ui.takeover` open the sheets (from here
//! or an SSH key's Connect…); a new SSH key (`cx.ui.editing` of kind
//! `ssh-key`) is [`key_new`] in the item column. Secrets: a key file's text
//! and passphrase (`api.ssh_add`), `ssh_takeover`'s passphrases.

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

/// The SSH page.
pub fn view<'a>(_st: &'a State, _cx: &'a Cx) -> Element<'a, Message> {
    crate::parts::kit::placeholder("SSH", "ssh")
}

/// SshKeyNew in the item column: make a key (`way` "new") or add a key file
/// (`way` "file").
pub fn key_new<'a>(_st: &'a State, _cx: &'a Cx, _way: &str) -> Element<'a, Message> {
    crate::parts::kit::placeholder("New SSH key", "ssh")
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
