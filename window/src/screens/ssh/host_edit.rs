//! SshHostEdit.svelte: a host in ewe.conf (`ssh-host-set`) — its name for
//! ssh, the address, your user name there, the port, and which key from ewe
//! Safe it uses (or any key). It follows the account to every computer. The
//! person's own lines in `~/.ssh/config` are never edited here. Nothing
//! secret.

use std::fmt;

use ewe::iced::widget::{Column, Id, container, row};
use ewe::prelude::*;
use ewe::widget::{Variant, button, select, text_field};
use serde_json::Value;

use crate::app::Message;
use crate::parts::{kit, layer};
use crate::back::Reply;
use crate::cx::Cx;
use crate::format;

use super::words;

#[derive(Debug, Default)]
pub struct State {
    pub id: u64,
    /// The host being changed (its alias), or a new one.
    pub was: Option<String>,
    pub alias: String,
    pub address: String,
    pub user: String,
    pub port: String,
    /// The key's item id, or "" for any key.
    pub key: String,
    pub error: String,
    pub busy: bool,
}

#[derive(Debug, Clone)]
pub enum Msg {
    Alias(String),
    Address(String),
    User(String),
    Port(String),
    Key(KeyOpt),
    Save,
    Saved(u64, Reply),
    Close,
}

fn m(msg: Msg) -> Message {
    super::m(super::Msg::Host(msg))
}

pub fn alias_id() -> Id {
    Id::new("safe-host-alias")
}

pub fn address_id() -> Id {
    Id::new("safe-host-address")
}

/// A key to pick (the select's option): "" is any key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyOpt {
    pub id: String,
    pub label: String,
}

impl fmt::Display for KeyOpt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.label)
    }
}

/// "Any key in ewe Safe", then every SSH key as "Title (Ed25519)".
pub fn key_options(cx: &Cx) -> Vec<KeyOpt> {
    let mut v = vec![KeyOpt {
        id: String::new(),
        label: "Any key in ewe Safe".into(),
    }];
    for k in super::keys(cx) {
        let ty = k.ssh.as_ref().map(|x| x.key_type.as_str()).unwrap_or("");
        v.push(KeyOpt {
            id: k.id.clone(),
            label: format!("{} ({})", k.title, format::key_type_name(ty)),
        });
    }
    v
}

impl State {
    /// The form, from the host as it was when the sheet opened (`ssh-hosts`'
    /// entry), or empty.
    pub fn open(id: u64, host: Option<&Value>) -> State {
        let s = |h: &Value, k: &str| h.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        match host {
            Some(h) => State {
                id,
                was: Some(s(h, "alias")),
                alias: s(h, "alias"),
                address: s(h, "host_name"),
                user: s(h, "user"),
                port: h
                    .get("port")
                    .and_then(Value::as_u64)
                    .map(|p| p.to_string())
                    .unwrap_or_default(),
                key: h
                    .get("key")
                    .and_then(|k| k.get("item_id"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                ..State::default()
            },
            None => State {
                id,
                ..State::default()
            },
        }
    }
}

/// What Save does with the form: the error to show, or the verb's fields.
#[allow(clippy::type_complexity)]
pub fn check(
    h: &State,
    hosts: &Value,
) -> Result<(String, String, String, Option<u64>, Option<String>, bool), String> {
    let a = h.alias.trim().to_string();
    if a.is_empty() {
        return Err("Give the host a name. You type it after ssh.".into());
    }
    if words::bad_alias(&a) {
        return Err("A name can’t have a space, *, ? or !, and can’t start with -.".into());
    }
    let taken = hosts
        .as_array()
        .is_some_and(|hs| hs.iter().any(|x| x.get("alias").and_then(Value::as_str) == Some(a.as_str())));
    if h.was.is_none() && taken {
        return Err(format!("There is a host called {a} already. Pick another name."));
    }
    let p = h.port.trim();
    let port = if p.is_empty() {
        None
    } else {
        match p.parse::<u64>() {
            Ok(n) if (1..65536).contains(&n) => Some(n),
            _ => return Err("The port is a number from 1 to 65535.".into()),
        }
    };
    let key = (!h.key.is_empty()).then(|| h.key.clone());
    let no_key = h.key.is_empty();
    Ok((a, h.address.trim().to_string(), h.user.trim().to_string(), port, key, no_key))
}

pub fn update(h: &mut State, cx: &mut Cx, msg: Msg) -> (Task<Message>, bool) {
    let none = (Task::none(), false);
    match msg {
        Msg::Alias(v) => {
            if h.was.is_none() {
                h.alias = v;
            }
            none
        }
        Msg::Address(v) => {
            h.address = v;
            none
        }
        Msg::User(v) => {
            h.user = v;
            none
        }
        Msg::Port(v) => {
            h.port = v;
            none
        }
        Msg::Key(k) => {
            h.key = k.id;
            none
        }
        Msg::Save => {
            if h.busy {
                return none;
            }
            h.error.clear();
            let (alias, address, user, port, key, no_key) = match check(h, &cx.ssh.hosts) {
                Ok(v) => v,
                Err(e) => {
                    h.error = e;
                    return none;
                }
            };
            h.busy = true;
            cx.busy = "ssh-host-set";
            let id = h.id;
            let api = cx.api.clone();
            (
                Task::perform(
                    async move {
                        api.ssh_host_set(alias, Some(address), Some(user), port, key, no_key)
                            .await
                    },
                    move |r| m(Msg::Saved(id, r)),
                ),
                false,
            )
        }
        Msg::Saved(id, r) => {
            if cx.busy == "ssh-host-set" {
                cx.busy = "";
            }
            if id != h.id {
                return none;
            }
            h.busy = false;
            cx.take(&r);
            if !r.ok() {
                h.error = r
                    .message()
                    .unwrap_or("Couldn’t save the host.")
                    .to_string();
                return none;
            }
            // saved: the sheet closes, the page reads the hosts again
            (Task::none(), true)
        }
        Msg::Close => (Task::none(), true),
    }
}

/// The sheet: "Add a host" or "Edit <alias>".
pub fn view<'a>(h: &'a State, cx: &'a Cx) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let editing = h.was.is_some();
    let title = match &h.was {
        Some(a) => format!("Edit {a}"),
        None => "Add a host".into(),
    };
    let mut body: Vec<Element<'a, Message>> = Vec::new();
    let mut form = Column::new()
        .spacing(s.space_s + s.space_xs)
        .width(Length::Fill);
    form = form.push(
        text_field("my-server", h.alias.as_str())
            .id(alias_id())
            .label("Name")
            .mono(true)
            .read_only(editing)
            .helper(if editing {
                "The name stays. To rename, add a new host and remove this one."
            } else {
                "You type it after ssh: ssh my-server."
            })
            .on_input(|v| m(Msg::Alias(v)))
            .on_submit(m(Msg::Save)),
    );
    form = form.push(fields_row(
        text_field("server.example.org", h.address.as_str())
            .id(address_id())
            .label("Address")
            .mono(true)
            .on_input(|v| m(Msg::Address(v)))
            .on_submit(m(Msg::Save))
            .into(),
        text_field("sam", h.user.as_str())
            .label("User")
            .mono(true)
            .on_input(|v| m(Msg::User(v)))
            .on_submit(m(Msg::Save))
            .into(),
        text_field("22", h.port.as_str())
            .label("Port")
            .mono(true)
            .on_input(|v| m(Msg::Port(v)))
            .on_submit(m(Msg::Save))
            .into(),
    ));
    let opts = key_options(cx);
    let chosen = opts.iter().find(|o| o.id == h.key).cloned();
    form = form.push(
        select(opts, chosen)
            .label("Key")
            .helper("With one key, ssh tries only that key. The server never sees the others.")
            .on_change(|k| m(Msg::Key(k))),
    );
    if !h.error.is_empty() {
        form = form.push(kit::error_line(h.error.clone()));
    }
    form = form.push(kit::caption(
        "This host is in your ewe settings, so all your computers get it.",
    ));
    body.push(form.into());
    let foot = vec![
        button("Cancel")
            .variant(Variant::Ghost)
            .on_press(m(Msg::Close))
            .into(),
        button(if h.busy { "Saving…" } else { "Save" })
            .primary()
            .on_press_maybe((!h.busy).then(|| m(Msg::Save)))
            .into(),
    ];
    layer::sheet("server", title, body, foot, m(Msg::Close))
}

/// `.safe-fields`: address, user and port side by side (2 : 1 : 1).
pub fn fields_row<'a>(
    a: Element<'a, Message>,
    b: Element<'a, Message>,
    c: Element<'a, Message>,
) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    row![
        container(a).width(Length::FillPortion(2)),
        container(b).width(Length::FillPortion(1)),
        container(c).width(Length::FillPortion(1))
    ]
    .spacing(s.space_s + s.space_xs)
    .align_y(Alignment::Start)
    .into()
}
