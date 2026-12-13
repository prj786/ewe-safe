//! SshKeyNew.svelte: make a new SSH key in ewe Safe (Ed25519, ECDSA P-256,
//! RSA 3072), or add a private key file. In the item column (a new SSH key,
//! or SSH keys with nothing chosen) and as a sheet on the SSH page.
//!
//! **Secrets**: the key file's text is read by `api.ssh_add` itself (≤ 1 MiB,
//! into a `Secret`, moved into the one `ssh-add` request and wiped);
//! the passphrase is a [`Secret`] here, moved into that request on Save (the
//! field is empty while the daemon answers) and wiped whenever the form goes.
//! The file is chosen through the portal (libewe's file dialog; the demo and
//! the tests never open it).

use ewe::iced::widget::{Column, Id, column, container, row};
use ewe::prelude::*;
use ewe::theme::Text as TextClass;
use ewe::widget::{Segment, Variant, button, segmented, text_field};

use crate::app::Message;
use crate::back::Reply;
use crate::cx::Cx;
use crate::parts::kit;
use crate::secret::Secret;

use super::look;

/// The demo's chosen file (devmock.js `pick_file`): never read.
pub const DEMO_FILE: &str = "/home/sam/.ssh/id_ed25519";

/// The key types (SshKeyNew.svelte `TYPES`).
pub const TYPES: [(&str, &str, &str); 3] = [
    ("ed25519", "Ed25519", "Short and fast; every server today takes it"),
    ("ecdsa", "ECDSA P-256", "For servers that want a NIST curve"),
    ("rsa", "RSA 3072", "For old servers only"),
];

/// Where the form is: its way and place, so a new showing starts afresh.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    pub way: String,
    pub sheet: bool,
    /// From `ui.editing` (New) rather than SSH keys with nothing chosen.
    pub editing: bool,
}

#[derive(Debug, Default)]
pub struct State {
    /// Numbers this showing (late answers of an earlier one land nowhere).
    pub id: u64,
    pub way: String,
    pub title: String,
    pub key_type: String,
    pub file: String,
    pub passphrase: Secret,
    pub show_pass: bool,
    pub needs_pass: bool,
    pub saving: bool,
    pub error: String,
}

#[derive(Debug, Clone)]
pub enum Msg {
    Way(String),
    Title(String),
    Type(String),
    File(String),
    Choose,
    Picked(u64, Option<String>),
    Pass(Secret),
    ShowPass,
    Save,
    Saved(u64, Reply),
    Cancel,
    /// A scene: the daemon's answer to a Save the demo can't make (it reads
    /// no key file).
    SceneAnswer(Reply),
}

fn m(msg: Msg) -> Message {
    super::m(super::Msg::Key(msg))
}

pub fn title_id() -> Id {
    Id::new("safe-sshkey-title")
}

pub fn file_id() -> Id {
    Id::new("safe-sshkey-file")
}

impl State {
    pub fn new(id: u64, way: &str) -> State {
        State {
            id,
            way: if way == "file" { "file".into() } else { "new".into() },
            key_type: "ed25519".into(),
            ..State::default()
        }
    }

    /// Drop the passphrase (the form goes, or the safe locks).
    pub fn forget(&mut self) {
        self.passphrase.clear();
        self.show_pass = false;
    }
}

/// A key file in the person's own `~/.ssh`, as the demo would read it: the
/// demo and the tests never read a real key.
fn own_key_file(file: &str) -> bool {
    let home = std::env::var("HOME").unwrap_or_default();
    let full = match file.strip_prefix("~/") {
        Some(rest) => format!("{home}/{rest}"),
        None => file.to_string(),
    };
    !home.is_empty() && full.starts_with(&format!("{home}/.ssh"))
}

pub fn update(k: &mut State, cx: &mut Cx, msg: Msg) -> Task<Message> {
    match msg {
        Msg::Way(w) => {
            k.way = w;
            Task::none()
        }
        Msg::Title(t) => {
            k.title = t;
            Task::none()
        }
        Msg::Type(t) => {
            k.key_type = t;
            Task::none()
        }
        Msg::File(f) => {
            k.file = f;
            Task::none()
        }
        Msg::Choose => {
            let id = k.id;
            if cx.demo {
                // the dev mock's answer; the portal never opens in a scene or a test
                return Task::done(m(Msg::Picked(id, Some(DEMO_FILE.into()))));
            }
            let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
            let req = ewe::dialog::OpenRequest {
                title: "Choose the private key".into(),
                current_folder: home.map(|h| h.join(".ssh")),
                ..ewe::dialog::OpenRequest::default()
            };
            ewe::dialog::open_file(req).map(move |paths| {
                let p = paths
                    .and_then(|p| p.into_iter().next())
                    .map(|p| p.to_string_lossy().into_owned());
                m(Msg::Picked(id, p))
            })
        }
        Msg::Picked(id, p) => {
            if id == k.id
                && let Some(p) = p
            {
                k.file = p;
                k.error.clear();
                k.needs_pass = false;
            }
            Task::none()
        }
        Msg::Pass(p) => {
            k.passphrase = p;
            Task::none()
        }
        Msg::ShowPass => {
            k.show_pass = !k.show_pass;
            Task::none()
        }
        Msg::Save => {
            if k.saving {
                return Task::none();
            }
            k.error.clear();
            let title = k.title.trim().to_string();
            if k.way == "new" && title.is_empty() {
                k.error = "A title is needed.".into();
                return Task::none();
            }
            if k.way == "file" && k.file.trim().is_empty() {
                k.error = "Choose the private key file first.".into();
                return Task::none();
            }
            // the passphrase leaves the field now, whatever the answer
            let pass = std::mem::take(&mut k.passphrase);
            if k.way == "file" && cx.demo && !cx.api.is_daemon() && own_key_file(&k.file) {
                k.error = "The demo doesn’t read your key files.".into();
                return Task::none();
            }
            k.saving = true;
            let id = k.id;
            let api = cx.api.clone();
            if k.way == "new" {
                cx.busy = "ssh-new";
                let ty = k.key_type.clone();
                Task::perform(
                    async move { api.ssh_new(title, Some(ty), None, None).await },
                    move |r| m(Msg::Saved(id, r)),
                )
            } else {
                cx.busy = "ssh-add";
                let file = k.file.trim().to_string();
                let title = (!title.is_empty()).then_some(title);
                let pass = (!pass.is_empty()).then_some(pass);
                Task::perform(
                    async move { api.ssh_add(file, title, None, pass).await },
                    move |r| m(Msg::Saved(id, r)),
                )
            }
        }
        Msg::Saved(id, r) => {
            if cx.busy == "ssh-new" || cx.busy == "ssh-add" {
                cx.busy = "";
            }
            if id != k.id {
                return Task::none();
            }
            k.saving = false;
            cx.take(&r);
            if !r.ok() {
                let msg = r.message().unwrap_or("Couldn’t add the key.").to_string();
                // a key with a passphrase: ask for it
                if msg.to_lowercase().contains("passphrase") {
                    k.needs_pass = true;
                }
                k.error = msg;
                return Task::none();
            }
            cx.say(
                if k.way == "new" {
                    "Made a new SSH key."
                } else {
                    "Added the SSH key."
                },
                "circle-check",
                None,
            );
            if let Some(i) = r.get("item_id").as_str() {
                cx.ui.selected = Some(i.to_string());
            }
            cx.ui.editing = None;
            crate::demo::echo_changed(cx, true)
        }
        Msg::SceneAnswer(r) => {
            k.saving = true;
            let id = k.id;
            update(k, cx, Msg::Saved(id, r))
        }
        Msg::Cancel => {
            k.forget();
            cx.ui.editing = None;
            Task::none()
        }
    }
}

/// The form: in the item column (`sheet` false: its own head, the foot at
/// the end) or in the SSH page's sheet (the sheet carries the title).
pub fn form<'a>(k: &'a State, _cx: &'a Cx, sheet: bool) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let mut col = Column::new().spacing(s.space_md).width(Length::Fill);
    if !sheet {
        col = col.push(
            row![
                kit::letter_tile_lg(None, "terminal"),
                column![
                    kit::ty(Type::H3, "Add an SSH key").class(TextClass::Primary),
                    kit::sm("The private key stays in ewe Safe. ssh and git ask ewe Safe for it.")
                        .class(TextClass::Secondary)
                ]
                .width(Length::Fill)
            ]
            .spacing(s.space_s + s.space_xs)
            .align_y(Alignment::Center),
        );
    }
    col = col.push(
        segmented(
            [
                Segment::new("new".to_string(), "Make a new key"),
                Segment::new("file".to_string(), "Add a key file"),
            ],
            k.way.clone(),
        )
        .size(ControlSize::Sm)
        .block(true)
        .on_change(|w| m(Msg::Way(w))),
    );
    let mut fields = Column::new()
        .spacing(s.space_s + s.space_xs)
        .width(Length::Fill);
    if k.way == "file" {
        let path = text_field("~/.ssh/id_ed25519", k.file.as_str())
            .id(file_id())
            .mono(true)
            .on_input(|f| m(Msg::File(f)))
            .on_submit(m(Msg::Save));
        let choose = button("Choose…")
            .icon("folder-open")
            .on_press(m(Msg::Choose));
        fields = fields.push(
            column![
                look::label("Private key"),
                row![container(path).width(Length::Fill), choose]
                    .spacing(s.space_s)
                    .align_y(Alignment::Center),
                look::helper(
                    "OpenSSH or PEM (PKCS#8). The file stays where it is: delete it once the key is in ewe Safe, if you like."
                )
            ]
            .spacing(s.space_xs),
        );
        if k.needs_pass {
            fields = fields.push(
                text_field("", k.passphrase.expose())
                    .label("Passphrase")
                    .helper("ewe Safe keeps it with the key, so ssh never asks.")
                    .secure(!k.show_pass)
                    .mono(true)
                    .on_input(|p| m(Msg::Pass(Secret::new(p))))
                    .on_submit(m(Msg::Save))
                    .trailing_action(
                        if k.show_pass { "eye-off" } else { "eye" },
                        if k.show_pass {
                            "Hide passphrase"
                        } else {
                            "Show passphrase"
                        },
                        m(Msg::ShowPass),
                    ),
            );
        }
    }
    let mut title = text_field("For example, GitHub key", k.title.as_str())
        .id(title_id())
        .label("Title")
        .optional(k.way == "file")
        .on_input(|t| m(Msg::Title(t)))
        .on_submit(m(Msg::Save));
    if k.way == "file" {
        title = title.helper("Left empty, it is the key’s own comment.");
    }
    fields = fields.push(title);
    if k.way == "new" {
        let mut types = Column::new().spacing(s.space_s).width(Length::Fill);
        for (id, name, desc) in TYPES {
            types = types.push(look::choice(
                k.key_type == id,
                name,
                desc.to_string(),
                Some(m(Msg::Type(id.to_string()))),
                true,
            ));
        }
        fields = fields.push(
            column![look::label("Type"), types].spacing(s.space_xs),
        );
    }
    if !k.error.is_empty() {
        fields = fields.push(look::error_line(k.error.clone()));
    }
    col = col.push(fields);
    let saving = k.saving;
    let primary = if saving {
        if k.way == "new" { "Making…" } else { "Adding…" }
    } else if k.way == "new" {
        "Make the key"
    } else {
        "Add the key"
    };
    let foot = row![
        ewe::iced::widget::space().width(Length::Fill),
        button("Cancel")
            .variant(Variant::Ghost)
            .on_press(m(Msg::Cancel)),
        button(primary)
            .primary()
            .on_press_maybe((!saving).then(|| m(Msg::Save)))
    ]
    .spacing(s.space_s)
    .align_y(Alignment::Center);
    if sheet {
        col = col.push(foot);
    } else {
        let t = ewe::theme::tokens();
        col = col.push(
            column![
                ewe::iced::widget::rule::horizontal(t.shape.border_1),
                container(foot).padding(Padding {
                    top: s.space_s + s.space_xs,
                    ..Padding::ZERO
                })
            ]
            .width(Length::Fill),
        );
    }
    let max = s.panel_lg + s.space_xl + s.space_md;
    container(col).max_width(max).width(Length::Fill).into()
}
