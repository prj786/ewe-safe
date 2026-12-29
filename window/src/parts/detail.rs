//! One item (ItemDetail.svelte), as a label/value grid with a copy on each
//! line and no empty rows. A login: username, password (hidden until
//! asked), a live one-time code, its passkey, websites, apps for Super+P,
//! tags, notes. An SSH key: its public key (Copy keeps it on the
//! clipboard), fingerprint, type, passphrase, whether ewe Safe's agent
//! offers it, the hosts that use it, when it was last used, and Connect….
//! A card: number, security code and PIN hidden until asked, expiry, name on
//! card. An address: each part to copy.
//!
//! **Secrets here**: the notes (`show`), a revealed password, passphrase or
//! card field (`reveal`) and the one-time code live in [`Detail`] as
//! [`Secret`]s: a revealed value for 30 s at most, all of them until the
//! item changes, the editor opens, the view changes or the safe locks
//! ([`Detail::forget`]). An answer for an item no longer shown is dropped
//! unread (each carries the opening's number). Copies go through the
//! daemon (`copy`): the clipboard clears itself.

use std::time::Duration;

use ewe::iced::widget::{Column, column, container, rule, space};
use ewe::iced::{Pixels, widget::Id};
use ewe::prelude::*;
use ewe::theme::{Container, Text as TextClass};
use ewe::widget::{Variant, badge, button, icon_button, menu, menu_item, tag};

use crate::app::{Message, after};
use crate::back::{Address, Item, Kind, Reply, Revealed, Shown};
use crate::cx::{Cx, Editing, View};
use crate::format;
use crate::parts::kit::{self, md, sm, xs};
use crate::screens::ScreenMsg;
use crate::secret::Secret;

/// The one-time code on show.
#[derive(Debug, Default)]
pub struct Otp {
    /// "123 456".
    pub code: Secret,
    /// Seconds it still lasts.
    pub left: u64,
}

/// ItemDetail.svelte's own state.
#[derive(Debug, Default)]
pub struct Detail {
    /// The item shown, and the `changes` count it was read at.
    pub id: Option<String>,
    pub changes: u64,
    /// The opening's number: an answer for an earlier one never lands.
    pub seq: u64,
    pub notes: Secret,
    /// The revealed password (or passphrase), briefly.
    pub shown: Secret,
    /// A card's revealed number, code or PIN, briefly — one at a time.
    pub revealed: Option<(String, Secret)>,
    /// An address's every part (`show`).
    pub full: Option<Address>,
    pub otp: Option<Otp>,
    /// The ⋯ menu is open.
    pub menu: bool,
    /// Asking before the passkey goes.
    pub unkey: bool,
    /// Every reveal's number: the 30 s hide of an older one does nothing.
    pub hide_seq: u64,
}

impl Detail {
    /// Drop every secret and what belonged to the item shown.
    pub fn forget(&mut self) {
        self.notes.clear();
        self.shown.clear();
        self.revealed = None;
        self.otp = None;
        self.full = None;
        self.menu = false;
        self.unkey = false;
        self.id = None;
        self.seq += 1;
        self.hide_seq += 1;
    }
}

#[derive(Debug, Clone)]
pub enum Msg {
    /// `show` answered for opening `seq`.
    Shown(u64, Box<Result<Shown, Reply>>),
    /// The one-time code answered for opening `seq`.
    Otp(u64, Result<Revealed, Reply>),
    /// A second of the code's countdown.
    Tick,
    /// Show or hide a field (`password`, or a card's `number`,
    /// `security_code`, `pin`).
    Reveal(String),
    /// `reveal` answered: opening, reveal number, field, value.
    Revealed(u64, u64, String, Result<Revealed, Reply>),
    /// 30 s are up for reveal number n.
    Hide(u64),
    Copy(String),
    Copied(String, Reply),
    Edit,
    Menu(bool),
    Trash,
    Trashed(String, Reply),
    Restore,
    Restored(String, Reply),
    /// Ask before removing the passkey (or stop asking).
    Unkey(bool),
    RemovePasskey,
    PasskeyRemoved(String, Reply),
    OpenUrl(String),
    /// Connect… (the SSH slice's sheet).
    Connect,
    /// "Open SSH".
    OpenSsh,
    /// `ssh-status` and `ssh-hosts` answered (an SSH key's agent and hosts).
    Ssh(Reply, Reply),
}

/// How long a revealed value stays.
const SHOWN_FOR: Duration = Duration::from_secs(30);

fn m(msg: Msg) -> Message {
    Message::Screen(ScreenMsg::Items(crate::screens::items::Msg::Detail(msg)))
}

/// The ⋯ button's id (the menu opens under it).
pub fn more_id() -> Id {
    Id::new("detail-more")
}

/// The item shown changed (or the safe's items did): drop what the last one
/// showed and read this one's notes, its code, its SSH facts.
pub fn open(d: &mut Detail, cx: &Cx, item: &Item) -> Task<Message> {
    d.forget();
    d.id = Some(item.id.clone());
    d.changes = cx.changes;
    let seq = d.seq;
    let api = cx.api.clone();
    let id = item.id.clone();
    // a login's notes always come; another kind's only when asked
    let reveal_notes = item.kind != Kind::Login;
    let mut tasks = vec![Task::perform(
        async move { api.show(id, reveal_notes).await },
        move |r| m(Msg::Shown(seq, Box::new(r))),
    )];
    if item.has_otp {
        tasks.push(load_otp(cx, &item.id, seq));
    }
    if item.kind == Kind::SshKey {
        let api = cx.api.clone();
        tasks.push(Task::perform(
            async move { (api.ssh_status().await, api.ssh_hosts().await) },
            |(st, h)| m(Msg::Ssh(st, h)),
        ));
    }
    Task::batch(tasks)
}

fn load_otp(cx: &Cx, id: &str, seq: u64) -> Task<Message> {
    let api = cx.api.clone();
    let id = id.to_string();
    Task::perform(
        async move { api.reveal(id, "otp".into()).await },
        move |r| m(Msg::Otp(seq, r)),
    )
}

/// What a copy toast calls the field.
fn what(field: &str) -> String {
    let known = match field {
        "password" => "the password",
        "username" => "the username",
        "otp" => "the code",
        "public_key" => "the public key",
        "notes" => "the notes",
        "number" => "the card number",
        "security_code" => "the security code",
        "pin" => "the PIN",
        "holder" => "the name",
        "expiry" => "the expiry date",
        _ => "",
    };
    if !known.is_empty() {
        return known.into();
    }
    let label = ADDRESS_ROWS
        .iter()
        .find(|(k, _)| *k == field)
        .map_or(field, |(_, l)| l);
    format!("the {}", label.to_lowercase())
}

/// An address's parts, in order, with their labels.
pub const ADDRESS_ROWS: [(&str, &str); 10] = [
    ("full_name", "Name"),
    ("organization", "Organization"),
    ("line1", "Address line 1"),
    ("line2", "Address line 2"),
    ("city", "City"),
    ("region", "Region"),
    ("postal_code", "Postal code"),
    ("country", "Country"),
    ("phone", "Phone"),
    ("email", "Email"),
];

/// Copy `field` of `item` through the daemon (a public key stays on the
/// clipboard: it isn't a secret).
pub fn copy(cx: &mut Cx, item: &Item, field: &str) -> Task<Message> {
    cx.busy = "copy";
    let api = cx.api.clone();
    let id = item.id.clone();
    let f = field.to_string();
    let keep = (field == "public_key").then_some(0);
    Task::perform(async move { api.copy(id, f.clone(), keep).await }, {
        let field = field.to_string();
        move |r| m(Msg::Copied(field.clone(), r))
    })
}

/// Enter, Ctrl+C: the password (a card: its number).
pub fn copy_password(cx: &mut Cx, item: &Item) -> Task<Message> {
    if item.kind == Kind::Login && item.has_password {
        copy(cx, item, "password")
    } else if item.kind == Kind::Card && item.card.as_ref().is_some_and(|c| c.has_number) {
        copy(cx, item, "number")
    } else {
        Task::none()
    }
}

/// Ctrl+Shift+C: the username.
pub fn copy_username(cx: &mut Cx, item: &Item) -> Task<Message> {
    if item.kind == Kind::Login && !item.username.is_empty() {
        copy(cx, item, "username")
    } else {
        Task::none()
    }
}

pub fn update(d: &mut Detail, cx: &mut Cx, item: Option<&Item>, msg: Msg) -> Task<Message> {
    // an answer for this opening, while the safe is open
    let live = |d: &Detail, cx: &Cx, seq: u64| seq == d.seq && d.id.is_some() && !cx.locked();
    match msg {
        Msg::Shown(seq, r) => {
            if !live(d, cx, seq) {
                return Task::none();
            }
            if let Ok(shown) = *r
                && shown.item.id.as_str() == d.id.as_deref().unwrap_or("")
            {
                d.notes = shown.notes;
                d.full = shown.item.address;
            }
            Task::none()
        }
        Msg::Otp(seq, r) => {
            if !live(d, cx, seq) {
                return Task::none();
            }
            if let Ok(rv) = r {
                let v = rv.value.expose();
                let code = if v.chars().count() == 6 {
                    let (a, b) = v.split_at(3);
                    Secret::new(format!("{a} {b}"))
                } else {
                    rv.value.clone()
                };
                d.otp = Some(Otp {
                    code,
                    left: rv.expires_in.unwrap_or(30),
                });
            }
            Task::none()
        }
        Msg::Tick => {
            let Some(o) = d.otp.as_mut() else {
                return Task::none();
            };
            if o.left <= 1 {
                match d.id.clone() {
                    Some(id) => load_otp(cx, &id, d.seq),
                    None => Task::none(),
                }
            } else {
                o.left -= 1;
                Task::none()
            }
        }
        Msg::Reveal(field) => {
            d.hide_seq += 1;
            let Some(item) = item else {
                return Task::none();
            };
            if field == "password" {
                if !d.shown.is_empty() {
                    d.shown.clear();
                    return Task::none();
                }
            } else if d.revealed.as_ref().is_some_and(|(f, _)| *f == field) {
                d.revealed = None;
                return Task::none();
            }
            let api = cx.api.clone();
            let (seq, hs, id) = (d.seq, d.hide_seq, item.id.clone());
            Task::perform(
                {
                    let field = field.clone();
                    async move { api.reveal(id, field).await }
                },
                move |r| m(Msg::Revealed(seq, hs, field.clone(), r)),
            )
        }
        Msg::Revealed(seq, hs, field, r) => {
            if !live(d, cx, seq) || hs != d.hide_seq {
                return Task::none();
            }
            match r {
                Ok(rv) => {
                    if field == "password" {
                        d.shown = rv.value;
                    } else {
                        let brand = item
                            .and_then(|i| i.card.as_ref())
                            .map(|c| c.brand.clone())
                            .unwrap_or_default();
                        let v = if field == "number" {
                            Secret::new(format::grouped(rv.value.expose(), &brand))
                        } else {
                            rv.value
                        };
                        // one at a time
                        d.shown.clear();
                        d.revealed = Some((field, v));
                    }
                    if cx.still {
                        // a shot holds what it shows
                        Task::none()
                    } else {
                        after(SHOWN_FOR, m(Msg::Hide(hs)))
                    }
                }
                Err(r) => {
                    cx.take(&r);
                    Task::none()
                }
            }
        }
        Msg::Hide(hs) => {
            if hs == d.hide_seq {
                d.shown.clear();
                d.revealed = None;
            }
            Task::none()
        }
        Msg::Copy(field) => match item {
            Some(i) => copy(cx, i, &field),
            None => Task::none(),
        },
        Msg::Copied(field, r) => {
            cx.busy = "";
            cx.take(&r);
            if !r.ok() {
                cx.say(
                    r.message().unwrap_or("Couldn’t copy."),
                    "circle-alert",
                    None,
                );
                return Task::none();
            }
            let secs = r.get("cleared_after").as_u64().unwrap_or(0);
            let w = what(&field);
            if secs > 0 {
                cx.say(
                    format!("Copied {w}. It clears in {secs} s."),
                    "clipboard-copy",
                    Some(secs.min(30) * 1000),
                );
            } else {
                cx.say(format!("Copied {w}."), "clipboard-copy", Some(3000));
            }
            Task::none()
        }
        Msg::Edit => {
            if let Some(i) = item {
                cx.ui.editing = Some(Editing::edit(&i.id, i.kind));
            }
            Task::none()
        }
        Msg::Menu(open) => {
            d.menu = open;
            Task::none()
        }
        Msg::Trash => {
            d.menu = false;
            let Some(i) = item else {
                return Task::none();
            };
            cx.busy = "rm";
            let api = cx.api.clone();
            let (id, title) = (i.id.clone(), i.title.clone());
            Task::perform(async move { api.rm(id).await }, move |r| {
                m(Msg::Trashed(title.clone(), r))
            })
        }
        Msg::Trashed(title, r) => {
            cx.busy = "";
            cx.take(&r);
            if r.ok() {
                cx.say(format!("Moved “{title}” to Trash."), "trash-2", None);
                cx.ui.selected = None;
            }
            crate::demo::echo_changed(cx, r.ok())
        }
        Msg::Restore => {
            let Some(i) = item else {
                return Task::none();
            };
            cx.busy = "restore";
            let api = cx.api.clone();
            let (id, title) = (i.id.clone(), i.title.clone());
            Task::perform(async move { api.restore(id).await }, move |r| {
                m(Msg::Restored(title.clone(), r))
            })
        }
        Msg::Restored(title, r) => {
            cx.busy = "";
            cx.take(&r);
            if r.ok() {
                cx.say(format!("Restored “{title}”."), "rotate-ccw", None);
                cx.ui.selected = None;
            }
            crate::demo::echo_changed(cx, r.ok())
        }
        Msg::Unkey(ask) => {
            d.unkey = ask;
            Task::none()
        }
        Msg::RemovePasskey => {
            let Some(i) = item else {
                return Task::none();
            };
            cx.busy = "edit";
            let api = cx.api.clone();
            let (id, title) = (i.id.clone(), i.title.clone());
            let args = crate::back::ItemArgs::new().set("remove_passkey", true);
            Task::perform(async move { api.edit(id, args).await }, move |r| {
                m(Msg::PasskeyRemoved(title.clone(), r))
            })
        }
        Msg::PasskeyRemoved(title, r) => {
            cx.busy = "";
            cx.take(&r);
            d.unkey = false;
            if r.ok() {
                cx.say(
                    format!("Removed the passkey from “{title}”."),
                    "key-round",
                    None,
                );
            } else {
                cx.say(
                    r.message().unwrap_or("Couldn’t remove the passkey."),
                    "circle-alert",
                    None,
                );
            }
            crate::demo::echo_changed(cx, r.ok())
        }
        Msg::OpenUrl(url) => {
            let api = cx.api.clone();
            let href = format::href(&url);
            Task::perform(async move { api.open_url(href).await }, |_| {
                Message::Nothing
            })
        }
        Msg::Connect => {
            if let Some(i) = item {
                cx.ui.connect = Some(crate::cx::Connect {
                    service: None,
                    key: Some(i.id.clone()),
                });
            }
            Task::none()
        }
        Msg::OpenSsh => {
            cx.ui.go(View::Ssh);
            Task::none()
        }
        Msg::Ssh(st, hosts) => {
            if st.ok() {
                cx.ssh.status = st.0;
            }
            if hosts.ok() {
                cx.ssh.hosts = hosts.get("hosts").clone();
            }
            Task::none()
        }
    }
}

/// The code's countdown while one shows.
pub fn subscription(d: &Detail, cx: &Cx) -> Subscription<Message> {
    if d.otp.is_some() && !cx.still {
        ewe::iced::time::every(Duration::from_secs(1)).map(|_| m(Msg::Tick))
    } else {
        Subscription::none()
    }
}

// ── the view ────────────────────────────────────────────────────────────

/// The label column's width (`4 × control-lg + space-xs`).
fn label_w() -> f32 {
    let s = ewe::theme::tokens().size;
    4.0 * s.control_lg + s.space_xs
}

/// One line of the grid (`.safe-kv__row`): label, value, actions.
fn kv_row<'a>(
    label: Option<Element<'a, Message>>,
    value: Element<'a, Message>,
    actions: Vec<Element<'a, Message>>,
    top: bool,
    stacked: bool,
) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let gap = s.space_s + s.space_xs;
    let align = if top {
        Alignment::Start
    } else {
        Alignment::Center
    };
    let acts = ewe::iced::widget::row(actions)
        .spacing(s.space_xxs)
        .align_y(Alignment::Center);
    // `min-height: control-xl` (border-box: the 1px line under the row is
    // inside it) with `space-xs` above and below: a strut
    let t = ewe::theme::tokens();
    let strut = space().height(s.control_xl - 2.0 * s.space_xs - t.shape.border_1);
    let line: Element<'a, Message> = if stacked {
        // a narrow item column: the label goes above its value (an empty
        // label — a second website — takes no line)
        let mut col = column![].width(Length::Fill);
        if let Some(l) = label {
            col = col.push(l);
        }
        col = col.push(
            ewe::iced::widget::row![container(value).width(Length::Fill), acts]
                .spacing(gap)
                .align_y(align),
        );
        ewe::iced::widget::row![strut, col]
            .spacing(0)
            .align_y(Alignment::Center)
            .into()
    } else {
        let label: Element<'a, Message> = label.unwrap_or_else(|| space().into());
        let label = if top {
            container(label).width(label_w()).padding(Padding {
                top: s.space_xxs,
                ..Padding::ZERO
            })
        } else {
            container(label).width(label_w())
        };
        ewe::iced::widget::row![
            strut,
            ewe::iced::widget::row![label, container(value).width(Length::Fill), acts]
                .spacing(gap)
                .align_y(align)
        ]
        .spacing(0)
        .align_y(align)
        .into()
    };
    container(line)
        .padding(Padding::from([s.space_xs, 0.0]))
        .width(Length::Fill)
        .into()
}

/// A row's label; none for "" (a second website's row).
fn label<'a>(words: impl Into<String>) -> Option<Element<'a, Message>> {
    let words = words.into();
    (!words.is_empty()).then(|| sm(words).class(TextClass::Secondary).into())
}

fn value<'a>(words: impl Into<String>) -> Element<'a, Message> {
    md(words)
        .class(TextClass::Primary)
        .wrapping(ewe::iced::widget::text::Wrapping::WordOrGlyph)
        .into()
}

fn copy_btn<'a>(field: &str, label: String) -> Element<'a, Message> {
    icon_button("copy", label)
        .variant(ewe::theme::IconVariant::Ghost)
        .size(ControlSize::Sm)
        .on_press(m(Msg::Copy(field.to_string())))
        .into()
}

fn text_row<'a>(
    label_s: &str,
    value_s: String,
    field: &str,
    stacked: bool,
) -> Element<'a, Message> {
    let copy = copy_btn(field, format!("Copy the {}", label_s.to_lowercase()));
    kv_row(
        label(label_s.to_string()),
        value(value_s),
        vec![copy],
        false,
        stacked,
    )
}

/// A hidden-until-asked line: dots, or the value in mono for 30 s.
fn secret_row<'a>(
    label_s: &str,
    shown: Option<&'a Secret>,
    dots: String,
    reveal: &str,
    field: &str,
    stacked: bool,
) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let on = shown.is_some_and(|v| !v.is_empty());
    let v: Element<'a, Message> = match shown.filter(|v| !v.is_empty()) {
        Some(v) => ewe::widget::ellipsis(v.expose().to_string())
            .style(Type::Mono)
            .class(TextClass::Primary)
            .into(),
        // `.safe-secret.is-hidden`: `letter-spacing: tracking-wide`
        None => ewe::widget::typeset(dots)
            .style(Type::Mono)
            .line_height(s.line_s)
            .tracking(ewe::theme::tokens().typography.tracking.wide)
            .class(TextClass::Primary)
            .into(),
    };
    let lower = label_s.to_lowercase();
    let eye = icon_button(
        if on { "eye-off" } else { "eye" },
        if on {
            format!("Hide the {lower}")
        } else {
            format!("Show the {lower}")
        },
    )
    .variant(ewe::theme::IconVariant::Ghost)
    .size(ControlSize::Sm)
    .on_press(m(Msg::Reveal(reveal.to_string())));
    let _ = s;
    kv_row(
        label(label_s.to_string()),
        v,
        vec![eye.into(), copy_btn(field, format!("Copy the {lower}"))],
        false,
        stacked,
    )
}

/// "Nothing saved in this login yet." with Add details.
fn nothing_row<'a>(words: &str, trash: bool, read_only: bool) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let mut r = ewe::iced::widget::row![
        container(md(words.to_string()).class(TextClass::Muted)).width(Length::Fill)
    ]
    .spacing(s.space_s + s.space_xs)
    .align_y(Alignment::Center);
    if !trash {
        r = r.push(
            button("Add details")
                .icon("pencil")
                .variant(Variant::Ghost)
                .size(ControlSize::Sm)
                .on_press_maybe((!read_only).then(|| m(Msg::Edit))),
        );
    }
    let t = ewe::theme::tokens();
    let r = ewe::iced::widget::row![
        space().height(s.control_xl - 2.0 * s.space_xs - t.shape.border_1),
        r
    ]
    .spacing(0)
    .align_y(Alignment::Center);
    container(r)
        .padding(Padding::from([s.space_xs, 0.0]))
        .width(Length::Fill)
        .into()
}

fn chips<'a>(tags: impl IntoIterator<Item = (Option<&'a str>, String)>) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let items: Vec<Element<'a, Message>> = tags
        .into_iter()
        .map(|(glyph, words)| {
            let mut t = tag(words);
            if let Some(g) = glyph {
                t = t.icon(g);
            }
            t.into()
        })
        .collect();
    ewe::iced::widget::row(items)
        .spacing(s.space_xs)
        .wrap()
        .into()
}

fn tags_row<'a>(item: &'a Item, stacked: bool) -> Element<'a, Message> {
    kv_row(
        label("Tags"),
        chips(item.tags.iter().map(|t| (None, t.clone()))),
        Vec::new(),
        false,
        stacked,
    )
}

fn notes_row<'a>(
    d: &'a Detail,
    title: &str,
    copy_label: &str,
    stacked: bool,
) -> Element<'a, Message> {
    kv_row(
        label(title.to_string()),
        value(d.notes.expose().to_string()),
        vec![copy_btn("notes", copy_label.to_string())],
        true,
        stacked,
    )
}

/// The item column: its head, the grid, the foot.
pub fn view<'a>(
    d: &'a Detail,
    cx: &'a Cx,
    item: &'a Item,
    trash: bool,
    width: f32,
) -> Element<'a, Message> {
    let t = ewe::theme::tokens();
    let s = t.size;
    let ro = cx.read_only();
    let now = cx.now();
    // `@container (max-width: 440px)`: the label above its value
    let stacked = width <= 440.0;
    let kind = item.kind;
    let sub = match kind {
        Kind::Login => [
            item.urls
                .first()
                .map(|u| format::host_of(u))
                .unwrap_or_default(),
            "Login".into(),
        ]
        .into_iter()
        .filter(|x| !x.is_empty())
        .collect::<Vec<_>>()
        .join(" · "),
        Kind::SshKey => match item.ssh.as_ref().map(|x| x.key_type.as_str()) {
            Some(k) if !k.is_empty() => format!("SSH key · {k}"),
            _ => "SSH key".into(),
        },
        Kind::Card => match item.card.as_ref().map(|c| c.brand.as_str()) {
            Some(b) if !b.is_empty() && b != "other" => format!("Card · {}", format::brand_name(b)),
            _ => "Card".into(),
        },
        Kind::Address => "Address".into(),
        _ => "Note".into(),
    };
    let sub = if trash {
        format!("{sub} · in Trash")
    } else {
        sub
    };
    let glyph = match kind {
        Kind::SshKey => "terminal",
        Kind::Card => "credit-card",
        Kind::Address => "map-pin",
        _ => "file-text",
    };
    let letter = (kind == Kind::Login).then(|| format::letter(&item.title));

    // the head
    let titles = column![
        ewe::widget::ellipsis(item.title.clone())
            .style(Type::H3)
            .class(TextClass::Primary),
        sm(sub).class(TextClass::Secondary),
    ]
    .width(Length::Fill);
    let mut head = ewe::iced::widget::row![kit::letter_tile_lg(letter, glyph), titles]
        .spacing(s.space_s + s.space_xs)
        .align_y(Alignment::Center);
    if trash {
        head = head.push(
            button("Restore")
                .icon("rotate-ccw")
                .on_press_maybe((!ro).then(|| m(Msg::Restore))),
        );
    } else {
        if kind == Kind::SshKey {
            head = head.push(
                button("Connect…")
                    .icon("link")
                    .on_press_maybe((!ro).then(|| m(Msg::Connect))),
            );
        }
        head = head.push(
            button("Edit")
                .icon("pencil")
                .on_press_maybe((!ro).then(|| m(Msg::Edit))),
        );
        head = head.push(
            container(
                icon_button("ellipsis", format!("More for {}", item.title))
                    .variant(ewe::theme::IconVariant::Ghost)
                    .on_press(m(Msg::Menu(!d.menu))),
            )
            .id(more_id()),
        );
    }
    let max = s.panel_lg + s.space_xl + s.space_md;
    let head = container(head).max_width(max);

    // the grid
    let mut rows: Vec<Element<'a, Message>> = Vec::new();
    let extras = |rows: &mut Vec<Element<'a, Message>>| {
        if !item.tags.is_empty() {
            rows.push(tags_row(item, stacked));
        }
        if !d.notes.is_empty() {
            rows.push(notes_row(d, "Notes", "Copy the notes", stacked));
        }
    };
    match kind {
        Kind::Login => {
            if !item.username.is_empty() {
                rows.push(text_row(
                    "Username",
                    item.username.clone(),
                    "username",
                    stacked,
                ));
            }
            let through = item.signs_in_with();
            if !through.is_empty() {
                rows.push(kv_row(
                    label("Sign in with"),
                    value(through.to_string()),
                    Vec::new(),
                    false,
                    stacked,
                ));
            }
            if item.has_password {
                rows.push(secret_row(
                    "Password",
                    Some(&d.shown),
                    "••••••••••••".into(),
                    "password",
                    "password",
                    stacked,
                ));
            }
            if item.has_otp {
                // `.mono-numeric.safe-otp`: 15/20, tracked wide, tabular
                let otp = |words: String| {
                    ewe::widget::typeset(words)
                        .style(Type::MonoNumeric)
                        .size(s.font_lg)
                        .line_height(s.line_lg)
                        .tracking(ewe::theme::tokens().typography.tracking.wide)
                        .tabular()
                        .class(TextClass::Primary)
                };
                let code: Element<'a, Message> = match &d.otp {
                    Some(o) => ewe::iced::widget::row![
                        otp(o.code.expose().to_string()),
                        xs(format!("{} s", o.left)).class(TextClass::Muted)
                    ]
                    .spacing(s.space_s)
                    .align_y(Alignment::Center)
                    .into(),
                    None => otp("··· ···".into()).into(),
                };
                rows.push(kv_row(
                    label("One-time code"),
                    code,
                    vec![copy_btn("otp", "Copy the one-time code".into())],
                    false,
                    stacked,
                ));
            }
            if let Some(pk) = &item.passkey {
                let who = if !pk.username.is_empty() && pk.username != item.username {
                    format!(" · {}", pk.username)
                } else {
                    String::new()
                };
                let mut acts = Vec::new();
                if !trash {
                    acts.push(
                        button("Remove…")
                            .variant(Variant::Ghost)
                            .size(ControlSize::Sm)
                            .on_press_maybe((!ro).then(|| m(Msg::Unkey(true))))
                            .into(),
                    );
                }
                rows.push(kv_row(
                    label("Passkey"),
                    value(format!("Saved for {}{who}", pk.rp_id)),
                    acts,
                    false,
                    stacked,
                ));
            }
            for (n, url) in item.urls.iter().enumerate() {
                let l = if n > 0 {
                    String::new()
                } else if item.urls.len() > 1 {
                    "Websites".into()
                } else {
                    "Website".into()
                };
                let link = ewe::iced::widget::button(
                    md(format::bare_url(url).to_string())
                        .class(TextClass::Accent)
                        .wrapping(ewe::iced::widget::text::Wrapping::WordOrGlyph),
                )
                .padding(0)
                .class(ewe::theme::Button::Link { quiet: false })
                .on_press(m(Msg::OpenUrl(url.clone())));
                let open = icon_button(
                    "external-link",
                    format!("Open {} in ewe Web", format::host_of(url)),
                )
                .variant(ewe::theme::IconVariant::Ghost)
                .size(ControlSize::Sm)
                .on_press(m(Msg::OpenUrl(url.clone())));
                rows.push(kv_row(
                    label(l),
                    link.into(),
                    vec![open.into()],
                    false,
                    stacked,
                ));
            }
            if !item.apps.is_empty() {
                let v = column![
                    chips(item.apps.iter().map(|a| (Some("app-window"), a.clone()))),
                    xs("Super+P fills this login in these apps.").class(TextClass::Muted)
                ]
                .spacing(s.space_xxs);
                rows.push(kv_row(label("Apps"), v.into(), Vec::new(), false, stacked));
            }
            extras(&mut rows);
            if item.username.is_empty()
                && through.is_empty()
                && !item.has_password
                && !item.has_otp
                && item.passkey.is_none()
                && item.urls.is_empty()
                && item.apps.is_empty()
                && item.tags.is_empty()
                && d.notes.is_empty()
            {
                rows.push(nothing_row("Nothing saved in this login yet.", trash, ro));
            }
        }
        Kind::SshKey => {
            let k = item.ssh.clone().unwrap_or_default();
            if !k.public_key.is_empty() {
                rows.push(kv_row(
                    label("Public key"),
                    kit::ty(Type::Mono, k.public_key.clone())
                        .class(TextClass::Primary)
                        .wrapping(ewe::iced::widget::text::Wrapping::Glyph)
                        .into(),
                    vec![copy_btn("public_key", "Copy the public key".into())],
                    true,
                    stacked,
                ));
            }
            if !k.fingerprint.is_empty() {
                rows.push(kv_row(
                    label("Fingerprint"),
                    kit::ty(Type::Mono, k.fingerprint.clone())
                        .class(TextClass::Primary)
                        .wrapping(ewe::iced::widget::text::Wrapping::Glyph)
                        .into(),
                    Vec::new(),
                    false,
                    stacked,
                ));
            }
            if !k.key_type.is_empty() {
                rows.push(kv_row(
                    label("Type"),
                    value(format::key_type_name(&k.key_type)),
                    Vec::new(),
                    false,
                    stacked,
                ));
            }
            if item.has_password {
                rows.push(secret_row(
                    "Passphrase",
                    Some(&d.shown),
                    "••••••••••••".into(),
                    "password",
                    "password",
                    stacked,
                ));
            }
            let agent_on = cx.ssh.status.get("enabled").and_then(|v| v.as_bool());
            let words = if !k.agent {
                "Not offered: the key’s KeeAgent setting keeps it out of agents."
            } else if agent_on == Some(false) {
                "ewe Safe’s SSH agent is off, so ssh doesn’t ask for this key."
            } else {
                "ssh and git can use it through ewe Safe."
            };
            let mut acts = Vec::new();
            if k.agent && agent_on == Some(false) && !trash {
                acts.push(
                    button("Open SSH")
                        .variant(Variant::Ghost)
                        .size(ControlSize::Sm)
                        .on_press(m(Msg::OpenSsh))
                        .into(),
                );
            }
            rows.push(kv_row(
                label("SSH agent"),
                value(words),
                acts,
                false,
                stacked,
            ));
            if !trash {
                let used = format::used_by(&cx.ssh.hosts, &item.id);
                let mut acts = Vec::new();
                let v: Element<'a, Message> = if used.is_empty() {
                    acts.push(
                        button("Connect…")
                            .variant(Variant::Ghost)
                            .size(ControlSize::Sm)
                            .on_press_maybe((!ro).then(|| m(Msg::Connect)))
                            .into(),
                    );
                    md("No host yet").class(TextClass::Muted).into()
                } else {
                    chips(used.into_iter().map(|h| (Some("server"), h)))
                };
                rows.push(kv_row(label("Used by"), v, acts, false, stacked));
                let lu = format::last_used(k.last_used.as_ref(), &now);
                rows.push(kv_row(
                    label("Last used"),
                    value(lu.trim_start_matches("Last used ").to_string()),
                    Vec::new(),
                    false,
                    stacked,
                ));
            }
            extras(&mut rows);
        }
        Kind::Card => {
            let c = item.card.clone().unwrap_or_default();
            let card_secret = |field: &str, l: &str, dots: String| {
                let shown = d
                    .revealed
                    .as_ref()
                    .filter(|(f, _)| f == field)
                    .map(|(_, v)| v);
                secret_row(l, shown, dots, field, field, stacked)
            };
            if c.has_number {
                rows.push(card_secret(
                    "number",
                    "Card number",
                    format::masked(&c.last4, &c.brand),
                ));
            }
            if c.has_security_code {
                rows.push(card_secret("security_code", "Security code", "•••".into()));
            }
            if c.has_pin {
                rows.push(card_secret("pin", "PIN", "••••".into()));
            }
            if !c.expiry.is_empty() {
                let mut v = ewe::iced::widget::row![
                    ewe::widget::typeset(format::expiry_short(&c.expiry))
                        .style(Type::MonoNumeric)
                        .tabular()
                        .class(TextClass::Primary)
                ]
                .spacing(s.space_s)
                .align_y(Alignment::Center);
                if format::expired(&c.expiry, &now) {
                    v = v.push(badge("Expired").tone(Tone::Warning));
                }
                rows.push(kv_row(
                    label("Expiry date"),
                    v.into(),
                    vec![copy_btn("expiry", "Copy the expiry date".into())],
                    false,
                    stacked,
                ));
            }
            if !c.holder.is_empty() {
                rows.push(text_row(
                    "Name on card",
                    c.holder.clone(),
                    "holder",
                    stacked,
                ));
            }
            if !c.has_number
                && !c.has_security_code
                && !c.has_pin
                && c.expiry.is_empty()
                && c.holder.is_empty()
            {
                rows.push(nothing_row("No card details yet.", trash, ro));
            }
            extras(&mut rows);
        }
        Kind::Address => {
            let a = d
                .full
                .clone()
                .or_else(|| item.address.clone())
                .unwrap_or_default();
            let mut any = false;
            for (field, l) in ADDRESS_ROWS {
                // the summary names the person `name`; every part `full_name`
                let mut v = a.part(field).to_string();
                if field == "full_name" && v.is_empty() {
                    v = a.name.clone();
                }
                if v.is_empty() {
                    continue;
                }
                any = true;
                let shown = if field == "country" {
                    format::country_name(&v)
                } else {
                    v
                };
                rows.push(text_row(l, shown, field, stacked));
            }
            if !any {
                rows.push(nothing_row("No address details yet.", trash, ro));
            }
            extras(&mut rows);
        }
        _ => {
            if !d.notes.is_empty() {
                rows.push(notes_row(d, "Note", "Copy the note", stacked));
            } else {
                rows.push(nothing_row("This note is empty.", trash, ro));
            }
            if !item.tags.is_empty() {
                rows.push(tags_row(item, stacked));
            }
        }
    }
    // the rows with a 1px `border-subtle` line between them
    let mut grid = Column::new().width(Length::Fill);
    let n = rows.len();
    for (i, r) in rows.into_iter().enumerate() {
        if i + 1 < n {
            grid = grid.push(r);
            grid = grid.push(rule::horizontal(t.shape.border_1).class(ewe::theme::Divider::Subtle));
        } else {
            // the last row has no line under it: the pixel stays the row's
            grid = grid.push(container(r).padding(Padding {
                bottom: t.shape.border_1,
                ..Padding::ZERO
            }));
        }
    }
    let well = container(grid)
        .padding(Padding::from([
            s.space_xs + t.shape.border_1,
            s.space_s + s.space_xs + t.shape.border_1,
        ]))
        .width(Length::Fill)
        .max_width(max)
        .class(Container::List);

    let mut col = column![head, well].spacing(s.space_md).width(Length::Fill);

    // the foot
    let foot: Vec<String> = [
        item.modified
            .as_deref()
            .map(|m| {
                let d = format::short_day(m, &now);
                if d.is_empty() {
                    d
                } else {
                    format!("Changed {d}")
                }
            })
            .unwrap_or_default(),
        if item.folder.is_empty() {
            String::new()
        } else {
            format!("In {}", item.folder)
        },
        if trash {
            "In Trash".into()
        } else {
            format::sync_where(cx.sync(), cx.place_kind())
        },
    ]
    .into_iter()
    .filter(|x| !x.is_empty())
    .collect();
    if !foot.is_empty() {
        col = col.push(container(xs(foot.join(" · ")).class(TextClass::Muted)).max_width(max));
    }
    let _ = Pixels(0.0);
    col.into()
}

/// The ⋯ menu (Move to Trash), held open by the detail's state.
pub fn more_menu<'a>(d: &Detail, cx: &Cx) -> Option<ewe::widget::menu::Menu<'a, Message>> {
    if !d.menu {
        return None;
    }
    let ro = cx.read_only();
    Some(
        menu().item(
            menu_item("Move to Trash")
                .icon("trash-2")
                .danger()
                .on_press_maybe((!ro).then(|| m(Msg::Trash))),
        ),
    )
}

/// "Remove the passkey?" (the dialog over the window).
pub fn layers<'a>(d: &'a Detail, cx: &'a Cx, item: Option<&'a Item>) -> crate::screens::Layers<'a> {
    let mut l = crate::screens::Layers::default();
    if !d.unkey {
        return l;
    }
    let rp = item
        .and_then(|i| i.passkey.as_ref())
        .map(|p| p.rp_id.clone())
        .unwrap_or_default();
    let busy = cx.busy == "edit";
    l.dialog = Some(
        ewe::widget::dialog("Remove the passkey?")
            .description(format!(
                "You won’t be able to sign in to {rp} with it. The login and its password stay. Remove the passkey on the site too."
            ))
            .icon("key-round")
            .danger()
            .secondary_action("Keep it", m(Msg::Unkey(false)))
            .primary_action_maybe("Remove passkey", (!busy).then(|| m(Msg::RemovePasskey)))
            .on_close(m(Msg::Unkey(false))),
    );
    l
}
