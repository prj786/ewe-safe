//! The unlocked pane's items (Main.svelte): one header (title, search, New,
//! Lock), then the list and the item ([`crate::parts::detail`]) — or one
//! empty state across both. New on a list of one kind makes that kind;
//! elsewhere it asks which. The editor (the items slice's
//! [`super::edit`]) and a new SSH key (the ssh slice's [`super::ssh`])
//! take the item's column.
//!
//! Keyboard first: type anywhere to search; the list is one focus group and
//! Up/Down move the focus and the selection together (Home, End too); Enter
//! or Ctrl+C copies the password, Ctrl+Shift+C the username, Ctrl+N is a
//! new login, Ctrl+L locks, Esc steps back.

use ewe::iced::widget::{Column, button as iced_button, column, container, row, rule, scrollable, space};
use ewe::iced::widget::{Id, operation};
use ewe::prelude::*;
use ewe::theme::{Button as BtnClass, Text as TextClass};
use ewe::widget::{MenuAt, Placement, Variant, badge, button, icon_button, menu, menu_at, menu_item, search_field};
use serde_json::Value;

use crate::app::{KeyAct, Message, Safe};
use crate::back::{Item, Kind};
use crate::cx::{Cx, Editing, Filter, View};
use crate::demo::Demo;
use crate::format;
use crate::parts::detail::{self, Detail};
use crate::parts::kit::{self, md, xs};
use crate::screens::{Layers, ScreenMsg, Showing};

#[derive(Debug, Default)]
pub struct State {
    /// New's menu is open.
    pub new_menu: bool,
    pub detail: Detail,
    /// The long list's selection (its keyboard cursor), kept in step with
    /// `cx.ui.selected`.
    pub sel: ewe::selection::Selection,
}

/// From this many rows the list is virtual: only the rows in view are built.
pub const VIRTUAL_FROM: usize = 200;

#[derive(Debug, Clone)]
pub enum Msg {
    Query(String),
    ClearQuery,
    /// A row was clicked.
    Select(String),
    /// Enter (or Space) on a row: the password.
    RowEnter(String),
    /// Up/Down/Home/End moved the focus to row n.
    Moved(usize),
    /// Down in the search: into the list at the selected item.
    SearchDown,
    /// Enter in the search: the same.
    SearchSubmit,
    /// New's button: the menu, or a new item of the list's kind.
    NewPressed,
    CloseMenu,
    New(Kind),
    /// "Search all items".
    SearchAll,
    /// "Show all items".
    ShowAll,
    /// "All items" (the narrow window's back).
    Back,
    Import,
    /// The item column to its end (a scene's `scrollEnd`).
    ScrollEnd,
    /// A long list (the virtual one): a click or the keys on row n.
    Picked(ewe::selection::Pick),
    /// Enter on the long list's row n: the password.
    Activated(usize),
    Detail(detail::Msg),
}

fn m(msg: Msg) -> Message {
    Message::Screen(ScreenMsg::Items(msg))
}

pub fn search_id() -> Id {
    Id::new("items-search")
}

pub fn new_id() -> Id {
    Id::new("items-new")
}

/// The item column's scroll area.
pub fn detail_scroll_id() -> Id {
    Id::new("items-detail-scroll")
}

/// The list's scroll area (a short list's).
pub fn list_scroll_id() -> Id {
    Id::new("items-list-scroll")
}

pub fn row_id(id: &str) -> Id {
    Id::from(format!("row-{id}"))
}

// ── what the list shows (Main.svelte's $derived) ────────────────────────

/// The list before the search: the trash, or the items of the filter.
pub fn base(cx: &Cx) -> Vec<&Item> {
    let f = &cx.ui.filter;
    if f.trash {
        return cx.deleted.iter().collect();
    }
    cx.items
        .iter()
        .filter(|i| {
            f.kind.is_none_or(|k| i.kind == k)
                && (f.tag.is_empty() || i.tags.contains(&f.tag))
                && (f.folder.is_empty()
                    || i.folder == f.folder
                    || i.folder.starts_with(&format!("{}/", f.folder)))
        })
        .collect()
}

/// The search's score of `i` for `q` (lower case), 9 = no match.
fn score(i: &Item, q: &str) -> u8 {
    let t = i.title.to_lowercase();
    if t.starts_with(q) {
        return 0;
    }
    if t.contains(q) {
        return 1;
    }
    if i.username.to_lowercase().contains(q) {
        return 2;
    }
    if i.urls.iter().any(|u| u.to_lowercase().contains(q)) {
        return 3;
    }
    if i.tags.iter().chain(&i.apps).any(|x| x.to_lowercase().contains(q)) {
        return 4;
    }
    // a card's holder, brand and last digits; an address's name and town
    if let Some(c) = &i.card {
        let hit = [
            c.holder.as_str(),
            c.brand.as_str(),
            format::brand_name(&c.brand),
            c.last4.as_str(),
        ]
        .iter()
        .any(|x| x.to_lowercase().contains(q));
        if hit {
            return 5;
        }
    }
    if let Some(a) = &i.address {
        let hit = [&a.name, &a.line1, &a.city, &a.country]
            .iter()
            .any(|x| x.to_lowercase().contains(q));
        if hit {
            return 5;
        }
    }
    9
}

/// JavaScript's `localeCompare` for titles, near enough: case-folded, then
/// as written.
fn title_order(a: &str, b: &str) -> std::cmp::Ordering {
    a.to_lowercase().cmp(&b.to_lowercase()).then_with(|| a.cmp(b))
}

/// The list as shown: the base, searched (best first).
pub fn shown(cx: &Cx) -> Vec<&Item> {
    let q = cx.ui.query.trim().to_lowercase();
    let base = base(cx);
    if q.is_empty() {
        return base;
    }
    let mut v: Vec<(u8, &Item)> = base
        .into_iter()
        .map(|i| (score(i, &q), i))
        .filter(|(s, _)| *s < 9)
        .collect();
    v.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| title_order(&a.1.title, &b.1.title)));
    v.into_iter().map(|(_, i)| i).collect()
}

/// The item on show: the selected one, else the first.
pub fn current(cx: &Cx) -> Option<&Item> {
    let shown = shown(cx);
    shown
        .iter()
        .find(|i| Some(&i.id) == cx.ui.selected.as_ref())
        .or(shown.first())
        .copied()
}

fn title(cx: &Cx) -> String {
    let f = &cx.ui.filter;
    if f.trash {
        return "Trash".into();
    }
    match f.kind {
        Some(Kind::Login) => "Logins".into(),
        Some(Kind::Note) => "Notes".into(),
        Some(Kind::SshKey) => "SSH keys".into(),
        Some(Kind::Card) => "Cards".into(),
        Some(Kind::Address) => "Addresses".into(),
        _ if !f.tag.is_empty() => f.tag.clone(),
        _ => match f.folder.rsplit('/').next() {
            Some(l) if !l.is_empty() => l.to_string(),
            _ => "All items".into(),
        },
    }
}

fn subtitle(cx: &Cx, shown: usize, base: usize) -> String {
    let first = if !cx.ui.query.trim().is_empty() {
        format!("{shown} of {}", format::items(base))
    } else if base == 0 {
        "Empty".into()
    } else {
        format::items(base)
    };
    if cx.read_only() {
        format!("{first} · read-only")
    } else {
        first
    }
}

/// A list of one kind with nothing in it: what's missing, and the next step.
fn none(kind: Option<Kind>) -> Option<(&'static str, &'static str, &'static str)> {
    Some(match kind? {
        Kind::Login => ("No logins yet", "Add one, or bring them over from 1Password.", "New login"),
        Kind::Note => (
            "No notes yet",
            "A note keeps a secret that isn’t a login: a Wi-Fi password, recovery codes.",
            "New note",
        ),
        Kind::Card => ("No cards yet", "ewe Web fills a card’s number and expiry for you.", "New card"),
        Kind::Address => ("No addresses yet", "ewe Web fills your name and address into forms.", "New address"),
        _ => return None,
    })
}

fn kind_icon(k: Kind) -> &'static str {
    match k {
        Kind::Login => "key-round",
        Kind::Note => "file-text",
        Kind::SshKey => "terminal",
        Kind::Card => "credit-card",
        Kind::Address => "map-pin",
        Kind::Other => "file-text",
    }
}

/// A list row's second line.
pub fn desc(i: &Item, cx: &Cx) -> String {
    match i.kind {
        Kind::Note => "Note".into(),
        Kind::SshKey => match i.ssh.as_ref().map(|s| s.key_type.as_str()) {
            Some(k) if !k.is_empty() => format!("SSH key · {k}"),
            _ => "SSH key".into(),
        },
        Kind::Address => format::address_line(i.address.as_ref()),
        Kind::Card => {
            let c = i.card.clone().unwrap_or_default();
            let exp = format::expiry_short(&c.expiry);
            let when = if exp.is_empty() {
                String::new()
            } else if format::expired(&c.expiry, &cx.now()) {
                format!("Expired {exp}")
            } else {
                format!("Expires {exp}")
            };
            // the number's end only when the title doesn't say it already
            let end = if !c.last4.is_empty() && !i.title.contains(&c.last4) {
                format!("•••• {}", c.last4)
            } else {
                String::new()
            };
            let line = [end, when]
                .into_iter()
                .filter(|x| !x.is_empty())
                .collect::<Vec<_>>()
                .join(" · ");
            if line.is_empty() {
                format::brand_name(&c.brand).to_string()
            } else {
                line
            }
        }
        _ => {
            let through = i.signs_in_with();
            let who = if !through.is_empty() && !i.username.is_empty() {
                format!("{through} · {}", i.username)
            } else if !through.is_empty() {
                format!("Sign in with {through}")
            } else if !i.username.is_empty() {
                i.username.clone()
            } else if let Some(u) = i.urls.first() {
                format::host_of(u)
            } else {
                "Login".into()
            };
            if i.passkey.is_some() {
                format!("{who} · passkey")
            } else {
                who
            }
        }
    }
}

// ── update ──────────────────────────────────────────────────────────────

fn new_item(st: &mut State, cx: &mut Cx, kind: Kind) {
    st.new_menu = false;
    if cx.read_only() {
        return;
    }
    cx.ui.view = View::Items;
    cx.ui.filter.trash = false;
    cx.ui.editing = Some(Editing::new_of(kind));
}

fn focus_row(id: &str) -> Task<Message> {
    ewe::focus::to(row_id(id))
}

pub fn update(st: &mut State, cx: &mut Cx, msg: Msg) -> Task<Message> {
    match msg {
        Msg::Query(q) => {
            cx.ui.query = q;
            Task::none()
        }
        Msg::ClearQuery => {
            cx.ui.query.clear();
            ewe::focus::to(search_id())
        }
        Msg::Select(id) => {
            cx.ui.selected = Some(id);
            cx.ui.editing = None;
            cx.ui.detail = true;
            Task::none()
        }
        Msg::RowEnter(id) => {
            cx.ui.selected = Some(id);
            cx.ui.editing = None;
            cx.ui.detail = true;
            match current(cx).cloned() {
                Some(i) => detail::copy_password(cx, &i),
                None => Task::none(),
            }
        }
        Msg::Moved(n) => {
            let next = shown(cx).get(n).map(|i| i.id.clone());
            if let Some(id) = next {
                cx.ui.selected = Some(id);
                cx.ui.editing = None;
            }
            Task::none()
        }
        Msg::SearchDown | Msg::SearchSubmit => match current(cx).map(|i| i.id.clone()) {
            Some(id) => {
                cx.ui.selected = Some(id.clone());
                focus_row(&id)
            }
            None => Task::none(),
        },
        Msg::NewPressed => {
            match cx.ui.filter.kind {
                Some(k) => new_item(st, cx, k),
                None => st.new_menu = !st.new_menu,
            }
            Task::none()
        }
        Msg::CloseMenu => {
            st.new_menu = false;
            st.detail.menu = false;
            Task::none()
        }
        Msg::New(k) => {
            new_item(st, cx, k);
            Task::none()
        }
        Msg::SearchAll => {
            let q = std::mem::take(&mut cx.ui.query);
            cx.ui.pick(Filter::default());
            cx.ui.query = q;
            ewe::focus::to(search_id())
        }
        Msg::ShowAll => {
            cx.ui.pick(Filter::default());
            Task::none()
        }
        Msg::Back => {
            cx.ui.detail = false;
            Task::none()
        }
        Msg::Import => {
            cx.ui.go(View::Import);
            Task::none()
        }
        Msg::Picked(p) => {
            use ewe::selection::Pick;
            let (n, click) = match p {
                Pick::Click(n, _) => (n, true),
                Pick::Move(n, _) => (n, false),
                _ => return Task::none(),
            };
            if let Some(id) = shown(cx).get(n).map(|i| i.id.clone()) {
                cx.ui.selected = Some(id);
                cx.ui.editing = None;
                if click {
                    cx.ui.detail = true;
                }
            }
            Task::none()
        }
        Msg::Activated(n) => match shown(cx).get(n).map(|i| i.id.clone()) {
            Some(id) => update(st, cx, Msg::RowEnter(id)),
            None => Task::none(),
        },
        // a scene's `scrollEnd`: every scroll area of the view to its end
        Msg::ScrollEnd => Task::batch([
            operation::snap_to(list_scroll_id(), operation::RelativeOffset { x: 0.0, y: 1.0 }),
            operation::snap_to(detail_scroll_id(), operation::RelativeOffset { x: 0.0, y: 1.0 }),
        ]),
        Msg::Detail(dm) => {
            let item = current_for_detail(cx).cloned();
            detail::update(&mut st.detail, cx, item.as_ref(), dm)
        }
    }
}

/// The item the detail column shows (the trash's too).
fn current_for_detail(cx: &Cx) -> Option<&Item> {
    current(cx)
}

/// After every update (ItemDetail's `$effect` on the item and
/// `safe.changes`): a new item on show reads its notes, its code, its SSH
/// facts; no item, an editor, another view or a locked safe drops what was
/// shown.
pub fn follow(st: &mut State, cx: &mut Cx, on: Showing) -> Task<Message> {
    // the long list's cursor follows the selection
    let list = shown(cx);
    if list.len() >= VIRTUAL_FROM {
        let cur = current(cx).map(|c| c.id.clone());
        let at = list.iter().position(|i| Some(&i.id) == cur.as_ref());
        st.sel = match at {
            Some(n) => ewe::selection::Selection::with(ewe::selection::Mode::Single, n),
            None => ewe::selection::Selection::single(),
        };
    }
    let shows_detail = on == Showing::Open(View::Items) && cx.ui.editing.is_none();
    let item = if shows_detail { current(cx).cloned() } else { None };
    match item {
        Some(i) => {
            let same = st.detail.id.as_deref() == Some(i.id.as_str()) && st.detail.changes == cx.changes;
            if same {
                Task::none()
            } else {
                detail::open(&mut st.detail, cx, &i)
            }
        }
        None => {
            if st.detail.id.is_some() {
                st.detail.forget();
            }
            Task::none()
        }
    }
}

pub fn forget(st: &mut State) {
    st.detail.forget();
    st.new_menu = false;
}

pub fn subscription(st: &State, cx: &Cx) -> Subscription<Message> {
    detail::subscription(&st.detail, cx)
}

pub fn layers<'a>(st: &'a State, cx: &'a Cx) -> Layers<'a> {
    detail::layers(&st.detail, cx, current(cx))
}

/// A key nobody took while the safe is open (Main.svelte's `onkey`).
pub fn key(s: &mut Safe, k: KeyAct) -> Task<Message> {
    let st = &mut s.screens.items;
    let cx = &mut s.cx;
    if st.new_menu && k == KeyAct::Escape {
        st.new_menu = false;
        return Task::none();
    }
    if cx.ui.view != View::Items {
        if k == KeyAct::Escape {
            cx.ui.go(View::Items);
        }
        return match k {
            KeyAct::Lock => Task::done(Message::Lock),
            _ => Task::none(),
        };
    }
    match k {
        KeyAct::Find => Task::batch([
            ewe::focus::to(search_id()),
            operation::select_all(search_id()),
        ]),
        KeyAct::New => {
            new_item(st, cx, Kind::Login);
            Task::none()
        }
        KeyAct::Lock => Task::done(Message::Lock),
        KeyAct::Escape if cx.ui.editing.is_some() => {
            cx.ui.editing = None;
            Task::none()
        }
        KeyAct::Escape if !cx.ui.query.is_empty() => {
            cx.ui.query.clear();
            Task::none()
        }
        KeyAct::Escape => ewe::focus::clear(),
        _ if cx.ui.editing.is_some() => Task::none(),
        KeyAct::CopyPassword => match current(cx).cloned() {
            Some(i) => detail::copy_password(cx, &i),
            None => Task::none(),
        },
        KeyAct::CopyUsername => match current(cx).cloned() {
            Some(i) => detail::copy_username(cx, &i),
            None => Task::none(),
        },
    }
}

/// Type to search: the key goes into the search, which takes the focus.
pub fn typed(_st: &mut State, cx: &mut Cx, text: String) -> Task<Message> {
    if cx.ui.editing.is_some() {
        return Task::none();
    }
    cx.ui.query.push_str(&text);
    Task::batch([
        ewe::focus::to(search_id()),
        operation::move_cursor_to_end(search_id()),
    ])
}

// ── the view ────────────────────────────────────────────────────────────

/// The header (`.ewe-headerbar.safe-appbar`): the title and its count, the
/// search, New, Lock — wrapped onto two lines in a narrow window.
fn header<'a>(st: &'a State, cx: &'a Cx, shown_n: usize, base_n: usize, empty_adds: bool) -> Element<'a, Message> {
    let t = ewe::theme::tokens();
    let s = t.size;
    let narrow = cx.tier().narrow;
    let f = &cx.ui.filter;
    let titles = column![
        ewe::widget::ellipsis(title(cx))
            .size(s.font_lg)
            .line_height(ewe::iced::Pixels(s.line_lg))
            .font(ewe::font::sans(ewe::iced::font::Weight::Semibold))
            .class(TextClass::Primary),
        xs(subtitle(cx, shown_n, base_n)).class(TextClass::Muted),
    ]
    .width(Length::Fill);

    let mut search = search_field("Search ewe Safe", &cx.ui.query)
        .id(search_id())
        .on_input(|q| m(Msg::Query(q)))
        .on_clear(m(Msg::ClearQuery))
        .on_submit(m(Msg::SearchSubmit))
        .on_key(|key, mods| {
            use ewe::iced::keyboard::{Key, key::Named};
            match key {
                Key::Named(Named::ArrowDown) if mods.is_empty() => Some(m(Msg::SearchDown)),
                _ => None,
            }
        });
    if !narrow {
        // one cap, as the page's `<kbd>Ctrl+F</kbd>`
        search = search.shortcut(["Ctrl+F"]);
    }
    let search: Element<'a, Message> = if narrow {
        container(search).width(Length::Fill).into()
    } else {
        container(search).width(10.0 * s.control_md).into()
    };

    let disabled = cx.read_only() || f.trash;
    let new = button("New")
        .icon("plus")
        .variant(if empty_adds {
            Variant::Secondary
        } else {
            Variant::Primary
        })
        .on_press_maybe((!disabled).then(|| m(Msg::NewPressed)));
    let new = container(new).id(new_id());
    let lock = icon_button("lock", "Lock ewe Safe")
        .variant(ewe::theme::IconVariant::Ghost)
        .on_press(Message::Lock);
    let _ = st;
    let actions = row![search, new, lock]
        .spacing(s.space_s)
        .align_y(Alignment::Center);
    let bar: Element<'a, Message> = if narrow {
        // `.safe-appbar` wraps: the titles, then the actions on a line of
        // their own, at the end
        container(
            column![titles, actions]
                .spacing(s.space_s)
                .width(Length::Fill),
        )
        .padding(Padding {
            top: s.space_s,
            right: s.space_s + s.space_xs,
            bottom: s.space_s,
            left: s.space_md,
        })
        .width(Length::Fill)
        .into()
    } else {
        container(
            row![titles, actions]
                .spacing(s.space_s)
                .align_y(Alignment::Center),
        )
        .padding(Padding {
            top: 0.0,
            right: s.space_s + s.space_xs,
            bottom: 0.0,
            left: s.space_md,
        })
        .height(s.control_2xl)
        .center_y(s.control_2xl)
        .width(Length::Fill)
        .into()
    };
    column![bar, rule::horizontal(t.shape.border_1).class(ewe::theme::Divider::Subtle)].into()
}

/// The read-only banner (`.ewe-alert--warning.safe-banner`).
fn banner(cx: &Cx) -> Element<'_, Message> {
    let s = ewe::theme::tokens().size;
    let reasons = cx.reasons().join(" ");
    let first = if reasons.is_empty() {
        "This file holds something ewe Safe can’t save back.".to_string()
    } else {
        reasons
    };
    let a = ewe::widget::inline_alert(Tone::Warning, "Read-only: saving would lose data another app added")
        .icon("shield-alert")
        .description(format!(
            "{first} You can read and copy. To change it, use the app that made it."
        ));
    container(a)
        .padding(Padding {
            top: s.space_s,
            right: s.space_s + s.space_xs,
            bottom: 0.0,
            left: s.space_s + s.space_xs,
        })
        .width(Length::Fill)
        .into()
}

/// One list row.
/// A row's content (the letter tile, the title and its second line, an
/// Expired badge) with its 32px minimum height.
fn row_content<'a>(i: &'a Item, cx: &'a Cx, selected: bool) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let letter = (i.kind == Kind::Login).then(|| format::letter(&i.title));
    let lead = kit::letter_tile(letter, kind_icon(i.kind), selected);
    let texts = column![
        ewe::widget::ellipsis(i.title.clone())
            .style(if selected { Type::BodyStrong } else { Type::Body })
            .class(TextClass::Primary),
        ewe::widget::ellipsis(desc(i, cx))
            .style(Type::Caption)
            .class(TextClass::Muted),
    ]
    .width(Length::Fill);
    let mut inner = row![lead, texts]
        .spacing(s.space_s + s.space_xs)
        .align_y(Alignment::Center);
    let old = i.kind == Kind::Card
        && i.card
            .as_ref()
            .is_some_and(|c| format::expired(&c.expiry, &cx.now()));
    if old {
        inner = inner.push(badge("Expired").tone(Tone::Warning));
    }
    // `min-height: control-lg`: a strut of that height (no width) beside it
    row![space().height(s.control_lg - 2.0 * s.space_xs), inner]
        .spacing(0)
        .align_y(Alignment::Center)
        .into()
}

/// One list row: a button, one stop of the list's focus group.
fn list_row<'a>(i: &'a Item, cx: &'a Cx, on: bool) -> Element<'a, Message> {
    let t = ewe::theme::tokens();
    let s = t.size;
    let selected = on && cx.ui.editing.is_none();
    let line = row_content(i, cx, selected);
    let b = iced_button(line)
        .padding(Padding::from([s.space_xs, s.space_s]))
        .width(Length::Fill)
        .class(BtnClass::Row { selected })
        .on_press(m(Msg::Select(i.id.clone())));
    ewe::focus::focusable(b)
        .id(row_id(&i.id))
        .on_activate(m(Msg::RowEnter(i.id.clone())))
        .ring(ewe::focus::Ring::Inside)
        .radius(t.shape.secondary)
        .into()
}

/// The list's width (`.safe-listcol`): `12 × control-sm + space-md`; at
/// 640px the pane's. (app.css' 900px rule for `10 × control-sm` comes before
/// `.safe-listcol`'s own and never wins: 0.5.3 kept 304px, so does this.)
fn list_width(cx: &Cx) -> Length {
    let s = ewe::theme::tokens().size;
    if cx.tier().narrow {
        Length::Fill
    } else {
        Length::Fixed(12.0 * s.control_sm + s.space_md)
    }
}

/// The detail column's width for the container query (440px), from the
/// window's width.
fn detail_width(cx: &Cx, window: f32) -> f32 {
    let s = ewe::theme::tokens().size;
    let tier = cx.tier();
    let rail = if tier.rail_icons {
        s.control_2xl
    } else {
        7.0 * s.control_md
    };
    let list = if tier.narrow {
        0.0
    } else {
        12.0 * s.control_sm + s.space_md + ewe::theme::tokens().shape.border_1
    };
    // the pane's inset and edges, the detail's own padding
    let pad = if tier.narrow {
        2.0 * s.space_md
    } else {
        2.0 * (s.space_lg - s.space_xs)
    };
    window - rail - s.space_s - list - 2.0 * ewe::theme::tokens().shape.border_1 - pad
}

/// The unlocked pane's items view.
pub fn view<'a>(
    st: &'a State,
    edit: &'a super::edit::State,
    ssh: &'a super::ssh::State,
    cx: &'a Cx,
) -> Element<'a, Message> {
    let f = &cx.ui.filter;
    let base = base(cx);
    let shown = shown(cx);
    let q = cx.ui.query.trim().to_string();
    let editing = cx.ui.editing.as_ref();
    let cur = current(cx);
    let narrowed = f.narrowed();
    let empty = editing.is_none() && shown.is_empty() && !(f.kind == Some(Kind::SshKey) && !f.trash && q.is_empty());
    let empty_safe = cx.items.is_empty() && !narrowed && editing.is_none() && q.is_empty();
    let empty_adds = empty_safe || (empty && q.is_empty() && !f.trash && none(f.kind).is_some());
    let ro = cx.read_only();

    let mut col = Column::new().width(Length::Fill).height(Length::Fill);
    col = col.push(header(st, cx, shown.len(), base.len(), empty_adds));
    if ro {
        col = col.push(banner(cx));
    }

    let body: Element<'a, Message> = if empty_safe {
        kit::empty_stage(
            "vault",
            "Your safe is empty",
            "Add your first login, or import your passwords from another app.",
            vec![
                button("Add a login")
                    .icon("plus")
                    .primary()
                    .on_press_maybe((!ro).then(|| m(Msg::New(Kind::Login))))
                    .into(),
                button("Import…")
                    .icon("file-down")
                    .on_press_maybe((!ro).then(|| m(Msg::Import)))
                    .into(),
            ],
            None,
        )
    } else if empty {
        let ttl = title(cx);
        if !q.is_empty() {
            let mut acts: Vec<Element<'a, Message>> = Vec::new();
            if narrowed {
                acts.push(
                    button("Search all items")
                        .icon("search")
                        .on_press(m(Msg::SearchAll))
                        .into(),
                );
            }
            acts.push(
                button("Clear the search")
                    .variant(Variant::Ghost)
                    .on_press(m(Msg::ClearQuery))
                    .into(),
            );
            kit::empty_stage(
                "search-x",
                format!("Nothing matches “{q}”"),
                if narrowed {
                    format!("Only {ttl} were searched. Check the spelling, or search every item.")
                } else {
                    "Check the spelling, or try a website or a username.".into()
                },
                acts,
                None,
            )
        } else if f.trash {
            kit::empty_stage(
                "trash-2",
                "Trash is empty",
                "Items you move to Trash stay here until you restore them.",
                vec![button("Show all items").on_press(m(Msg::ShowAll)).into()],
                None,
            )
        } else if let Some((title_s, desc_s, add)) = none(f.kind) {
            let k = f.kind.unwrap_or(Kind::Login);
            let mut acts: Vec<Element<'a, Message>> = vec![
                button(add)
                    .icon("plus")
                    .primary()
                    .on_press_maybe((!ro).then(|| m(Msg::New(k))))
                    .into(),
            ];
            if k == Kind::Login {
                acts.push(
                    button("Import…")
                        .icon("file-down")
                        .on_press_maybe((!ro).then(|| m(Msg::Import)))
                        .into(),
                );
            }
            kit::empty_stage(kind_icon(k), title_s, desc_s, acts, None)
        } else {
            kit::empty_stage(
                "inbox",
                "Nothing here now",
                "The items that were here moved or went to Trash.",
                vec![button("Show all items").on_press(m(Msg::ShowAll)).into()],
                None,
            )
        }
    } else {
        split(st, edit, ssh, cx, &shown, cur)
    };
    col = col.push(body);

    // the menus the window holds open: New's, the item's ⋯
    let open = if st.new_menu {
        let mut mm = menu();
        for (k, glyph, label) in [
            (Kind::Login, "key-round", "Login"),
            (Kind::Note, "file-text", "Note"),
            (Kind::Card, "credit-card", "Card"),
            (Kind::Address, "map-pin", "Address"),
            (Kind::SshKey, "terminal", "SSH key"),
        ] {
            mm = mm.item(menu_item(label).icon(glyph).on_press(m(Msg::New(k))));
        }
        Some((MenuAt::Widget(new_id()), mm))
    } else {
        detail::more_menu(&st.detail, cx).map(|mm| (MenuAt::Widget(detail::more_id()), mm))
    };
    let _ = Value::Null;
    menu_at(col, open)
        .placement(Placement::BelowEnd)
        .on_close(m(Msg::CloseMenu))
        .into()
}

/// The list and the item side by side (a narrow window: one at a time).
fn split<'a>(
    st: &'a State,
    edit: &'a super::edit::State,
    ssh: &'a super::ssh::State,
    cx: &'a Cx,
    shown: &[&'a Item],
    cur: Option<&'a Item>,
) -> Element<'a, Message> {
    let t = ewe::theme::tokens();
    let s = t.size;
    let tier = cx.tier();
    let f = &cx.ui.filter;
    let q = cx.ui.query.trim().to_string();
    let editing = cx.ui.editing.is_some();
    let is_detail = cx.ui.detail || editing;

    // the list: a column of buttons in one focus group, or — long — the
    // virtual list (only the rows in view are built)
    let list: Element<'a, Message> = if shown.is_empty() {
        let words = if q.is_empty() {
            format!("No {} yet.", title(cx).to_lowercase())
        } else {
            format!("Nothing matches “{q}”.")
        };
        let empty = container(md(words).class(TextClass::Secondary))
            .padding(Padding::from([s.space_md, s.space_s]))
            .center_x(Length::Fill);
        scrolled(empty.into())
    } else if shown.len() >= VIRTUAL_FROM {
        let rows: Vec<&'a Item> = shown.to_vec();
        let list = ewe::widget::virtual_list::virtual_list(rows.len(), move |n| {
            let i = rows[n];
            let on = cur.is_some_and(|c| c.id == i.id) && !editing;
            container(row_content(i, cx, on))
                .padding(Padding::from([s.space_xs, s.space_s]))
                .width(Length::Fill)
                .class(if on {
                    ewe::theme::Container::Custom(Box::new(|_| {
                        let t = ewe::theme::tokens();
                        ewe::iced::widget::container::Style {
                            background: Some(ewe::theme::bg(t.color.accent_subtle)),
                            border: ewe::iced::Border {
                                radius: t.shape.secondary.into(),
                                ..ewe::iced::Border::default()
                            },
                            ..Default::default()
                        }
                    }))
                } else {
                    ewe::theme::Container::Transparent
                })
                .into()
        })
        .row_height(s.control_xl)
        .gap(s.space_xxs)
        .selection(&st.sel)
        .on_select(|p| m(Msg::Picked(p)))
        .on_activate(|n| m(Msg::Activated(n)))
        .id("items-list")
        .height(Length::Fill);
        container(list).padding(s.space_s).height(Length::Fill).into()
    } else {
        let mut rows = Column::new().spacing(s.space_xxs).width(Length::Fill);
        for i in shown {
            let on = cur.is_some_and(|c| c.id == i.id);
            rows = rows.push(list_row(i, cx, on));
        }
        let rows = ewe::focus::group(rows)
            .axis(ewe::focus::Axis::Vertical)
            .on_move(|n| m(Msg::Moved(n)));
        let mut c = column![rows].spacing(s.space_xxs).width(Length::Fill);
        if f.trash {
            c = c.push(
                container(xs("Items stay in Trash until you restore them.").class(TextClass::Muted))
                    .padding(s.space_s),
            );
        }
        scrolled(c.into())
    };
    let listcol = container(list).width(list_width(cx)).height(Length::Fill);
    let listcol: Element<'a, Message> = if tier.narrow {
        listcol.into()
    } else {
        row![
            listcol,
            ewe::iced::widget::rule::vertical(t.shape.border_1).class(ewe::theme::Divider::Subtle)
        ]
        .height(Length::Fill)
        .into()
    };

    if tier.narrow {
        if is_detail {
            detail_column(st, edit, ssh, cx, cur)
        } else {
            listcol
        }
    } else {
        row![listcol, detail_column(st, edit, ssh, cx, cur)]
            .height(Length::Fill)
            .into()
    }
}

/// The list's own scroll area, `space-s` inside it.
fn scrolled<'a>(content: Element<'a, Message>) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    scrollable(container(content).padding(s.space_s).width(Length::Fill))
        .id(list_scroll_id())
        .direction(kit::thin_scrollbar())
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

/// The item column (`.safe-detail`): the item, its editor, or a new SSH key.
fn detail_column<'a>(
    st: &'a State,
    edit: &'a super::edit::State,
    ssh: &'a super::ssh::State,
    cx: &'a Cx,
    cur: Option<&'a Item>,
) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let tier = cx.tier();
    let f = &cx.ui.filter;
    let editing = cx.ui.editing.as_ref();
    let dw = detail_width(cx, cx.window_width.get());
    let mut dcol = Column::new().spacing(s.space_md).width(Length::Fill);
    if tier.narrow && editing.is_none() {
        dcol = dcol.push(
            button("All items")
                .icon("arrow-left")
                .variant(Variant::Ghost)
                .size(ControlSize::Sm)
                .on_press(m(Msg::Back)),
        );
    }
    let inner: Element<'a, Message> = match editing {
        Some(e) if e.new && e.kind == Kind::SshKey => {
            super::ssh::key_new(ssh, cx, e.way.as_deref().unwrap_or("new"))
        }
        Some(_) => super::edit::view(edit, cx),
        None => match cur {
            Some(i) => detail::view(&st.detail, cx, i, f.trash, dw),
            None if f.kind == Some(Kind::SshKey) && !f.trash => super::ssh::key_new(ssh, cx, "new"),
            None => kit::nothing(),
        },
    };
    dcol = dcol.push(inner);
    let pad = if tier.narrow {
        Padding::from([s.space_md + s.space_xs, s.space_md])
    } else {
        Padding::from([s.space_md + s.space_xs, s.space_lg - s.space_xs])
    };
    scrollable(container(dcol).padding(pad).width(Length::Fill))
        .id(detail_scroll_id())
        .direction(kit::thin_scrollbar())
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

pub fn scene(_st: &mut State, _cx: &mut Cx, _scene: &str) -> Task<Message> {
    Task::none()
}

pub fn demo(_d: &Demo, _verb: &str, _args: &Value) -> Option<Value> {
    None
}

pub fn demo_scene(_d: &mut Demo, _scene: &str) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(title: &str, user: &str) -> Item {
        Item {
            id: title.to_lowercase(),
            title: title.into(),
            username: user.into(),
            ..Item::default()
        }
    }

    #[test]
    fn the_search_scores_as_main_svelte() {
        let i = item("GitHub", "sam");
        assert_eq!(score(&i, "git"), 0);
        assert_eq!(score(&i, "hub"), 1);
        assert_eq!(score(&i, "sam"), 2);
        assert_eq!(score(&i, "zzz"), 9);
    }

    #[test]
    fn a_rows_second_line() {
        let cx = Cx::new(crate::back::Api::stand_in(std::sync::Arc::new(Demo::new(true))), true);
        let mut i = item("Discord", "sam");
        assert_eq!(desc(&i, &cx), "sam");
        i.username.clear();
        i.urls = vec!["https://www.discord.com/login".into()];
        assert_eq!(desc(&i, &cx), "discord.com");
        i.passkey = Some(Default::default());
        assert_eq!(desc(&i, &cx), "discord.com · passkey");
    }
}
