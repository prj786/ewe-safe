//! The rail (Sidenav.svelte, the Side navigation card) of the window's
//! frame: what the list shows — every item, logins, notes, cards,
//! addresses, a tag, a folder — the SSH page, then Trash, Settings and the
//! sync state in ewe Sync's words at the foot. Counts come from the item
//! summaries. `Mode::Full` (unlocked), `Locked` (the sections are there but
//! closed, so unlocking changes nothing around the pane), `Bare` (setup,
//! loading, the service down: only the name). At 900px or less it keeps
//! only its icons. Up and Down move between the sections.

use std::collections::BTreeMap;

use ewe::focus::{Axis, Ring, focusable};
use ewe::iced::widget::{Column, button as iced_button, column, container, row, scrollable, space};
use ewe::iced::{Background, Border, Pixels};
use ewe::prelude::*;
use ewe::theme::{Button as BtnClass, Container, Text as TextClass};
use ewe::widget::{ellipsis, tooltip};

use crate::app::Message;
use crate::back::Kind;
use crate::cx::{Cx, Filter, View};
use crate::format;
use crate::parts::kit::{self, xs};

/// How much of the rail is there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Full,
    Locked,
    Bare,
}

/// A count beside an item: a number, or none (`""`).
type Count = Option<usize>;

/// The tags, most used first (then by name), at most eight.
pub fn tags(cx: &Cx) -> Vec<(String, usize)> {
    let mut m: BTreeMap<String, usize> = BTreeMap::new();
    for i in &cx.items {
        for t in &i.tags {
            *m.entry(t.clone()).or_default() += 1;
        }
    }
    let mut v: Vec<(String, usize)> = m.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    v.truncate(8);
    v
}

/// The folders as a tree: every folder and its parents, each counting the
/// items in it and below it, by path. (path, count, depth, label)
pub fn folders(cx: &Cx) -> Vec<(String, usize, usize, String)> {
    let mut m: BTreeMap<String, usize> = BTreeMap::new();
    for i in &cx.items {
        if i.folder.is_empty() {
            continue;
        }
        let parts: Vec<&str> = i.folder.split('/').collect();
        for n in 1..=parts.len() {
            *m.entry(parts[..n].join("/")).or_default() += 1;
        }
    }
    m.into_iter()
        .map(|(path, n)| {
            let depth = path.split('/').count() - 1;
            let label = path.rsplit('/').next().unwrap_or("").to_string();
            (path, n, depth, label)
        })
        .collect()
}

fn count_of(cx: &Cx, kind: Option<Kind>) -> usize {
    cx.items
        .iter()
        .filter(|i| kind.is_none_or(|k| i.kind == k))
        .count()
}

/// One section of the rail (Sidenav.svelte's `nav` snippet).
#[allow(clippy::too_many_arguments)]
fn item<'a>(
    glyph: &'a str,
    label: String,
    n: Count,
    on: Message,
    selected: bool,
    open: bool,
    depth: usize,
    icons: bool,
) -> Element<'a, Message> {
    let t = ewe::theme::tokens();
    let s = t.size;
    let class = match (open, selected) {
        (false, _) => TextClass::Disabled,
        (true, true) => TextClass::Accent,
        (true, false) => TextClass::Inherit,
    };
    let content: Element<'a, Message> = if icons {
        container(icon(glyph).class(class))
            .center(Length::Fill)
            .into()
    } else {
        let mut label_el = ellipsis(label.clone())
            .style(if selected && open {
                Type::BodyStrong
            } else {
                Type::Body
            })
            .width(Length::Fill);
        if !open {
            label_el = label_el.class(TextClass::Disabled);
        }
        let mut r = row![icon(glyph).class(class), label_el]
            .spacing(s.space_s)
            .align_y(Alignment::Center);
        if let (true, Some(n)) = (open, n) {
            r = r.push(
                ewe::iced::widget::text(n.to_string())
                    .size(s.font_xs)
                    .line_height(Pixels(s.line_xs))
                    .font(ewe::font::MONO)
                    .class(TextClass::Muted),
            );
        }
        container(r).center_y(Length::Fill).into()
    };
    let left = if icons {
        0.0
    } else {
        s.space_s + depth as f32 * s.space_md
    };
    let right = if icons { 0.0 } else { s.space_s };
    let b = iced_button(content)
        .padding(Padding {
            top: 0.0,
            right,
            bottom: 0.0,
            left,
        })
        .height(s.control_md)
        .width(Length::Fill)
        .class(BtnClass::Nav {
            selected: selected && open,
        })
        .on_press_maybe(open.then(|| on.clone()));
    let b = focusable(b)
        .on_activate_maybe(open.then_some(on))
        .ring(Ring::Inside)
        .radius(t.shape.secondary);
    if icons {
        tooltip(b, label).into()
    } else {
        b.into()
    }
}

fn heading<'a>(words: &'static str) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    container(styled(Type::Overline, words).class(TextClass::Muted))
        .padding(Padding::from([s.space_xs, s.space_s]))
        .into()
}

/// The sync state's dot (`.safe-state__dot`): `space-xs` round, in its tone.
fn dot<'a>(tone: &'static str) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    container(space().width(s.space_xs).height(s.space_xs))
        .class(Container::Custom(Box::new(move |_| {
            let t = ewe::theme::tokens();
            let c = t.color;
            let color = match tone {
                "success" => c.success,
                "info" => c.info,
                "warning" => c.warning,
                "danger" => c.danger,
                _ => c.text_muted,
            };
            ewe::iced::widget::container::Style {
                background: Some(Background::Color(ewe::theme::color(color))),
                border: Border {
                    radius: (s.space_xs / 2.0).into(),
                    ..Border::default()
                },
                ..Default::default()
            }
        })))
        .into()
}

/// `.safe-state`: the rail's last lines (the lock, the sync state).
fn state<'a>(lead: Element<'a, Message>, words: String, icons: bool) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let gap = s.space_xs + s.space_xxs;
    let mut r = row![lead].spacing(gap).align_y(Alignment::Center);
    if !icons {
        r = r.push(
            ellipsis(words.clone())
                .style(Type::Caption)
                .class(TextClass::Muted),
        );
    }
    let side = if icons { 0.0 } else { s.space_s };
    let c = container(r).padding(Padding {
        top: gap,
        right: side,
        bottom: 0.0,
        left: side,
    });
    let c: Element<'a, Message> = if icons {
        c.center_x(Length::Fill).into()
    } else {
        c.width(Length::Fill).into()
    };
    if icons { tooltip(c, words).into() } else { c }
}

/// The rail in a window `height` tall.
pub fn view(cx: &Cx, mode: Mode, icons: bool, height: f32) -> Element<'_, Message> {
    let t = ewe::theme::tokens();
    let s = t.size;
    let open = mode == Mode::Full;
    let ui = &cx.ui;

    // the brand: Safe's tile and its name
    let brand: Element<'_, Message> = if icons {
        container(kit::tile("vault", s.icon_xl))
            .center_x(Length::Fill)
            .center_y(s.control_lg)
            .into()
    } else {
        container(
            row![
                kit::tile("vault", s.icon_xl),
                kit::ty(Type::H4, "ewe Safe")
                    .class(TextClass::Primary)
                    .wrapping(ewe::iced::widget::text::Wrapping::None)
            ]
            .spacing(s.space_s)
            .align_y(Alignment::Center),
        )
        .padding(Padding::from([0.0, s.space_s]))
        .center_y(s.control_lg)
        .into()
    };

    let mut col = Column::new().spacing(s.space_md);
    col = col.push(brand);

    let mut nav = Column::new().spacing(s.space_md);
    // the rail's height with nothing stretched, to know whether it scrolls
    let item_h = s.control_md;
    let group_h = |n: usize, headed: bool| {
        let n = n as f32;
        let head = if headed && !icons {
            s.line_xs + 2.0 * s.space_xs + s.space_xxs
        } else {
            0.0
        };
        head + n * item_h + (n - 1.0).max(0.0) * s.space_xxs
    };
    let mut natural = 2.0 * (s.space_s + s.space_xs) + s.control_lg;
    if mode != Mode::Bare {
        let pick = |glyph: &'static str, label: &str, kind: Option<Kind>| {
            let f = match kind {
                Some(k) => Filter::kind(k),
                None => Filter::default(),
            };
            let sel = ui.is_filter(&f);
            item(
                glyph,
                label.to_string(),
                Some(count_of(cx, kind)),
                Message::Pick(f),
                sel,
                open,
                0,
                icons,
            )
        };
        let ssh_here = ui.view == View::Ssh || ui.is_filter(&Filter::kind(Kind::SshKey));
        let first = column![
            pick("layout-grid", "All items", None),
            pick("key-round", "Logins", Some(Kind::Login)),
            pick("file-text", "Notes", Some(Kind::Note)),
            item(
                "terminal",
                "SSH".into(),
                Some(count_of(cx, Some(Kind::SshKey))),
                Message::Go(View::Ssh),
                ssh_here,
                open,
                0,
                icons,
            ),
            pick("credit-card", "Cards", Some(Kind::Card)),
            pick("map-pin", "Addresses", Some(Kind::Address)),
        ]
        .spacing(s.space_xxs);
        nav = nav.push(first);
        natural += group_h(6, false);

        let tags = tags(cx);
        if open && !tags.is_empty() {
            natural += s.space_md + group_h(tags.len(), true);
            let mut g = Column::new().spacing(s.space_xxs);
            if !icons {
                g = g.push(heading("Tags"));
            }
            for (tag, n) in tags {
                let f = Filter {
                    tag: tag.clone(),
                    ..Filter::default()
                };
                let sel = ui.is_filter(&f);
                g = g.push(item(
                    "tag",
                    tag,
                    Some(n),
                    Message::Pick(f),
                    sel,
                    open,
                    0,
                    icons,
                ));
            }
            nav = nav.push(g);
        }
        let folders = folders(cx);
        if open && !folders.is_empty() {
            natural += s.space_md + group_h(folders.len(), true);
            let mut g = Column::new().spacing(s.space_xxs);
            if !icons {
                g = g.push(heading("Folders"));
            }
            for (path, n, depth, label) in folders {
                let f = Filter {
                    folder: path,
                    ..Filter::default()
                };
                let sel = ui.is_filter(&f);
                g = g.push(item(
                    "folder",
                    label,
                    Some(n),
                    Message::Pick(f),
                    sel,
                    open,
                    depth,
                    icons,
                ));
            }
            nav = nav.push(g);
        }
    }

    // the foot (`margin-top: auto`)
    let mut foot = Column::new().spacing(s.space_xxs);
    let mut foot_h: f32 = 0.0;
    if mode != Mode::Bare {
        foot_h += 2.0 * item_h + s.space_xxs;
        let trash_n = cx.deleted.len();
        let sel = ui.is_filter(&Filter::trash());
        foot = foot.push(item(
            "trash-2",
            "Trash".into(),
            (trash_n > 0).then_some(trash_n),
            Message::Pick(Filter::trash()),
            sel,
            open,
            0,
            icons,
        ));
        let settings_here = ui.view == View::Settings || ui.view == View::Import;
        foot = foot.push(item(
            "settings",
            "Settings".into(),
            None,
            Message::Go(View::Settings),
            settings_here,
            open,
            0,
            icons,
        ));
    }
    let state_h = s.space_xs + s.space_xxs + s.line_xs;
    if mode == Mode::Locked {
        foot_h += s.space_xxs + state_h;
        foot = foot.push(state(
            icon("lock").px(s.icon_xs).class(TextClass::Muted).into(),
            "Locked".into(),
            icons,
        ));
    } else if open && let Some((st, words)) = format::sync_line(cx.sync(), &cx.now()) {
        foot_h += s.space_xxs + state_h;
        foot = foot.push(state(dot(st.tone), words, icons));
    }
    let version = cx.version();
    if !version.is_empty() && !icons {
        foot_h += s.space_xxs + s.space_xs + s.line_xs;
        foot = foot.push(
            container(
                xs(format!("ewe Safe {version}"))
                    .font(ewe::font::MONO)
                    .class(TextClass::Muted),
            )
            .padding(Padding {
                top: s.space_xs,
                right: s.space_s,
                bottom: 0.0,
                left: s.space_s,
            }),
        );
    }

    // brand → sections → foot
    natural += s.space_md + if mode != Mode::Bare { s.space_md } else { 0.0 } + foot_h;
    let scrolls = natural > height;

    // one roving focus group for every section: Up and Down walk them all
    let mut all = Column::new().spacing(s.space_md);
    if mode != Mode::Bare {
        all = all.push(nav);
    }
    all = all.push(if scrolls {
        Element::from(foot)
    } else {
        container(foot)
            .height(Length::Fill)
            .align_bottom(Length::Fill)
            .into()
    });
    if !scrolls {
        all = all.height(Length::Fill);
    }
    col = col.push(ewe::focus::group(all).axis(Axis::Vertical));

    let width = if icons {
        s.control_2xl
    } else {
        7.0 * s.control_md
    };
    let pad = Padding::from([
        s.space_s + s.space_xs,
        if icons { s.space_xs } else { s.space_s },
    ]);
    if scrolls {
        // taller than the window: the rail scrolls, its scrollbar hidden
        scrollable(container(col).width(width).padding(pad))
            .direction(scrollable::Direction::Vertical(
                scrollable::Scrollbar::hidden(),
            ))
            .width(width)
            .height(Length::Fill)
            .into()
    } else {
        container(col.height(Length::Fill))
            .width(width)
            .height(Length::Fill)
            .padding(pad)
            .into()
    }
}
