//! The looks the SSH page and its sheets share (app.css' `.safe-page`,
//! `.safe-section`, `.safe-row--top`, `.safe-sheet`, `.safe-points`,
//! `.safe-result`, `.safe-pubkey`, `.safe-note`, and components.css'
//! `.ewe-choice`, `.ewe-alert` with a list), from tokens only. 0.5.3's sheets
//! are centred cards over a scrim (Sheet.svelte), not libewe's side sheet:
//! [`sheet`] draws one, with Esc closing it ([`on_escape`]) and Tab kept
//! inside (`focus::scope`).

use ewe::iced::advanced::layout::{self, Layout};
use ewe::iced::advanced::widget::{Operation, Tree, Widget, tree};
use ewe::iced::advanced::{Clipboard, Shell, mouse, overlay, renderer};
use ewe::iced::font::Weight;
use ewe::iced::keyboard::{self, Key, key::Named};
use ewe::iced::widget::{Column, button as iced_button, column, container, row, rule, scrollable, space, text};
use ewe::iced::{Background, Border, Event, Pixels, Rectangle, Size, Vector};
use ewe::prelude::*;
use ewe::theme::{Button as BtnClass, Container, Text as TextClass};
use ewe::widget::{button, icon_button};

use crate::app::Message;
use crate::parts::kit::{self, md, sans, sm, xs};

type Renderer = ewe::Renderer;

// ── text ────────────────────────────────────────────────────────────────

/// A muted `caption` line that wraps.
pub fn caption<'a>(words: impl Into<String>) -> Element<'a, Message> {
    xs(words)
        .class(TextClass::Muted)
        .width(Length::Fill)
        .into()
}

/// `body` in `text-secondary`, wrapping (`.body.safe-secondary`).
pub fn secondary<'a>(words: impl Into<String>) -> Element<'a, Message> {
    md(words)
        .class(TextClass::Secondary)
        .width(Length::Fill)
        .into()
}

/// `.label` (12/16, medium).
pub fn label<'a>(words: impl Into<String>) -> Element<'a, Message> {
    sm(words)
        .font(sans(Weight::Medium))
        .class(TextClass::Primary)
        .into()
}

/// A field's error line (`.ewe-field__helper--error`): circle-x and the words.
pub fn error_line<'a>(words: impl Into<String>) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    row![
        icon("circle-x")
            .px(s.line_xs)
            .class(TextClass::Tone(Tone::Danger)),
        xs(words)
            .class(TextClass::Tone(Tone::Danger))
            .width(Length::Fill)
    ]
    .spacing(s.space_xs)
    .align_y(Alignment::Start)
    .into()
}

/// An alert's line (`.ewe-alert__desc`: `body` in `text-primary`).
pub fn alert_desc<'a>(words: impl Into<String>) -> Element<'a, Message> {
    md(words)
        .class(TextClass::Primary)
        .width(Length::Fill)
        .into()
}

/// A field's helper line (`.ewe-field__helper`).
pub fn helper<'a>(words: impl Into<String>) -> Element<'a, Message> {
    caption(words)
}

/// `.safe-result`: a glyph and a line in a tone (`s` size), or muted with a
/// spinner (`None`).
pub fn result<'a>(tone: Option<Tone>, glyph: &'a str, words: impl Into<String>) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let class = match tone {
        Some(t) => TextClass::Tone(t),
        None => TextClass::Muted,
    };
    let lead: Element<'a, Message> = if tone.is_none() {
        ewe::widget::spinner()
            .size(IconSize::Sm)
            .tone(ewe::widget::SpinnerTone::Neutral)
            .into()
    } else {
        container(icon(glyph).px(s.icon_sm).class(class))
            .padding(Padding {
                top: s.space_xxs,
                ..Padding::ZERO
            })
            .into()
    };
    row![lead, sm(words).class(class).width(Length::Fill)]
        .spacing(s.space_xs)
        .align_y(if tone.is_none() {
            Alignment::Center
        } else {
            Alignment::Start
        })
        .into()
}

/// `.safe-note.caption`: a small glyph in `success` and a muted line.
pub fn note<'a>(glyph: &'a str, words: impl Into<Element<'a, Message>>) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    row![
        icon(glyph)
            .px(s.icon_sm)
            .class(TextClass::Tone(Tone::Success)),
        container(words.into()).width(Length::Fill)
    ]
    .spacing(s.space_xs)
    .align_y(Alignment::Start)
    .into()
}

/// `.safe-gate`: a glyph (`success`) and a secondary line, centred.
pub fn gate_line<'a>(glyph: &'a str, tone: Option<Tone>, words: impl Into<String>) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    row![
        icon(glyph).px(s.icon_md).class(match tone {
            Some(t) => TextClass::Tone(t),
            None => TextClass::Secondary,
        }),
        md(words).class(TextClass::Secondary).width(Length::Fill)
    ]
    .spacing(s.space_s)
    .align_y(Alignment::Center)
    .into()
}

/// `.safe-points`: lines with a glyph in `accent-text`, `space-s + xs`
/// apart (`tight`: the alert's plain lines, `space-xs` apart, no glyph).
pub fn points<'a>(lines: Vec<(Option<&'a str>, String)>, tight: bool, class: TextClass) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let gap = if tight { s.space_xs } else { s.space_s + s.space_xs };
    let mut col = Column::new().spacing(gap).width(Length::Fill);
    for (glyph, words) in lines {
        let line = md(words).class(class).width(Length::Fill);
        col = col.push(match glyph {
            Some(g) => row![
                container(icon(g).px(s.icon_md).class(TextClass::Accent)).padding(Padding {
                    top: s.space_xxs / 2.0,
                    ..Padding::ZERO
                }),
                line
            ]
            .spacing(s.space_s + s.space_xs)
            .align_y(Alignment::Start)
            .into(),
            None => Element::from(line),
        });
    }
    col.into()
}

// ── the page ────────────────────────────────────────────────────────────

/// `.ewe-headerbar--page.safe-pagehead`: the page title (22/28), its line,
/// the action at the bottom right; a line under it once the page scrolled.
pub fn page_head<'a>(
    title: &'a str,
    sub: &'a str,
    action: Element<'a, Message>,
    scrolled: bool,
    narrow: bool,
) -> Element<'a, Message> {
    let t = ewe::theme::tokens();
    let s = t.size;
    let titles = column![
        kit::ty(Type::H2, title).class(TextClass::Primary),
        md(sub).class(TextClass::Secondary)
    ]
    .width(Length::Fill);
    let line: Element<'a, Message> = if narrow {
        // ≤ 640px: the actions take a line of their own, at the end
        column![
            titles,
            row![space().width(Length::Fill), action].align_y(Alignment::Center)
        ]
        .spacing(s.space_s)
        .into()
    } else {
        row![titles, action]
            .spacing(s.space_s)
            .align_y(Alignment::End)
            .into()
    };
    let side = s.space_lg - s.space_s;
    let head = container(line).padding(Padding {
        top: s.space_md,
        right: side,
        bottom: s.space_s + s.space_xs,
        left: side,
    });
    let edge: Element<'a, Message> = if scrolled {
        rule::horizontal(t.shape.border_1).into()
    } else {
        space().height(t.shape.border_1).into()
    };
    column![head, edge].width(Length::Fill).into()
}

/// `.ewe-section.safe-section`: the overline title and its line on the
/// left, the actions at the bottom right (≤ 640px they take the next line,
/// at the end); `space-md` above unless it is the first.
pub fn section<'a>(
    title: &'a str,
    desc: &'a str,
    actions: Vec<Element<'a, Message>>,
    first: bool,
    narrow: bool,
) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    // `.overline` in 0.5.3's own case: 11/14 semibold, `text-muted`
    let mut texts = column![xs(title).font(sans(Weight::Semibold)).class(TextClass::Muted)]
        .spacing(s.space_xxs)
        .width(Length::Fill);
    if !desc.is_empty() {
        texts = texts.push(md(desc).class(TextClass::Secondary));
    }
    let line: Element<'a, Message> = if actions.is_empty() {
        texts.into()
    } else if narrow {
        column![
            texts,
            row![
                space().width(Length::Fill),
                row(actions).spacing(s.space_s).align_y(Alignment::Center)
            ]
        ]
        .spacing(s.space_s)
        .into()
    } else {
        row![texts, row(actions).spacing(s.space_s).align_y(Alignment::Center)]
            .spacing(s.space_s)
            .align_y(Alignment::End)
            .into()
    };
    container(line)
        .padding(Padding {
            top: if first { 0.0 } else { s.space_md },
            ..Padding::ZERO
        })
        .width(Length::Fill)
        .into()
}

/// `.ewe-list`: rows in a well (`surface-raised`, `border-subtle`, `rounded`,
/// `space-xs` padding), an inset divider between them.
pub fn well<'a>(rows: Vec<Element<'a, Message>>) -> Element<'a, Message> {
    ewe::widget::list_in(ewe::widget::Well::OnWindow, true, rows)
}

/// `.ewe-row__lead--tile`: a 32px tile with a glyph (`tone`: `.safe-tone--*`).
pub fn tile<'a>(glyph: &'a str, tone: Option<Tone>) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    container(icon(glyph).class(match tone {
        Some(t) => TextClass::Tone(t),
        None => TextClass::Primary,
    }))
    .center(s.control_lg)
    .class(Container::Tile { accent: false })
    .into()
}

/// A row (`.ewe-row`): the tile, the text, the trail; `top`: `.safe-row--top`
/// (aligned to the top, `space-s` above and below). ≤ 640px a top row's
/// trail goes under its text, at the end.
pub fn row_of<'a>(
    lead: Element<'a, Message>,
    text_col: Element<'a, Message>,
    trail: Vec<Element<'a, Message>>,
    top: bool,
    narrow: bool,
) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let gap = s.space_s + s.space_xs;
    let trail = row(trail).spacing(s.space_s).align_y(Alignment::Center);
    let pad_y = if top { s.space_s } else { s.space_xs };
    let line: Element<'a, Message> = if top && narrow {
        column![
            row![lead, container(text_col).width(Length::Fill)]
                .spacing(gap)
                .align_y(Alignment::Start),
            row![space().width(Length::Fill), trail]
        ]
        .spacing(s.space_s)
        .into()
    } else {
        // iced has no min-height: a strut beside the row (spacing 0)
        let inner = row![lead, container(text_col).width(Length::Fill), trail]
            .spacing(gap)
            .align_y(if top { Alignment::Start } else { Alignment::Center });
        row![space().height(s.control_lg), inner]
            .spacing(0)
            .align_y(Alignment::Center)
            .into()
    };
    container(line)
        .padding(Padding::from([pad_y, s.space_s]))
        .width(Length::Fill)
        .into()
}

/// A row's title (`.ewe-row__title`, wrapping on a page) and lines.
pub fn row_title<'a>(words: impl Into<String>, mono: bool) -> ewe::iced::widget::Text<'a, Theme> {
    let t = md(words).class(TextClass::Primary);
    if mono { t.font(ewe::font::MONO) } else { t }
}

/// `.ewe-row__desc` (11/14 muted, wrapping on a page).
pub fn row_desc<'a>(words: impl Into<String>) -> ewe::iced::widget::Text<'a, Theme> {
    xs(words).class(TextClass::Muted)
}

/// `.ewe-empty--compact` in a well: the disc, the title, the line, an action.
pub fn empty<'a>(
    glyph: &'a str,
    title: &'a str,
    desc: &'a str,
    action: Option<Element<'a, Message>>,
) -> Element<'a, Message> {
    let mut e = ewe::widget::empty_state(glyph, title).description(desc).compact();
    if let Some(a) = action {
        e = e.action(a);
    }
    container(e).center_x(Length::Fill).into()
}

// ── alerts ──────────────────────────────────────────────────────────────

/// `.ewe-alert--<tone>` with any parts under the title (a list of points,
/// actions): the tone's wash, the glyph and the title in the tone colour.
pub fn alert<'a>(
    tone: Tone,
    glyph: &'a str,
    title: impl Into<String>,
    parts: Vec<Element<'a, Message>>,
    actions: Vec<Element<'a, Message>>,
) -> Element<'a, Message> {
    let t = ewe::theme::tokens();
    let s = t.size;
    let mut body = Column::new().spacing(s.space_xxs).width(Length::Fill);
    body = body.push(
        md(title)
            .font(sans(Weight::Medium))
            .class(TextClass::Tone(tone))
            .width(Length::Fill),
    );
    for p in parts {
        body = body.push(p);
    }
    if !actions.is_empty() {
        body = body.push(
            container(
                ewe::iced::widget::Row::with_children(actions)
                    .spacing(s.space_s)
                    .align_y(Alignment::Center)
                    .wrap(),
            )
            .padding(Padding {
                top: s.space_xs,
                ..Padding::ZERO
            }),
        );
    }
    let glyph = container(icon(glyph).px(s.icon_md).class(TextClass::Tone(tone))).padding(Padding {
        top: t.shape.border_1,
        ..Padding::ZERO
    });
    container(row![glyph, body].spacing(s.space_s).align_y(Alignment::Start))
        .padding(Padding::from([s.space_s, s.space_s + s.space_xs]))
        .width(Length::Fill)
        .class(Container::Alert(tone))
        .into()
}

// ── controls ────────────────────────────────────────────────────────────

/// `.ewe-choice`: a card with a radio, a title and a line; selected: the
/// accent wash and edge. `small`: `.safe-choice--sm` (13/12 type, tighter).
pub fn choice<'a>(
    selected: bool,
    title: &'a str,
    desc: String,
    on: Option<Message>,
    small: bool,
) -> Element<'a, Message> {
    let t = ewe::theme::tokens();
    let s = t.size;
    let disabled = on.is_none();
    let (tsize, tline, dsize, dline) = if small {
        (s.font_md, s.line_md, s.font_s, s.line_s)
    } else {
        (s.font_lg, s.line_lg, s.font_md, s.line_md)
    };
    let title_class = if disabled { TextClass::Disabled } else { TextClass::Primary };
    let texts = column![
        kit::txt(title, tsize, tline)
            .font(sans(Weight::Medium))
            .class(title_class),
        kit::txt(desc, dsize, dline).class(if disabled {
            TextClass::Disabled
        } else {
            TextClass::Secondary
        })
    ]
    .spacing(s.space_xxs)
    .width(Length::Fill);
    let line = row![radio_mark(selected, disabled), texts]
        .spacing(s.space_s + s.space_xs)
        .align_y(Alignment::Center);
    // border-box: the 1px edge inside the CSS padding
    let b = t.shape.border_1;
    let pad = if small {
        Padding::from([s.space_s + b, s.space_s + s.space_xs + b])
    } else {
        Padding::from([s.space_s + s.space_xs + b, s.space_md + b])
    };
    let card = iced_button(line)
        .padding(pad)
        .width(Length::Fill)
        .on_press_maybe(on.clone())
        .class(BtnClass::Custom(Box::new(move |_theme, status| {
            let t = ewe::theme::tokens();
            let c = t.color;
            let hover = matches!(
                status,
                ewe::iced::widget::button::Status::Hovered | ewe::iced::widget::button::Status::Pressed
            );
            let (bg, edge, width) = if selected {
                (c.accent_subtle, c.accent_text, t.shape.border_1 * 2.0)
            } else if hover && !disabled {
                (c.surface_hover, c.border_subtle, t.shape.border_1)
            } else {
                (c.surface_raised, c.border_subtle, t.shape.border_1)
            };
            ewe::iced::widget::button::Style {
                background: Some(Background::Color(ewe::theme::color(bg))),
                text_color: ewe::theme::color(c.text_primary),
                border: Border {
                    color: ewe::theme::color(edge),
                    width,
                    radius: t.shape.rounded.into(),
                },
                ..Default::default()
            }
        })));
    ewe::focus::focusable(card)
        .on_activate_maybe(on)
        .ring(ewe::focus::Ring::Outside)
        .radius(t.shape.rounded)
        .into()
}

/// A radio's circle (`.ewe-check--radio`): `surface-sunken` with a strong
/// edge, or `accent` with the `on-accent` dot.
pub fn radio_mark<'a>(on: bool, disabled: bool) -> Element<'a, Message> {
    let t = ewe::theme::tokens();
    let s = t.size;
    let edge = s.icon_md;
    let dot = s.space_xs + s.space_xxs;
    let inner: Element<'a, Message> = if on {
        container(space().width(dot).height(dot))
            .class(Container::Custom(Box::new(move |_| {
                let t = ewe::theme::tokens();
                ewe::iced::widget::container::Style {
                    background: Some(Background::Color(ewe::theme::color(t.color.on_accent))),
                    border: Border {
                        radius: (dot / 2.0).into(),
                        ..Border::default()
                    },
                    ..Default::default()
                }
            })))
            .into()
    } else {
        space().width(dot).height(dot).into()
    };
    container(inner)
        .center(edge)
        .class(Container::Custom(Box::new(move |_| {
            let t = ewe::theme::tokens();
            let c = t.color;
            let (bg, line) = if disabled {
                (c.surface_raised, c.border_subtle)
            } else if on {
                (c.accent, c.accent)
            } else {
                (c.surface_sunken, c.border_strong)
            };
            ewe::iced::widget::container::Style {
                background: Some(Background::Color(ewe::theme::color(bg))),
                border: Border {
                    color: ewe::theme::color(line),
                    width: t.shape.border_1,
                    radius: (edge / 2.0).into(),
                },
                ..Default::default()
            }
        })))
        .into()
}

/// `.safe-pubkey`: the public key in a sunken box (mono 12/16, at most
/// three lines, broken anywhere) with a button beside it.
pub fn pubkey<'a>(words: String, action: Element<'a, Message>) -> Element<'a, Message> {
    let t = ewe::theme::tokens();
    let s = t.size;
    let key = scrollable(
        kit::ty(Type::Mono, words)
            .class(TextClass::Primary)
            .wrapping(ewe::iced::widget::text::Wrapping::Glyph)
            .width(Length::Fill),
    )
    .direction(kit::thin_scrollbar())
    .height(Length::Shrink)
    .width(Length::Fill);
    let key = container(key).max_height(3.0 * s.line_s).width(Length::Fill);
    container(
        row![key, action]
            .spacing(s.space_s)
            .align_y(Alignment::Start),
    )
    .padding(s.space_s + s.space_xs)
    .width(Length::Fill)
    .class(Container::Custom(Box::new(|_| {
        let t = ewe::theme::tokens();
        ewe::iced::widget::container::Style {
            background: Some(Background::Color(ewe::theme::color(t.color.surface_sunken))),
            text_color: Some(ewe::theme::color(t.color.text_primary)),
            border: Border {
                color: ewe::theme::color(t.color.border_subtle),
                width: t.shape.border_1,
                radius: t.shape.primary.into(),
            },
            ..Default::default()
        }
    })))
    .into()
}

/// `.safe-detailtext`: what ssh said, mono 11/14 on `surface-sunken`.
pub fn detail_text<'a>(words: String) -> Element<'a, Message> {
    let t = ewe::theme::tokens();
    let s = t.size;
    container(
        text(words)
            .size(s.font_xs)
            .line_height(Pixels(s.line_xs))
            .font(ewe::font::MONO)
            .class(TextClass::Secondary)
            .width(Length::Fill),
    )
    .padding(s.space_s)
    .width(Length::Fill)
    .class(Container::Custom(Box::new(|_| {
        let t = ewe::theme::tokens();
        ewe::iced::widget::container::Style {
            background: Some(Background::Color(ewe::theme::color(t.color.surface_sunken))),
            border: Border {
                radius: t.shape.primary.into(),
                ..Border::default()
            },
            ..Default::default()
        }
    })))
    .into()
}

/// `ol.safe-steps`: numbered lines in `text-secondary`, the numbers in mono
/// `text-muted`.
pub fn numbered<'a>(lines: &[String]) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let mut col = Column::new().spacing(s.space_xs).width(Length::Fill);
    for (n, l) in lines.iter().enumerate() {
        col = col.push(
            row![
                container(
                    text(format!("{}.", n + 1))
                        .size(s.font_xs)
                        .line_height(Pixels(s.line_md))
                        .font(ewe::font::MONO)
                        .class(TextClass::Muted)
                )
                .width(s.space_md),
                md(l.clone()).class(TextClass::Secondary).width(Length::Fill)
            ]
            .spacing(s.space_xxs)
            .align_y(Alignment::Start),
        );
    }
    container(col)
        .padding(Padding {
            left: s.space_xs,
            ..Padding::ZERO
        })
        .into()
}

/// `.safe-dot`: the online dot (`success`, or muted).
pub fn dot<'a>(on: bool) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let d = s.space_s;
    container(space().width(d).height(d))
        .class(Container::Custom(Box::new(move |_| {
            let t = ewe::theme::tokens();
            ewe::iced::widget::container::Style {
                background: Some(Background::Color(ewe::theme::color(if on {
                    t.color.success
                } else {
                    t.color.text_muted
                }))),
                border: Border {
                    radius: (d / 2.0).into(),
                    ..Border::default()
                },
                ..Default::default()
            }
        })))
        .into()
}

// ── the sheet (Sheet.svelte) ────────────────────────────────────────────

/// A centred sheet over a scrim (0.5.3's Sheet: `panel-lg` wide, at most the
/// window less `space-md` a side): a 48px head (the glyph on the accent wash,
/// the title, ×), a scrolling body (`space-md` padding and gaps), a foot of
/// buttons at the end. Esc and × send `close`; nothing under it takes a
/// click; Tab stays inside.
pub fn sheet<'a>(
    glyph: &'a str,
    title: String,
    body: Vec<Element<'a, Message>>,
    foot: Vec<Element<'a, Message>>,
    close: Message,
) -> Element<'a, Message> {
    let t = ewe::theme::tokens();
    let s = t.size;
    let badge = container(icon(glyph).px(s.icon_sm).class(TextClass::Accent))
        .center(s.control_md)
        .class(Container::Custom(Box::new(|_| {
            let t = ewe::theme::tokens();
            ewe::iced::widget::container::Style {
                background: Some(Background::Color(ewe::theme::color(t.color.accent_subtle))),
                border: Border {
                    radius: t.shape.primary.into(),
                    ..Border::default()
                },
                ..Default::default()
            }
        })));
    let head = container(
        row![
            badge,
            kit::txt(title, s.font_lg, s.line_lg)
                .font(sans(Weight::Semibold))
                .class(TextClass::Primary)
                .width(Length::Fill),
            icon_button("x", "Close")
                .variant(ewe::theme::IconVariant::Ghost)
                .size(ControlSize::Sm)
                .on_press(close.clone())
        ]
        .spacing(s.space_s)
        .align_y(Alignment::Center),
    )
    .padding(Padding {
        top: 0.0,
        right: s.space_s + s.space_xs,
        bottom: 0.0,
        left: s.space_md,
    })
    .center_y(s.control_2xl)
    .width(Length::Fill);
    let body = scrollable(
        Column::with_children(body)
            .spacing(s.space_md)
            .padding(s.space_md)
            .width(Length::Fill),
    )
    .direction(kit::thin_scrollbar())
    .height(Length::Shrink)
    .width(Length::Fill);
    let mut card = column![head, rule::horizontal(t.shape.border_1), body].width(Length::Fill);
    if !foot.is_empty() {
        card = card.push(rule::horizontal(t.shape.border_1));
        card = card.push(
            container(
                row(foot)
                    .spacing(s.space_s)
                    .align_y(Alignment::Center),
            )
            .padding(Padding::from([s.space_s + s.space_xs, s.space_md]))
            .align_right(Length::Fill),
        );
    }
    let card = container(card)
        .max_width(s.panel_lg)
        .width(Length::Fill)
        .clip(true)
        .class(Container::Popover);
    let ground = container(ewe::focus::scope(card))
        .padding(s.space_md)
        .center(Length::Fill)
        .class(Container::Scrim);
    crate::screens::opaque_over(on_escape(ground, close))
}

/// The foot's buttons pushed to the end, a ghost Back first when given.
pub fn foot_button<'a>(words: &'a str, on: Option<Message>) -> Element<'a, Message> {
    button(words).variant(ewe::widget::Variant::Ghost).on_press_maybe(on).into()
}

// ── Esc ─────────────────────────────────────────────────────────────────

/// `content` as a modal layer for the keyboard (trap.js): Esc sends
/// `message` (after the widgets inside had their go: an open select takes
/// its own Esc first) and is spent, so the window's own Esc (leave the SSH
/// page) doesn't fire too; every other key stays inside — none reaches a
/// control under the scrim (a focused button there never sees an Enter).
/// Global shortcuts (Ctrl+L) still fire, as over libewe's own modal.
pub fn on_escape<'a>(content: impl Into<Element<'a, Message>>, message: Message) -> Element<'a, Message> {
    Element::new(OnEscape {
        content: content.into(),
        message,
    })
}

struct OnEscape<'a> {
    content: Element<'a, Message>,
    message: Message,
}

impl Widget<Message, Theme, Renderer> for OnEscape<'_> {
    fn tag(&self) -> tree::Tag {
        tree::Tag::stateless()
    }
    fn children(&self) -> Vec<Tree> {
        vec![Tree::new(&self.content)]
    }
    fn diff(&self, tree: &mut Tree) {
        tree.diff_children(std::slice::from_ref(&self.content));
    }
    fn size(&self) -> Size<Length> {
        self.content.as_widget().size()
    }
    fn size_hint(&self) -> Size<Length> {
        self.content.as_widget().size_hint()
    }
    fn layout(&mut self, tree: &mut Tree, renderer: &Renderer, limits: &layout::Limits) -> layout::Node {
        self.content
            .as_widget_mut()
            .layout(&mut tree.children[0], renderer, limits)
    }
    fn operate(&mut self, tree: &mut Tree, layout: Layout<'_>, renderer: &Renderer, operation: &mut dyn Operation) {
        self.content
            .as_widget_mut()
            .operate(&mut tree.children[0], layout, renderer, operation);
    }
    fn update(
        &mut self,
        tree: &mut Tree,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
        viewport: &Rectangle,
    ) {
        self.content.as_widget_mut().update(
            &mut tree.children[0],
            event,
            layout,
            cursor,
            renderer,
            clipboard,
            shell,
            viewport,
        );
        if shell.is_event_captured() {
            return;
        }
        if let Event::Keyboard(keyboard::Event::KeyPressed {
            key: Key::Named(Named::Escape),
            ..
        }) = event
        {
            shell.publish(self.message.clone());
            shell.capture_event();
            ewe::shortcuts::spend();
            return;
        }
        if matches!(event, Event::Keyboard(_)) {
            shell.capture_event();
        }
    }
    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut Renderer,
        theme: &Theme,
        style: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        self.content
            .as_widget()
            .draw(&tree.children[0], renderer, theme, style, layout, cursor, viewport);
    }
    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &Renderer,
    ) -> mouse::Interaction {
        self.content
            .as_widget()
            .mouse_interaction(&tree.children[0], layout, cursor, viewport, renderer)
    }
    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut Tree,
        layout: Layout<'b>,
        renderer: &Renderer,
        viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, Message, Theme, Renderer>> {
        self.content
            .as_widget_mut()
            .overlay(&mut tree.children[0], layout, renderer, viewport, translation)
    }
}
