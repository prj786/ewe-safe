//! The looks only the SSH page and its sheets draw (app.css' `.safe-row--top`,
//! `.safe-points`, `.safe-result`, `.safe-pubkey`, `.safe-note`,
//! `.safe-detailtext`, `.safe-steps`, `.safe-dot`, the rows of its wells),
//! from tokens only. The shared ones — page head, sections, alerts, the
//! choice card, text lines — are `parts::kit`; the centred sheet and its Esc
//! are `parts::layer`.

use ewe::iced::widget::{Column, container, row, scrollable, space, text};
use ewe::iced::{Background, Border, Pixels};
use ewe::prelude::*;
use ewe::theme::{Container, Text as TextClass};
use ewe::widget::button;

use crate::app::Message;
use crate::parts::kit::{self, md, sm, xs};

// ── text ────────────────────────────────────────────────────────────────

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
/// (aligned to the top, `space-s` above and below; it folds its trail under
/// the text only below `5 × control-md` of text, never at the widths the
/// window gets).
pub fn row_of<'a>(
    lead: Element<'a, Message>,
    text_col: Element<'a, Message>,
    trail: Vec<Element<'a, Message>>,
    top: bool,
) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let gap = s.space_s + s.space_xs;
    let trail = row(trail).spacing(s.space_s).align_y(Alignment::Center);
    let pad_y = if top { s.space_s } else { s.space_xs };
    // iced has no min-height: a strut beside the row (spacing 0)
    let inner = row![lead, container(text_col).width(Length::Fill), trail]
        .spacing(gap)
        .align_y(if top { Alignment::Start } else { Alignment::Center });
    container(
        row![space().height(s.control_lg), inner]
            .spacing(0)
            .align_y(Alignment::Center),
    )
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

/// A sheet's ghost button (Back, Later) at the foot's start.
pub fn foot_button<'a>(words: &'a str, on: Option<Message>) -> Element<'a, Message> {
    button(words).variant(ewe::widget::Variant::Ghost).on_press_maybe(on).into()
}
