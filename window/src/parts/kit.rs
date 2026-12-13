//! The small looks every screen shares (app.css' `.safe-*` and the cards
//! they sit on), built from tokens only: the frame and the pane, the stage
//! and its column, the app tile, a letter tile, the empty states, text in
//! the type scale, the toasts' corner, the two states before a safe
//! (`ewe Safe isn’t running`, `Opening ewe Safe…`).

use ewe::iced::border::Radius;
use ewe::iced::font::Weight;
use ewe::iced::widget::{
    Column, button as iced_button, column, container, row, scrollable, space, stack, text,
};
use ewe::iced::{Background, Border, Font, Pixels};
use ewe::prelude::*;
use ewe::theme::{Button as BtnClass, Container, Text as TextClass};
use ewe::widget::{SpinnerTone, button, empty_state, spinner};

use crate::app::Message;
use crate::cx::Cx;

/// Text in Geist at a token size and line height.
pub fn txt<'a>(
    words: impl Into<String>,
    size: f32,
    line: f32,
) -> ewe::iced::widget::Text<'a, Theme> {
    text(words.into())
        .size(size)
        .line_height(Pixels(line))
        .font(ewe::font::SANS)
}

/// Geist at a weight.
pub fn sans(weight: Weight) -> Font {
    Font {
        weight,
        ..ewe::font::SANS
    }
}

/// 13/18 (`body`).
pub fn md<'a>(words: impl Into<String>) -> ewe::iced::widget::Text<'a, Theme> {
    let s = ewe::theme::tokens().size;
    txt(words, s.font_md, s.line_md)
}

/// 12/16 (`font-size-s`).
pub fn sm<'a>(words: impl Into<String>) -> ewe::iced::widget::Text<'a, Theme> {
    let s = ewe::theme::tokens().size;
    txt(words, s.font_s, s.line_s)
}

/// 11/14 (`caption`).
pub fn xs<'a>(words: impl Into<String>) -> ewe::iced::widget::Text<'a, Theme> {
    let s = ewe::theme::tokens().size;
    txt(words, s.font_xs, s.line_xs)
}

/// A type style of the scale (`.h2`, `.h3`, `.caption` …).
pub fn ty<'a>(t: Type, words: impl Into<String>) -> ewe::iced::widget::Text<'a, Theme> {
    ewe::typography::apply(text(words.into()), t)
}

/// The pane's content with the toasts in its bottom right corner
/// (`.safe-toasts`: `right: space-md + space-s`, `bottom: space-md`).
pub fn pane<'a>(
    content: Element<'a, Message>,
    toasts: Option<Element<'a, Message>>,
) -> Element<'a, Message> {
    match toasts {
        None => content,
        Some(t) => stack![content, t].into(),
    }
}

/// The toasts, stacked at the pane's bottom right.
pub fn toasts(cx: &Cx) -> Option<Element<'_, Message>> {
    if cx.toasts.is_empty() {
        return None;
    }
    let s = ewe::theme::tokens().size;
    let col = cx.toasts.view(Message::Toast);
    Some(
        container(col)
            .width(Length::Fill)
            .height(Length::Fill)
            .align_right(Length::Fill)
            .align_bottom(Length::Fill)
            // libewe's toast keeps `slide-offset` under it for its rise
            .padding(Padding {
                top: 0.0,
                right: s.space_md + s.space_s,
                bottom: (s.space_md - ewe::theme::tokens().motion.slide_offset).max(0.0),
                left: 0.0,
            })
            .into(),
    )
}

/// The App shell card: the rail on the window ground and the pane inset
/// (`surface-raised`, `border-subtle`, `rounded`). The pane's 1px edge takes
/// room in CSS (border-box) and none in iced: its content starts inside it.
pub fn app_shell<'a>(
    rail: Element<'a, Message>,
    pane: Element<'a, Message>,
) -> Element<'a, Message> {
    let t = ewe::theme::tokens();
    let pane = container(pane)
        .padding(t.shape.border_1)
        .width(Length::Fill)
        .height(Length::Fill);
    ewe::widget::app_shell(rail, pane)
}

/// `.safe-stage` + `.safe-col`: one centred column in the pane, `panel-lg`
/// wide (`narrow`: `panel-sm`), at most the pane less `space-md` a side,
/// `space-lg` above and below, `space-md` between its parts; `center`: in
/// the middle of the pane's height. It scrolls when taller.
pub fn stage<'a>(
    parts: Vec<Element<'a, Message>>,
    narrow: bool,
    center: bool,
    gap: f32,
) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let width = if narrow { s.panel_sm } else { s.panel_lg };
    let col = Column::with_children(parts)
        .spacing(gap)
        .align_x(Alignment::Center)
        .width(Length::Fill);
    let col = container(col)
        .max_width(width)
        .padding(Padding::from([s.space_lg, 0.0]));
    let col = container(col)
        .center_x(Length::Fill)
        .padding(Padding::from([0.0, s.space_md]));
    if center {
        // centred while it fits; scrolled from the top when it doesn't
        scrollable(container(col).center_y(Length::Shrink).width(Length::Fill))
            .direction(thin_scrollbar())
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    } else {
        scrollable(col)
            .direction(thin_scrollbar())
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }
}

/// A column centred in the whole pane (the stage's `safe-col--center`).
pub fn centred<'a>(
    parts: Vec<Element<'a, Message>>,
    narrow: bool,
    gap: f32,
) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let width = if narrow { s.panel_sm } else { s.panel_lg };
    let col = Column::with_children(parts)
        .spacing(gap)
        .align_x(Alignment::Center)
        .width(Length::Fill);
    let col = container(col)
        .max_width(width)
        .padding(Padding::from([s.space_lg, 0.0]));
    container(col)
        .center(Length::Fill)
        .padding(Padding::from([0.0, s.space_md]))
        .into()
}

/// The pane's scrollbar (libewe's thin one).
pub fn thin_scrollbar() -> scrollable::Direction {
    let s = ewe::theme::tokens().size;
    scrollable::Direction::Vertical(
        scrollable::Scrollbar::new()
            .width(s.space_xs)
            .scroller_width(s.space_xs)
            .margin(s.space_xxs),
    )
}

/// `.safe-tile`: the Safe app icon tile — `neutral-900` with a
/// `neutral-50` glyph at 55 %, 22 % round, a 1px `border-subtle` edge —
/// `px` square (sm 24, the prompts' 48, the lock's 64).
pub fn tile<'a>(glyph: &str, px: f32) -> Element<'a, Message> {
    let edge = px;
    container(icon(glyph).px(px * 0.55).class(TextClass::Inherit))
        .center(edge)
        .class(Container::Custom(Box::new(move |_| {
            let t = ewe::theme::tokens();
            let c = t.color;
            ewe::iced::widget::container::Style {
                background: Some(Background::Color(ewe::theme::color(c.neutral_900))),
                text_color: Some(ewe::theme::color(c.neutral_50)),
                border: Border {
                    color: ewe::theme::color(c.border_subtle),
                    width: t.shape.border_1,
                    radius: Radius::from(edge * 0.22),
                },
                ..Default::default()
            }
        })))
        .into()
}

/// A row's letter tile (`.ewe-row__lead--tile.safe-letter`): `control-lg`,
/// `primary` round, `surface-hover`, the letter (or the kind's glyph) in
/// sans 13 semibold — `accent-text` on the selected row.
pub fn letter_tile<'a>(
    letter: Option<String>,
    glyph: &str,
    selected: bool,
) -> Element<'a, Message> {
    let t = ewe::theme::tokens();
    let s = t.size;
    let class = if selected {
        TextClass::Accent
    } else {
        TextClass::Primary
    };
    let inner: Element<'a, Message> = match letter {
        Some(l) => md(l).font(sans(Weight::Semibold)).class(class).into(),
        None => icon(glyph).class(class).into(),
    };
    container(inner)
        .center(s.control_lg)
        .class(Container::Tile { accent: false })
        .into()
}

/// The item's big letter tile (`.safe-letter--lg`): `control-xl + space-xs`,
/// `rounded`, the letter at 18 semibold or the glyph at `icon-lg`.
pub fn letter_tile_lg<'a>(letter: Option<String>, glyph: &str) -> Element<'a, Message> {
    let t = ewe::theme::tokens();
    let s = t.size;
    let edge = s.control_xl + s.space_xs;
    let inner: Element<'a, Message> = match letter {
        Some(l) => txt(l, s.font_xl, s.line_xl)
            .font(sans(Weight::Semibold))
            .class(TextClass::Primary)
            .into(),
        None => icon(glyph).px(s.icon_lg).class(TextClass::Primary).into(),
    };
    container(inner)
        .center(edge)
        .class(Container::Custom(Box::new(move |_| {
            let t = ewe::theme::tokens();
            ewe::iced::widget::container::Style {
                background: Some(Background::Color(ewe::theme::color(t.color.surface_hover))),
                text_color: Some(ewe::theme::color(t.color.text_primary)),
                border: Border {
                    radius: Radius::from(t.shape.rounded),
                    ..Border::default()
                },
                ..Default::default()
            }
        })))
        .into()
}

/// `.ewe-empty` in a stage column (`.ewe-empty.safe-col`: no side padding
/// of its own, `space-s` apart).
pub fn empty<'a>(
    glyph: &'a str,
    title: impl Into<String>,
    desc: impl Into<String>,
    actions: Vec<Element<'a, Message>>,
) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let mut e = empty_state(glyph, title)
        .description(desc)
        .padding_y(s.space_lg, s.space_lg);
    for a in actions {
        e = e.action(a);
    }
    e.into()
}

/// An empty state centred in the pane, `panel-sm` wide.
pub fn empty_stage<'a>(
    glyph: &'a str,
    title: impl Into<String>,
    desc: impl Into<String>,
    actions: Vec<Element<'a, Message>>,
    extra: Option<Element<'a, Message>>,
) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let mut col = column![empty(glyph, title, desc, actions)]
        .spacing(s.space_s)
        .align_x(Alignment::Center)
        .width(Length::Fill);
    if let Some(x) = extra {
        col = col.push(x);
    }
    container(container(col).max_width(s.panel_sm))
        .center(Length::Fill)
        .padding(Padding::from([0.0, s.space_md]))
        .into()
}

/// The service doesn't answer (App.svelte): what it means, Try again, and
/// the daemon's own words under Details.
pub fn daemon_down(cx: &Cx) -> Element<'_, Message> {
    let s = ewe::theme::tokens().size;
    let again = button("Try again")
        .icon("refresh-cw")
        .primary()
        .on_press(Message::Refresh);
    let words: Vec<String> = [cx.daemon.message.clone(), cx.daemon.hint.clone()]
        .into_iter()
        .flatten()
        .filter(|w| !w.is_empty())
        .collect();
    let details: Option<Element<'_, Message>> = if words.is_empty() {
        None
    } else {
        let summary = iced_button(xs("Details").class(TextClass::Inherit))
            .padding(0)
            .class(BtnClass::Link { quiet: true })
            .on_press(Message::ToggleDetails);
        let mut col = column![summary]
            .spacing(s.space_s)
            .align_x(Alignment::Center)
            .width(Length::Fill);
        if cx.ui.details {
            col = col.push(
                container(
                    text(words.join("\n"))
                        .size(s.font_s)
                        .line_height(Pixels(s.line_s))
                        .font(ewe::font::MONO)
                        .class(TextClass::Secondary)
                        .width(Length::Fill),
                )
                .width(Length::Fill),
            );
        }
        Some(col.into())
    };
    empty_stage(
        "power",
        "ewe Safe isn’t running",
        "Its background service doesn’t answer, so the window can’t open your safe. Your passwords are not affected.",
        vec![again.into()],
        details,
    )
}

/// Before the first `status` answer: a spinner and "Opening ewe Safe…".
pub fn loading<'a>() -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    centred(
        vec![
            spinner()
                .size(IconSize::Lg)
                .tone(SpinnerTone::Neutral)
                .into(),
            xs("Opening ewe Safe…").class(TextClass::Muted).into(),
        ],
        true,
        s.space_md,
    )
}

/// A row of parts `space-s` apart, centred on the cross axis.
pub fn hrow<'a>(parts: Vec<Element<'a, Message>>) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    row(parts)
        .spacing(s.space_s)
        .align_y(Alignment::Center)
        .into()
}

/// Nothing, taking no room.
pub fn nothing<'a>() -> Element<'a, Message> {
    space().width(Length::Shrink).height(Length::Shrink).into()
}

/// A placeholder for a screen a phase-2 slice builds.
pub fn placeholder<'a>(title: &'static str, slice: &'static str) -> Element<'a, Message> {
    empty_stage(
        "construction",
        title,
        format!(
            "This screen comes with the {slice} slice (docs/SAFE-LIBEWE.md, “Phase 2: the split”)."
        ),
        Vec::new(),
        None,
    )
}
