//! The looks every screen shares (app.css' `.safe-*` and components.css'
//! cards they sit on), one copy each, built from tokens only: text in the
//! type scale, the frame and its toasts, the stage and its column, the app
//! tile, letter tiles, the empty states, the two states before a safe
//! (`ewe Safe isn’t running`, `Opening ewe Safe…`); a page in the pane
//! (head, body, sections, stats), alerts, the choice card, the strength
//! meter, error and helper lines. A look only one page draws stays with
//! that page (`screens/ssh/look.rs`, `screens/edit/view.rs`).

use ewe::iced::border::Radius;
use ewe::iced::font::Weight;
use ewe::iced::widget::{
    Column, Id, button as iced_button, column, container, row, scrollable, space, text,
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

/// The toasts, stacked at the pane's bottom right (`.safe-toasts`: `right:
/// space-md + space-s`, `bottom: space-md` of the pane, z-index 50): a layer
/// over the whole window, above the sheets' and dialogs' scrim (z-index 40),
/// so the pane's inset from the window's edge (`space-s`, and its 1px edge)
/// is in the padding.
pub fn toasts(cx: &Cx) -> Option<Element<'_, Message>> {
    if cx.toasts.is_empty() {
        return None;
    }
    let t = ewe::theme::tokens();
    let s = t.size;
    let col = cx.toasts.view(Message::Toast);
    let inset = s.space_s + t.shape.border_1;
    Some(
        container(col)
            .width(Length::Fill)
            .height(Length::Fill)
            .align_right(Length::Fill)
            .align_bottom(Length::Fill)
            // libewe's toast keeps `slide-offset` under it for its rise
            .padding(Padding {
                top: 0.0,
                right: inset + s.space_md + s.space_s,
                bottom: inset + (s.space_md - t.motion.slide_offset).max(0.0),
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

/// Nothing, taking no room.
pub fn nothing<'a>() -> Element<'a, Message> {
    space().width(Length::Shrink).height(Length::Shrink).into()
}

// ── lines of text ───────────────────────────────────────────────────────

/// A muted `caption` line that wraps (`.caption.safe-muted`, a field's
/// helper `.ewe-field__helper`).
pub fn caption<'a>(words: impl Into<String>) -> Element<'a, Message> {
    xs(words).class(TextClass::Muted).width(Length::Fill).into()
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

/// A field's helper line in a tone (`.ewe-field__helper`, `--error`,
/// `--warning`): the glyph as tall as the line, the words, at the top of a
/// wrapped line.
pub fn helper_line<'a>(
    glyph: &'a str,
    words: impl Into<String>,
    tone: Tone,
) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    row![
        icon(glyph).px(s.line_xs).class(TextClass::Tone(tone)),
        xs(words).class(TextClass::Tone(tone)).width(Length::Fill)
    ]
    .spacing(s.space_xs)
    .align_y(Alignment::Start)
    .into()
}

/// A field's error line (`.ewe-field__helper--error`): `circle-x` and the
/// words in `danger`.
pub fn error_line<'a>(words: impl Into<String>) -> Element<'a, Message> {
    helper_line("circle-x", words, Tone::Danger)
}

// ── the stage (Setup) ───────────────────────────────────────────────────

/// `.safe-stage` + `.safe-col`: one column `panel-lg` wide (`narrow`:
/// `panel-sm`), at most the pane less `space-md` a side, `space-lg` above
/// and below, `space-md` between its parts, its parts at the start (or the
/// middle: `centre`); `middle`: in the middle of the pane's height while it
/// fits (`.safe-col--center`, Welcome and Open: short, so a plain centred
/// container — a scrollable's content can't be centred in it). Otherwise it
/// scrolls from the top.
pub fn stage<'a>(
    parts: Vec<Element<'a, Message>>,
    narrow: bool,
    middle: bool,
    centre: bool,
    id: Id,
) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let width = if narrow { s.panel_sm } else { s.panel_lg };
    let col = Column::with_children(parts)
        .spacing(s.space_md)
        .align_x(if centre {
            Alignment::Center
        } else {
            Alignment::Start
        })
        .width(Length::Fill);
    let col = container(col)
        .max_width(width)
        .padding(Padding::from([s.space_lg, 0.0]));
    let col = container(col)
        .center_x(Length::Fill)
        .padding(Padding::from([0.0, s.space_md]));
    if middle {
        return container(col).center(Length::Fill).id(id).into();
    }
    scrollable(col)
        .id(id)
        .direction(thin_scrollbar())
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

/// `.safe-head`: a title over a line, `space-xs` apart.
pub fn head<'a>(
    title: Element<'a, Message>,
    line: Option<Element<'a, Message>>,
) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let mut c = column![title].spacing(s.space_xs).width(Length::Fill);
    if let Some(l) = line {
        c = c.push(l);
    }
    c.into()
}

/// `.safe-actions`: buttons `space-s` apart; `split`: the first at the start,
/// the rest at the end (`--split`); `end`: all at the end.
pub fn actions<'a>(
    parts: Vec<Element<'a, Message>>,
    split: bool,
    end: bool,
) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let mut r = row![]
        .spacing(s.space_s)
        .align_y(Alignment::Center)
        .width(Length::Fill);
    let n = parts.len();
    for (i, p) in parts.into_iter().enumerate() {
        if (split && i == 1 && n > 1) || (end && i == 0) {
            r = r.push(space().width(Length::Fill));
        }
        r = r.push(p);
    }
    r.into()
}

// ── a page in the pane (Settings, Import, SSH) ──────────────────────────

/// `.ewe-headerbar--page.safe-pagehead`: an optional back button
/// (`.safe-back`, pulled `space-xs` into the margin), the title (2xl,
/// semibold) and its line, an action at the bottom right (on the title's
/// row at every width); a `border-subtle` line under it once the page is
/// scrolled.
pub fn page_head<'a>(
    title: &'a str,
    line: &'a str,
    back: Option<Element<'a, Message>>,
    action: Option<Element<'a, Message>>,
    scrolled: bool,
) -> Element<'a, Message> {
    let t = ewe::theme::tokens();
    let s = t.size;
    let titles = column![
        text(title)
            .size(s.font_2xl)
            .line_height(Pixels(s.line_2xl))
            .font(sans(Weight::Semibold))
            .class(TextClass::Primary),
        md(line).class(TextClass::Secondary)
    ]
    .width(Length::Fill);
    let has_back = back.is_some();
    let mut r = row![].spacing(s.space_s).align_y(Alignment::Start);
    if let Some(b) = back {
        r = r.push(b);
    }
    r = r.push(titles);
    let line: Element<'a, Message> = match action {
        // `.ewe-headerbar__actions { align-self: flex-end }`
        Some(a) => row![r, a].spacing(s.space_s).align_y(Alignment::End).into(),
        None => r.into(),
    };
    let side = s.space_lg - s.space_s;
    let head = container(line).width(Length::Fill).padding(Padding {
        top: s.space_md,
        right: side,
        bottom: s.space_s + s.space_xs,
        left: if has_back { side - s.space_xs } else { side },
    });
    let edge = container(space().height(t.shape.border_1))
        .width(Length::Fill)
        .class(Container::custom(move |th: &Theme| {
            let c = th.colors();
            ewe::iced::widget::container::Style {
                background: scrolled.then(|| Background::Color(ewe::theme::color(c.border_subtle))),
                ..Default::default()
            }
        }));
    column![head, edge].width(Length::Fill).into()
}

/// `.safe-page` + `.safe-page__body`: the page's column (at most `panel-lg +
/// 5 × space-lg`), `space-s` between its parts, scrolled under its head.
pub fn page_body<'a>(
    parts: Vec<Element<'a, Message>>,
    id: Id,
    on_scroll: fn(f32) -> Message,
) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let col = Column::with_children(parts)
        .spacing(s.space_s)
        .width(Length::Fill);
    let side = s.space_lg - s.space_s;
    let body =
        container(container(col).max_width(s.panel_lg + 5.0 * s.space_lg)).padding(Padding {
            top: 0.0,
            right: side,
            bottom: s.space_lg,
            left: side,
        });
    scrollable(body)
        .id(id)
        .direction(thin_scrollbar())
        .on_scroll(move |v| on_scroll(v.absolute_offset().y))
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

/// `.ewe-section.safe-section`: the overline title (11/14, semibold,
/// `text-muted`, in 0.5.3's own case) and its line on the left, `actions`
/// at the bottom right (`.ewe-section` wraps only below `5 × control-md` of
/// text, never at the widths the window gets); `space-md` above it unless it
/// is the `first`. `id` marks the section's own box, not the gap above it
/// (a CSS margin: a scene's `scrollIntoView` puts the title itself at the
/// top).
pub fn section<'a>(
    title: &'a str,
    desc: &'a str,
    actions: Vec<Element<'a, Message>>,
    first: bool,
    id: Option<Id>,
) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let mut texts = column![
        xs(title)
            .font(sans(Weight::Semibold))
            .class(TextClass::Muted)
    ]
    .spacing(s.space_xxs)
    .width(Length::Fill);
    if !desc.is_empty() {
        texts = texts.push(md(desc).class(TextClass::Secondary));
    }
    let line: Element<'a, Message> = if actions.is_empty() {
        texts.into()
    } else {
        row![
            texts,
            row(actions).spacing(s.space_s).align_y(Alignment::Center)
        ]
        .spacing(s.space_s)
        .align_y(Alignment::End)
        .into()
    };
    let mut inner = container(line).width(Length::Fill);
    if let Some(id) = id {
        inner = inner.id(id);
    }
    container(inner)
        .width(Length::Fill)
        .padding(Padding {
            top: if first { 0.0 } else { s.space_md },
            ..Padding::ZERO
        })
        .into()
}

/// `.safe-stat`: a number in mono xl over its caption, on `surface-sunken`.
pub fn stat<'a>(n: u64, label: &'a str) -> Element<'a, Message> {
    let t = ewe::theme::tokens();
    let s = t.size;
    container(
        column![
            text(n.to_string())
                .size(s.font_xl)
                .line_height(Pixels(s.line_xl))
                .font(ewe::font::MONO)
                .class(TextClass::Primary),
            xs(label).class(TextClass::Muted)
        ]
        .spacing(s.space_xxs),
    )
    .padding(s.space_s + s.space_xs + t.shape.border_1)
    .width(Length::Fill)
    .class(Container::custom(|th: &Theme| {
        let t = ewe::theme::tokens();
        let c = th.colors();
        ewe::iced::widget::container::Style {
            background: Some(Background::Color(ewe::theme::color(c.surface_sunken))),
            border: Border {
                color: ewe::theme::color(c.border_subtle),
                width: t.shape.border_1,
                radius: t.shape.primary.into(),
            },
            ..Default::default()
        }
    }))
    .into()
}

// ── alerts ──────────────────────────────────────────────────────────────

/// `.ewe-alert--<tone>`: the tone's wash, the glyph and the title in the
/// tone, any parts under the title (`alert_desc` lines, a list of points),
/// actions under them. The 1px border (transparent on a tone) takes room in
/// CSS (border-box) and none in iced: it is in the padding.
pub fn alert<'a>(
    tone: Tone,
    glyph: &'a str,
    title: impl Into<String>,
    parts: Vec<Element<'a, Message>>,
    actions: Vec<Element<'a, Message>>,
) -> Element<'a, Message> {
    let t = ewe::theme::tokens();
    let s = t.size;
    let mut body = column![
        md(title.into())
            .font(sans(Weight::Medium))
            .class(TextClass::Tone(tone))
            .width(Length::Fill)
    ]
    .spacing(s.space_xxs)
    .width(Length::Fill);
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
    let glyph =
        container(icon(glyph).px(s.icon_md).class(TextClass::Tone(tone))).padding(Padding {
            top: t.shape.border_1,
            ..Padding::ZERO
        });
    container(
        row![glyph, body]
            .spacing(s.space_s)
            .align_y(Alignment::Start),
    )
    .padding(Padding::from([
        s.space_s + t.shape.border_1,
        s.space_s + s.space_xs + t.shape.border_1,
    ]))
    .width(Length::Fill)
    .class(Container::Alert(tone))
    .into()
}

/// An alert's line (`.ewe-alert .ewe-alert__desc`: `body` in `text-primary`
/// — components.css' later rule wins over `.ewe-alert__desc`'s secondary).
pub fn alert_desc<'a>(words: impl Into<String>) -> Element<'a, Message> {
    md(words)
        .class(TextClass::Primary)
        .width(Length::Fill)
        .into()
}

// ── the choice card (`.ewe-choice`) ─────────────────────────────────────

/// A choice: the radio, an optional glyph tile (`.ewe-choice__icon`), the
/// title and its line, a badge and anything else at the end. `small`:
/// `.safe-choice--sm` (13/12 type, tighter); `disabled` keeps it there in
/// `text-disabled` and takes no press (the radio keeps its look, as 0.5.3's
/// `.ewe-check` without `is-disabled`); no `radio`: Setup's "Open your safe
/// from …" (the card holds a button).
pub struct Choice<'a> {
    pub glyph: Option<&'a str>,
    pub title: String,
    pub desc: String,
    pub badge: Option<(String, Tone)>,
    pub selected: bool,
    pub disabled: bool,
    pub radio: bool,
    pub small: bool,
    pub trailing: Option<Element<'a, Message>>,
}

impl<'a> Choice<'a> {
    /// A choice with a glyph tile (Setup's places, Import's sources).
    pub fn new(glyph: &'a str, title: impl Into<String>, desc: impl Into<String>) -> Choice<'a> {
        Choice {
            glyph: Some(glyph),
            ..Choice::plain(title, desc)
        }
    }

    /// A choice with no tile (Connect's keys, a new key's type).
    pub fn plain(title: impl Into<String>, desc: impl Into<String>) -> Choice<'a> {
        Choice {
            glyph: None,
            title: title.into(),
            desc: desc.into(),
            badge: None,
            selected: false,
            disabled: false,
            radio: true,
            small: false,
            trailing: None,
        }
    }

    pub fn selected(mut self, on: bool) -> Self {
        self.selected = on;
        self
    }

    pub fn small(mut self, on: bool) -> Self {
        self.small = on;
        self
    }

    pub fn disabled(mut self, on: bool) -> Self {
        self.disabled = on;
        self
    }

    pub fn view(self, on_press: Option<Message>) -> Element<'a, Message> {
        let t = ewe::theme::tokens();
        let s = t.size;
        let on = self.selected && !self.disabled;
        let dis = self.disabled;
        let mut line = row![]
            .spacing(s.space_s + s.space_xs)
            .align_y(Alignment::Center);
        if self.radio {
            line = line.push(radio_mark(on));
        }
        if let Some(glyph) = self.glyph {
            let ink = if dis {
                TextClass::Disabled
            } else if on {
                TextClass::OnAccent
            } else {
                TextClass::Primary
            };
            line = line.push(
                container(icon(glyph).px(s.icon_lg).class(ink))
                    .center(s.control_xl)
                    .class(if on {
                        Container::TileSolid
                    } else {
                        Container::Tile { accent: false }
                    }),
            );
        }
        let (tsize, tline, dsize, dline) = if self.small {
            (s.font_md, s.line_md, s.font_s, s.line_s)
        } else {
            (s.font_lg, s.line_lg, s.font_md, s.line_md)
        };
        line = line.push(
            column![
                txt(self.title, tsize, tline)
                    .font(sans(Weight::Medium))
                    .class(if dis {
                        TextClass::Disabled
                    } else {
                        TextClass::Primary
                    }),
                txt(self.desc, dsize, dline).class(if dis {
                    TextClass::Disabled
                } else {
                    TextClass::Secondary
                })
            ]
            .spacing(s.space_xxs)
            .width(Length::Fill),
        );
        if let Some((label, tone)) = self.badge {
            line = line.push(ewe::widget::badge(label).tone(tone));
        }
        if let Some(tr) = self.trailing {
            line = line.push(tr);
        }
        let press = if dis { None } else { on_press };
        // border-box: the CSS's 1px border takes room; iced's is drawn inside
        let b = t.shape.border_1;
        let pad = if self.small {
            Padding::from([s.space_s + b, s.space_s + s.space_xs + b])
        } else {
            Padding::from([s.space_s + s.space_xs + b, s.space_md + b])
        };
        let card = iced_button(line)
            .padding(pad)
            .width(Length::Fill)
            .on_press_maybe(press.clone())
            .class(BtnClass::Choice { selected: on });
        ewe::focus::focusable(card)
            .on_activate_maybe(press)
            .ring(ewe::focus::Ring::Outside)
            .radius(t.shape.rounded)
            .into()
    }
}

/// A radio's circle (`.ewe-check--radio`): `surface-sunken` with a strong
/// edge, or `accent` with the `on-accent` dot.
pub fn radio_mark<'a>(on: bool) -> Element<'a, Message> {
    let t = ewe::theme::tokens();
    let s = t.size;
    let dot = s.space_xs + s.space_xxs;
    container(if on {
        Element::from(
            container(space())
                .width(dot)
                .height(dot)
                .class(Container::fill_rounded(t.color.on_accent, t.shape.full)),
        )
    } else {
        space().into()
    })
    .center(s.icon_md)
    .class(Container::RadioMark { on })
    .into()
}

// ── the strength meter ──────────────────────────────────────────────────

/// `.ewe-meter--<tone>`: "Strength" and its word over the bar, for `pw`.
pub fn strength<'a>(pw: &crate::secret::Secret) -> Element<'a, Message> {
    let t = ewe::theme::tokens();
    let s = t.size;
    let m = crate::format::strength(pw.expose());
    let tone = match m.tone {
        "danger" => Tone::Danger,
        "warning" => Tone::Warning,
        _ => Tone::Accent,
    };
    let value_class = if tone == Tone::Danger {
        TextClass::Tone(Tone::Danger)
    } else {
        TextClass::Primary
    };
    let head = row![
        icon("shield-check")
            .px(s.icon_sm)
            .class(TextClass::Secondary),
        sm("Strength").class(TextClass::Secondary),
        space().width(Length::Fill),
        text(m.label)
            .size(s.font_s)
            .line_height(Pixels(s.line_s))
            .font(Font {
                weight: Weight::Medium,
                ..ewe::font::MONO
            })
            .class(value_class),
    ]
    .spacing(s.space_xs)
    .align_y(Alignment::Center);
    let h = s.space_xs + t.shape.border_2;
    let pct = m.pct.min(100) as f32;
    let fill = move |th: &Theme| {
        let c = th.colors();
        let colour = match tone {
            Tone::Danger => c.danger,
            Tone::Warning => c.warning,
            _ => c.accent,
        };
        ewe::iced::widget::container::Style {
            background: Some(Background::Color(ewe::theme::color(colour))),
            border: Border {
                radius: (h / 2.0).into(),
                ..Border::default()
            },
            ..Default::default()
        }
    };
    let track_style = move |th: &Theme| {
        let c = th.colors();
        ewe::iced::widget::container::Style {
            background: Some(Background::Color(ewe::theme::color(c.surface_hover))),
            border: Border {
                radius: (h / 2.0).into(),
                ..Border::default()
            },
            ..Default::default()
        }
    };
    let bar: Element<'a, Message> = if pct > 0.0 {
        let filled = container(space().height(h))
            .width(Length::FillPortion((pct * 10.0) as u16))
            .class(Container::custom(fill));
        if pct >= 100.0 {
            filled.into()
        } else {
            row![
                filled,
                space()
                    .width(Length::FillPortion(((100.0 - pct) * 10.0) as u16))
                    .height(h)
            ]
            .into()
        }
    } else {
        space().height(h).width(Length::Fill).into()
    };
    let track = container(bar)
        .width(Length::Fill)
        .height(h)
        .class(Container::custom(track_style));
    column![head, track]
        .spacing(s.space_xs)
        .width(Length::Fill)
        .into()
}
