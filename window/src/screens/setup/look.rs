//! The looks Setup, Import and Settings share (app.css' `.safe-col`,
//! `.safe-head`, `.safe-page`, `.safe-section`, `.ewe-choice`, `.ewe-alert`,
//! `.ewe-meter`, `.safe-stat`), built from tokens only — kept in the setup
//! slice's own files until the merge (docs/SAFE-LIBEWE.md, "Phase 2: the
//! split"), and the few helpers they need: the master-password match that
//! copies nothing, and the file picker (the portal, or the dev mock's path).

use ewe::iced::font::Weight;
use ewe::iced::widget::{Column, Id, button as iced_button, column, container, row, scrollable, space};
use ewe::iced::{Background, Border, Pixels};
use ewe::prelude::*;
use ewe::theme::{Button as BtnClass, Container, Text as TextClass};
use ewe::widget::badge;

use crate::app::Message;
use crate::cx::Cx;
use crate::parts::kit::{self, md, sans, sm, txt, xs};
use crate::secret::Secret;

/// The two passwords are the same (Setup's "Type it again", Change the
/// master password): compared in place, byte by byte, without a copy into
/// a plain string, and in a time that depends on the length only.
pub fn same(a: &Secret, b: &Secret) -> bool {
    let (a, b) = (a.expose().as_bytes(), b.expose().as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

// ── the stage (Setup) ───────────────────────────────────────────────────

/// `.safe-stage` + `.safe-col`: one column `panel-lg` wide (`narrow`:
/// `panel-sm`), at most the pane less `space-md` a side, `space-lg` above
/// and below, `space-md` between its parts, its parts at the start (or the
/// middle: `centre`); `middle`: in the middle of the pane's height while it
/// fits (`.safe-col--center`). It scrolls when taller.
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
        // a short column (Welcome, Open): in the middle of the pane, which
        // it always fits (a scrollable's content can't be centred in it)
        return container(col).center(Length::Fill).id(id).into();
    }
    scrollable(col)
        .id(id)
        .direction(kit::thin_scrollbar())
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

/// `.safe-head`: a title over a line in `text-secondary`, `space-xs` apart.
pub fn head<'a>(title: Element<'a, Message>, line: Option<Element<'a, Message>>) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let mut c = column![title].spacing(s.space_xs).width(Length::Fill);
    if let Some(l) = line {
        c = c.push(l);
    }
    c.into()
}

/// `.safe-actions`: buttons `space-s` apart; `split`: the first at the start,
/// the rest at the end (`--split`); `end`: all at the end.
pub fn actions<'a>(parts: Vec<Element<'a, Message>>, split: bool, end: bool) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let mut r = row![].spacing(s.space_s).align_y(Alignment::Center).width(Length::Fill);
    let n = parts.len();
    for (i, p) in parts.into_iter().enumerate() {
        if (split && i == 1 && n > 1) || (end && i == 0) {
            r = r.push(space().width(Length::Fill));
        }
        r = r.push(p);
    }
    r.into()
}

/// `.ewe-field__helper--error`: the `circle-x` and the sentence in `danger`.
pub fn error_line<'a>(words: impl Into<String>) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    row![
        icon("circle-x").px(s.icon_sm).class(TextClass::Tone(Tone::Danger)),
        xs(words.into())
            .class(TextClass::Tone(Tone::Danger))
            .width(Length::Fill)
    ]
    .spacing(s.space_xs)
    .align_y(Alignment::Center)
    .into()
}

// ── the choice card (`.ewe-choice`) ─────────────────────────────────────

/// A choice: the radio, the glyph tile, the title and its line, a badge at
/// the end; `disabled` keeps it there in `text-disabled` and takes no press.
pub struct Choice<'a> {
    pub glyph: &'a str,
    pub title: String,
    pub desc: String,
    pub badge: Option<(String, Tone)>,
    pub selected: bool,
    pub disabled: bool,
    /// No radio (Setup's "Open your safe from …": the card holds a button).
    pub radio: bool,
    pub trailing: Option<Element<'a, Message>>,
}

impl<'a> Choice<'a> {
    pub fn new(glyph: &'a str, title: impl Into<String>, desc: impl Into<String>) -> Choice<'a> {
        Choice {
            glyph,
            title: title.into(),
            desc: desc.into(),
            badge: None,
            selected: false,
            disabled: false,
            radio: true,
            trailing: None,
        }
    }

    pub fn view(self, on_press: Option<Message>) -> Element<'a, Message> {
        let t = ewe::theme::tokens();
        let s = t.size;
        let on = self.selected && !self.disabled;
        let dis = self.disabled;
        let mut line = row![].spacing(s.space_s + s.space_xs).align_y(Alignment::Center);
        if self.radio {
            let dot = container(if on {
                Element::from(
                    container(space())
                        .width(s.space_xs + s.space_xxs)
                        .height(s.space_xs + s.space_xxs)
                        .class(Container::fill_rounded(t.color.on_accent, t.shape.full)),
                )
            } else {
                space().into()
            })
            .center(s.icon_md)
            .class(Container::RadioMark { on });
            line = line.push(dot);
        }
        let ink = if dis {
            TextClass::Disabled
        } else if on {
            TextClass::OnAccent
        } else {
            TextClass::Primary
        };
        let tile = container(icon(self.glyph).px(s.icon_lg).class(ink))
            .center(s.control_xl)
            .class(if on {
                Container::TileSolid
            } else {
                Container::Tile { accent: false }
            });
        line = line.push(tile);
        let words = column![
            txt(self.title, s.font_lg, s.line_lg)
                .font(sans(Weight::Medium))
                .class(if dis { TextClass::Disabled } else { TextClass::Primary }),
            md(self.desc).class(if dis {
                TextClass::Disabled
            } else {
                TextClass::Secondary
            })
        ]
        .spacing(s.space_xxs)
        .width(Length::Fill);
        line = line.push(words);
        if let Some((label, tone)) = self.badge {
            line = line.push(badge(label).tone(tone));
        }
        if let Some(tr) = self.trailing {
            line = line.push(tr);
        }
        let press = if dis { None } else { on_press };
        let b = iced_button(line)
            // CSS's 1px border takes room; iced's is drawn inside
            .padding(Padding::from([
                s.space_s + s.space_xs + t.shape.border_1,
                s.space_md + t.shape.border_1,
            ]))
            .width(Length::Fill)
            .on_press_maybe(press.clone())
            .class(if dis {
                BtnClass::Choice { selected: false }
            } else {
                BtnClass::Choice { selected: on }
            });
        ewe::focus::focusable(b)
            .on_activate_maybe(press)
            .ring(ewe::focus::Ring::Outside)
            .radius(t.shape.rounded)
            .into()
    }
}

// ── alerts, the meter ───────────────────────────────────────────────────

/// `.ewe-alert--<tone>`: the glyph, a title in the tone, lines in
/// `text-secondary`, actions under them.
pub fn alert<'a>(
    tone: Tone,
    glyph: &'a str,
    title: impl Into<String>,
    lines: Vec<Element<'a, Message>>,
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
    for l in lines {
        body = body.push(l);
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
        // the 1px border (transparent on a tone) takes room in CSS
        .padding(Padding::from([
            s.space_s + t.shape.border_1,
            s.space_s + s.space_xs + t.shape.border_1,
        ]))
        .width(Length::Fill)
        .class(Container::Alert(tone))
        .into()
}

/// An alert's line (`.ewe-alert__desc`).
pub fn alert_line<'a>(words: impl Into<String>) -> Element<'a, Message> {
    md(words.into()).class(TextClass::Secondary).width(Length::Fill).into()
}

/// `.ewe-meter--<tone>`: "Strength" and its word over the bar, for `pw`.
pub fn strength<'a>(pw: &Secret) -> Element<'a, Message> {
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
        icon("shield-check").px(s.icon_sm).class(TextClass::Secondary),
        sm("Strength").class(TextClass::Secondary),
        space().width(Length::Fill),
        ewe::iced::widget::text(m.label)
            .size(s.font_s)
            .line_height(Pixels(s.line_s))
            .font(ewe::iced::Font {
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
    column![head, track].spacing(s.space_xs).width(Length::Fill).into()
}

// ── a page in the pane (Settings, Import) ───────────────────────────────

/// `.ewe-headerbar--page.safe-pagehead`: an optional back button, the
/// title (2xl, semibold, tight) and its line; a `border-subtle` line under
/// it once the page is scrolled.
pub fn page_head<'a>(
    title: &'a str,
    line: &'a str,
    back: Option<Element<'a, Message>>,
    scrolled: bool,
) -> Element<'a, Message> {
    let t = ewe::theme::tokens();
    let s = t.size;
    let titles = column![
        ewe::iced::widget::text(title)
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
    let side = s.space_lg - s.space_s;
    // `.safe-back`: pulled `space-xs` into the page's margin
    let head = container(r).width(Length::Fill).padding(Padding {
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
    let col = Column::with_children(parts).spacing(s.space_s).width(Length::Fill);
    let side = s.space_lg - s.space_s;
    let body = container(container(col).max_width(s.panel_lg + 5.0 * s.space_lg)).padding(Padding {
        top: 0.0,
        right: side,
        bottom: s.space_lg,
        left: side,
    });
    scrollable(body)
        .id(id)
        .direction(kit::thin_scrollbar())
        .on_scroll(move |v| on_scroll(v.absolute_offset().y))
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

/// `.ewe-section.safe-section`: the overline title (xs, semibold, wide,
/// `text-muted`) and its line; `space-md` above it but the first; `id`
/// marks it for a scene's scroll.
pub fn section<'a>(title: &'a str, desc: &'a str, first: bool, id: Option<Id>) -> Element<'a, Message> {
    let t = ewe::theme::tokens();
    let s = t.size;
    let mut c = column![
        ewe::iced::widget::text(title)
            .size(s.font_xs)
            .line_height(Pixels(s.line_xs))
            .font(sans(Weight::Semibold))
            .class(TextClass::Muted)
    ]
    .spacing(s.space_xxs)
    .width(Length::Fill);
    if !desc.is_empty() {
        c = c.push(md(desc).class(TextClass::Secondary));
    }
    // the id marks the section's own box, not the gap above it (a margin in
    // CSS: `scrollIntoView` puts the title itself at the top)
    let mut inner = container(c).width(Length::Fill);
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

/// A caption in `text-muted` (`.caption.safe-muted`).
pub fn muted<'a>(words: impl Into<String>) -> Element<'a, Message> {
    xs(words.into()).class(TextClass::Muted).width(Length::Fill).into()
}

/// `.safe-stat`: a number in mono xl over its caption, on `surface-sunken`.
pub fn stat<'a>(n: u64, label: &'a str) -> Element<'a, Message> {
    let t = ewe::theme::tokens();
    let s = t.size;
    container(
        column![
            ewe::iced::widget::text(n.to_string())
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

// ── the file picker ─────────────────────────────────────────────────────

/// What a file is for: the portal's filter, the dev mock's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pick {
    Kdbx,
    Onepux,
    Csv,
}

impl Pick {
    fn filter(self) -> ewe::dialog::FileFilter {
        let (name, glob) = match self {
            Pick::Kdbx => ("KeePass files", "*.kdbx"),
            Pick::Onepux => ("1Password export files", "*.1pux"),
            Pick::Csv => ("CSV files", "*.csv"),
        };
        ewe::dialog::FileFilter::new(name).glob(glob)
    }

    fn mock(self) -> &'static str {
        match self {
            Pick::Kdbx => "/home/sam/Downloads/1PasswordExport.kdbx",
            Pick::Onepux => "/home/sam/Downloads/1PasswordExport.1pux",
            Pick::Csv => "/home/sam/Downloads/1PasswordExport.csv",
        }
    }
}

/// Ask for one file (`tauri-plugin-dialog`'s place: the XDG portal, ewe's
/// picker). The demo answers the dev mock's path; a stand-in or a sandboxed
/// daemon (the tests) never opens the portal.
pub fn pick(cx: &Cx, what: Pick, done: fn(Option<String>) -> Message) -> Task<Message> {
    if cx.demo {
        return Task::done(done(Some(what.mock().to_string())));
    }
    if cx.api.events() != Some(None) {
        return Task::none();
    }
    ewe::dialog::open_file(ewe::dialog::OpenRequest::default().filter(what.filter())).map(move |p| {
        done(p.and_then(|v| v.into_iter().next()).map(|p| p.to_string_lossy().into_owned()))
    })
}

/// A scene's steps, `gap` apart, after `wait`: what the reference shot
/// clicked and typed, each answered before the next.
pub fn steps(wait: std::time::Duration, gap: std::time::Duration, msgs: Vec<Message>) -> Task<Message> {
    Task::batch(
        msgs.into_iter()
            .enumerate()
            .map(|(i, m)| crate::app::after(wait + gap * i as u32, m)),
    )
}

/// A scene's scroll (or focus) once more at 1.2, 2.2 and 3.2 s: a widget
/// operation sent before the window's first layout reaches nothing (a slow
/// start in a busy cage), and the same scroll again changes nothing.
pub fn again(m: Message) -> Task<Message> {
    let s = std::time::Duration::from_millis(1200); // ewe-lint: allow(raw-duration)
    let gap = std::time::Duration::from_millis(1000); // ewe-lint: allow(raw-duration)
    steps(s, gap, vec![m.clone(), m.clone(), m])
}

// ── an overlay of our own (the Emergency Kit's dialog) ──────────────────

/// `content` over everything, which takes every click under it and Esc
/// (`on_escape`): Esc reaches no shortcut while it is up (the window's Esc
/// would leave the page), as libewe's own modal does.
pub fn esc_layer<'a>(content: Element<'a, Message>, on_escape: Message) -> Element<'a, Message> {
    Element::new(EscLayer {
        content: crate::screens::opaque_over(content),
        on_escape,
    })
}

struct EscLayer<'a> {
    content: Element<'a, Message>,
    on_escape: Message,
}

mod esc {
    pub use ewe::iced::advanced::layout::{self, Layout};
    pub use ewe::iced::advanced::widget::{Operation, Tree, Widget};
    pub use ewe::iced::advanced::{Clipboard, Shell, mouse, overlay, renderer};
    pub use ewe::iced::keyboard::{self, Key, key::Named};
    pub use ewe::iced::{Event, Rectangle, Size, Vector};
}

impl esc::Widget<Message, Theme, ewe::Renderer> for EscLayer<'_> {
    fn size(&self) -> esc::Size<Length> {
        self.content.as_widget().size()
    }

    fn size_hint(&self) -> esc::Size<Length> {
        self.content.as_widget().size_hint()
    }

    fn children(&self) -> Vec<esc::Tree> {
        vec![esc::Tree::new(&self.content)]
    }

    fn diff(&self, tree: &mut esc::Tree) {
        tree.diff_children(std::slice::from_ref(&self.content));
    }

    fn layout(
        &mut self,
        tree: &mut esc::Tree,
        renderer: &ewe::Renderer,
        limits: &esc::layout::Limits,
    ) -> esc::layout::Node {
        self.content
            .as_widget_mut()
            .layout(&mut tree.children[0], renderer, limits)
    }

    fn draw(
        &self,
        tree: &esc::Tree,
        renderer: &mut ewe::Renderer,
        theme: &Theme,
        style: &esc::renderer::Style,
        layout: esc::Layout<'_>,
        cursor: esc::mouse::Cursor,
        viewport: &esc::Rectangle,
    ) {
        self.content
            .as_widget()
            .draw(&tree.children[0], renderer, theme, style, layout, cursor, viewport);
    }

    fn operate(
        &mut self,
        tree: &mut esc::Tree,
        layout: esc::Layout<'_>,
        renderer: &ewe::Renderer,
        operation: &mut dyn esc::Operation,
    ) {
        self.content
            .as_widget_mut()
            .operate(&mut tree.children[0], layout, renderer, operation);
    }

    fn update(
        &mut self,
        tree: &mut esc::Tree,
        event: &esc::Event,
        layout: esc::Layout<'_>,
        cursor: esc::mouse::Cursor,
        renderer: &ewe::Renderer,
        clipboard: &mut dyn esc::Clipboard,
        shell: &mut esc::Shell<'_, Message>,
        viewport: &esc::Rectangle,
    ) {
        if let esc::Event::Keyboard(esc::keyboard::Event::KeyPressed {
            key: esc::Key::Named(esc::Named::Escape),
            ..
        }) = event
        {
            shell.publish(self.on_escape.clone());
            ewe::shortcuts::spend();
            shell.capture_event();
            return;
        }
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
    }

    fn mouse_interaction(
        &self,
        tree: &esc::Tree,
        layout: esc::Layout<'_>,
        cursor: esc::mouse::Cursor,
        viewport: &esc::Rectangle,
        renderer: &ewe::Renderer,
    ) -> esc::mouse::Interaction {
        self.content
            .as_widget()
            .mouse_interaction(&tree.children[0], layout, cursor, viewport, renderer)
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut esc::Tree,
        layout: esc::Layout<'b>,
        renderer: &ewe::Renderer,
        viewport: &esc::Rectangle,
        translation: esc::Vector,
    ) -> Option<esc::overlay::Element<'b, Message, Theme, ewe::Renderer>> {
        self.content.as_widget_mut().overlay(
            &mut tree.children[0],
            layout,
            renderer,
            viewport,
            translation,
        )
    }
}

/// Scroll the scrollable `scroll` so the container `section` is at its
/// top (the reference shooter's `scrollIntoView({block: 'start'})`).
pub fn scroll_to_section(scroll: Id, section: Id) -> Task<Message> {
    use ewe::iced::Rectangle;
    use ewe::iced::advanced::widget::operation::{Outcome, Scrollable};
    struct Find {
        scroll: Id,
        section: Id,
        content_y: Option<f32>,
        section_y: Option<f32>,
    }
    impl ewe::iced::advanced::widget::Operation<f32> for Find {
        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn ewe::iced::advanced::widget::Operation<f32>)) {
            operate(self);
        }
        fn container(&mut self, id: Option<&Id>, bounds: Rectangle) {
            if id == Some(&self.section) {
                self.section_y = Some(bounds.y);
            }
        }
        fn scrollable(
            &mut self,
            id: Option<&Id>,
            _bounds: Rectangle,
            content: Rectangle,
            _translation: ewe::iced::Vector,
            _state: &mut dyn Scrollable,
        ) {
            if id == Some(&self.scroll) {
                self.content_y = Some(content.y);
            }
        }
        fn finish(&self) -> Outcome<f32> {
            match (self.section_y, self.content_y) {
                (Some(s), Some(c)) => Outcome::Some((s - c).max(0.0)),
                _ => Outcome::None,
            }
        }
    }
    let target = scroll.clone();
    ewe::iced::advanced::widget::operate(Find {
        scroll,
        section,
        content_y: None,
        section_y: None,
    })
    .then(move |y| {
        ewe::iced::widget::operation::scroll_to(
            target.clone(),
            ewe::iced::widget::scrollable::AbsoluteOffset { x: None, y: Some(y) },
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_compares_without_a_copy() {
        let a = Secret::new("amble-crisp".into());
        assert!(same(&a, &Secret::new("amble-crisp".into())));
        assert!(!same(&a, &Secret::new("amble-crisq".into())));
        assert!(!same(&a, &Secret::new("amble".into())));
        assert!(same(&Secret::default(), &Secret::default()));
    }
}
