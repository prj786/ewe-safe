//! What sits over the window (Sheet.svelte, Dialog.svelte's scrim, trap.js):
//! the centred sheet, the Esc catcher every overlay of our own uses, a focus
//! that stays inside a sheet, and a scene's scroll to a section. One copy,
//! for the SSH page's sheets and the Emergency Kit alike.

use ewe::iced::advanced::layout::{self, Layout};
use ewe::iced::advanced::widget::{Id, Operation, Tree, Widget, tree};
use ewe::iced::advanced::{Clipboard, Shell, mouse, overlay, renderer};
use ewe::iced::font::Weight;
use ewe::iced::keyboard::{self, Key, key::Named};
use ewe::iced::widget::{Column, column, container, opaque, row, rule, scrollable};
use ewe::iced::{Background, Border, Event, Rectangle, Size, Vector};
use ewe::prelude::*;
use ewe::theme::{Container, Text as TextClass};
use ewe::widget::icon_button;

use crate::app::Message;
use crate::parts::kit::{self, sans};

type Renderer = ewe::Renderer;

// ── the sheet (Sheet.svelte) ────────────────────────────────────────────

/// A centred sheet over a scrim (0.5.3's Sheet: `panel-lg` wide, at most the
/// window less `space-md` a side): a 48px head (the glyph on the accent wash,
/// the title, ×), a scrolling body (`space-md` padding and gaps), a foot of
/// buttons at the end. Esc and × send `close`; nothing under it takes a
/// click or a key; Tab stays inside.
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
            container(row(foot).spacing(s.space_s).align_y(Alignment::Center))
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
    esc_layer(ground, close)
}

/// Focus a control in a sheet or an overlay of ours. Not `ewe::focus::to`:
/// its reveal scrolls the page under the scrim as if the sheet's field were
/// in it (the SSH page went back to its top when Add a host opened); a
/// sheet's first field is in view anyway, and Tab inside the sheet reveals
/// within the sheet.
pub fn focus_in_sheet(id: Id) -> Task<Message> {
    ewe::iced::advanced::widget::operate(ewe::iced::advanced::widget::operation::focusable::focus(
        id,
    ))
}

// ── Esc (trap.js) ───────────────────────────────────────────────────────

/// `content` over everything (a scrim and its card): it takes every click
/// under it, and is a modal layer for the keyboard ([`on_escape`]).
pub fn esc_layer<'a>(
    content: impl Into<Element<'a, Message>>,
    on_escape_msg: Message,
) -> Element<'a, Message> {
    opaque(on_escape(content, on_escape_msg))
}

/// `content` as a modal layer for the keyboard (trap.js): Esc sends
/// `message` (after the widgets inside had their go: an open select takes
/// its own Esc first) and is spent, so the window's own Esc (leave the page,
/// close the editor) doesn't fire too; every other key stays inside — none
/// reaches a control under the scrim (a focused button there never sees an
/// Enter). Global shortcuts (Ctrl+L) still fire, as over libewe's own modal.
pub fn on_escape<'a>(
    content: impl Into<Element<'a, Message>>,
    message: Message,
) -> Element<'a, Message> {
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
    fn layout(
        &mut self,
        tree: &mut Tree,
        renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        self.content
            .as_widget_mut()
            .layout(&mut tree.children[0], renderer, limits)
    }
    fn operate(
        &mut self,
        tree: &mut Tree,
        layout: Layout<'_>,
        renderer: &Renderer,
        operation: &mut dyn Operation,
    ) {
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
        self.content.as_widget().draw(
            &tree.children[0],
            renderer,
            theme,
            style,
            layout,
            cursor,
            viewport,
        );
    }
    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &Renderer,
    ) -> mouse::Interaction {
        self.content.as_widget().mouse_interaction(
            &tree.children[0],
            layout,
            cursor,
            viewport,
            renderer,
        )
    }
    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut Tree,
        layout: Layout<'b>,
        renderer: &Renderer,
        viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, Message, Theme, Renderer>> {
        self.content.as_widget_mut().overlay(
            &mut tree.children[0],
            layout,
            renderer,
            viewport,
            translation,
        )
    }
}

// ── a scene's scroll ────────────────────────────────────────────────────

/// Scroll the scrollable `scroll` so the container `section` is at its
/// top (the reference shooter's `scrollIntoView({block: 'start'})`).
pub fn scroll_to_section(scroll: Id, section: Id) -> Task<Message> {
    use ewe::iced::advanced::widget::operation::{Outcome, Scrollable};
    struct Find {
        scroll: Id,
        section: Id,
        content_y: Option<f32>,
        section_y: Option<f32>,
    }
    impl Operation<f32> for Find {
        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation<f32>)) {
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
            _translation: Vector,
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
            ewe::iced::widget::scrollable::AbsoluteOffset {
                x: None,
                y: Some(y),
            },
        )
    })
}
