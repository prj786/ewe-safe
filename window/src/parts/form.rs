//! `.safe-formfoot`: Save and Cancel at the foot of a form in the item
//! column — the editor of every kind and a new SSH key (0.5.3's ItemEdit and
//! SshKeyNew share the class). `position: sticky; bottom` keeps the foot in
//! view under a long form, and `min-height: 100%` with `margin-top: auto`
//! puts it at the column's bottom under a short one: [`Sticky`] lays the
//! foot out after the form but draws it with its bottom on the bottom of the
//! scroll area it sits in, over the form (the form gets no pointer where the
//! foot is drawn).

use ewe::iced::advanced::layout::{self, Layout};
use ewe::iced::advanced::widget::{Operation, Tree, Widget};
use ewe::iced::advanced::{Clipboard, Renderer as _, Shell, mouse, overlay, renderer};
use ewe::iced::widget::{column, container, row, rule, space};
use ewe::iced::{Background, Event, Length, Point, Rectangle, Size, Vector};
use ewe::prelude::*;
use ewe::theme::Container;

use crate::app::Message;

type Renderer = ewe::iced::Renderer;

/// `body` and its foot of `buttons` (at the end, `space-s` apart), at most
/// `max` wide: the foot's `surface-raised` with a subtle line on top, kept
/// at the bottom of the item column.
pub fn with_foot<'a>(
    body: impl Into<Element<'a, Message>>,
    buttons: Vec<Element<'a, Message>>,
    max: f32,
) -> Element<'a, Message> {
    let t = ewe::theme::tokens();
    let s = t.size;
    // the foot's padding under the buttons reaches into the item column's
    // own bottom padding (the CSS's negative margin)
    let under = s.space_md + s.space_xs;
    let mut line = row![space().width(Length::Fill)]
        .spacing(s.space_s)
        .align_y(Alignment::Center);
    for b in buttons {
        line = line.push(b);
    }
    let buttons = container(line)
        .padding(Padding {
            top: s.space_s + s.space_xs,
            right: 0.0,
            bottom: under,
            left: 0.0,
        })
        .width(Length::Fill);
    let foot = container(
        container(column![
            rule::horizontal(t.shape.border_1).class(ewe::theme::Divider::Subtle),
            buttons
        ])
        .width(Length::Fill)
        .class(foot_look()),
    )
    .max_width(max)
    .width(Length::Fill);
    sticky(body, foot, s.space_md, under).into()
}

/// `.safe-formfoot`: the pane's own `surface-raised`.
fn foot_look() -> Container<'static> {
    Container::Custom(Box::new(|_| {
        let t = ewe::theme::tokens();
        ewe::iced::widget::container::Style {
            background: Some(Background::Color(ewe::theme::color(t.color.surface_raised))),
            text_color: Some(ewe::theme::color(t.color.text_primary)),
            ..Default::default()
        }
    }))
}

/// The form, then the foot `gap` under it; the foot's last `under` pixels
/// reach into the scroll area's own bottom padding (the CSS's negative
/// margin), so the widget is that much shorter than its two parts.
pub struct Sticky<'a> {
    kids: [Element<'a, Message>; 2],
    gap: f32,
    under: f32,
}

pub fn sticky<'a>(
    form: impl Into<Element<'a, Message>>,
    foot: impl Into<Element<'a, Message>>,
    gap: f32,
    under: f32,
) -> Sticky<'a> {
    Sticky {
        kids: [form.into(), foot.into()],
        gap,
        under,
    }
}

impl Sticky<'_> {
    /// How far the foot is drawn from where it was laid out: its bottom on
    /// the bottom of what shows.
    fn shift(foot: Rectangle, viewport: &Rectangle) -> f32 {
        (viewport.y + viewport.height) - (foot.y + foot.height)
    }

    fn drawn(foot: Rectangle, shift: f32) -> Rectangle {
        Rectangle {
            y: foot.y + shift,
            ..foot
        }
    }
}

impl Widget<Message, Theme, Renderer> for Sticky<'_> {
    fn size(&self) -> Size<Length> {
        Size::new(Length::Fill, Length::Shrink)
    }

    fn children(&self) -> Vec<Tree> {
        self.kids.iter().map(Tree::new).collect()
    }

    fn diff(&self, tree: &mut Tree) {
        tree.diff_children(&self.kids);
    }

    fn layout(
        &mut self,
        tree: &mut Tree,
        renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        let w = limits.max().width;
        let inner = layout::Limits::new(Size::ZERO, Size::new(w, f32::INFINITY));
        let [form, foot] = &mut self.kids;
        let form = form
            .as_widget_mut()
            .layout(&mut tree.children[0], renderer, &inner);
        let fh = form.size().height;
        let foot = foot
            .as_widget_mut()
            .layout(&mut tree.children[1], renderer, &inner)
            .move_to(Point::new(0.0, fh + self.gap));
        let h = (fh + self.gap + foot.size().height - self.under).max(fh);
        layout::Node::with_children(Size::new(w, h), vec![form, foot])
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
        let mut kids = layout.children();
        let (Some(fl), Some(tl)) = (kids.next(), kids.next()) else {
            return;
        };
        let shift = Self::shift(tl.bounds(), viewport);
        let drawn = Self::drawn(tl.bounds(), shift);
        let form_cursor = if cursor.is_over(drawn) {
            mouse::Cursor::Unavailable
        } else {
            cursor
        };
        self.kids[0].as_widget().draw(
            &tree.children[0],
            renderer,
            theme,
            style,
            fl,
            form_cursor,
            viewport,
        );
        let foot_cursor = cursor + Vector::new(0.0, -shift);
        let foot_viewport = Rectangle {
            y: viewport.y - shift,
            ..*viewport
        };
        // a layer of its own: the form's text is drawn after its quads, so
        // in one layer it would show through the foot
        renderer.with_layer(drawn, |r| {
            r.with_translation(Vector::new(0.0, shift), |r| {
                self.kids[1].as_widget().draw(
                    &tree.children[1],
                    r,
                    theme,
                    style,
                    tl,
                    foot_cursor,
                    &foot_viewport,
                );
            });
        });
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
        let mut kids = layout.children();
        let (Some(fl), Some(tl)) = (kids.next(), kids.next()) else {
            return;
        };
        let shift = Self::shift(tl.bounds(), viewport);
        let drawn = Self::drawn(tl.bounds(), shift);
        let foot_viewport = Rectangle {
            y: viewport.y - shift,
            ..*viewport
        };
        let [form, foot] = &mut self.kids;
        foot.as_widget_mut().update(
            &mut tree.children[1],
            event,
            tl,
            cursor + Vector::new(0.0, -shift),
            renderer,
            clipboard,
            shell,
            &foot_viewport,
        );
        if shell.is_event_captured() {
            return;
        }
        let form_cursor = if cursor.is_over(drawn) {
            mouse::Cursor::Unavailable
        } else {
            cursor
        };
        form.as_widget_mut().update(
            &mut tree.children[0],
            event,
            fl,
            form_cursor,
            renderer,
            clipboard,
            shell,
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
        let mut kids = layout.children();
        let (Some(fl), Some(tl)) = (kids.next(), kids.next()) else {
            return mouse::Interaction::None;
        };
        let shift = Self::shift(tl.bounds(), viewport);
        if cursor.is_over(Self::drawn(tl.bounds(), shift)) {
            let foot_viewport = Rectangle {
                y: viewport.y - shift,
                ..*viewport
            };
            return self.kids[1].as_widget().mouse_interaction(
                &tree.children[1],
                tl,
                cursor + Vector::new(0.0, -shift),
                &foot_viewport,
                renderer,
            );
        }
        self.kids[0].as_widget().mouse_interaction(
            &tree.children[0],
            fl,
            cursor,
            viewport,
            renderer,
        )
    }

    fn operate(
        &mut self,
        tree: &mut Tree,
        layout: Layout<'_>,
        renderer: &Renderer,
        operation: &mut dyn Operation,
    ) {
        let kids: Vec<Layout<'_>> = layout.children().collect();
        operation.container(None, layout.bounds());
        operation.traverse(&mut |op| {
            for ((el, t), l) in self
                .kids
                .iter_mut()
                .zip(tree.children.iter_mut())
                .zip(&kids)
            {
                el.as_widget_mut().operate(t, *l, renderer, op);
            }
        });
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut Tree,
        layout: Layout<'b>,
        renderer: &Renderer,
        viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, Message, Theme, Renderer>> {
        overlay::from_children(
            &mut self.kids,
            tree,
            layout,
            renderer,
            viewport,
            translation,
        )
    }
}

impl<'a> From<Sticky<'a>> for Element<'a, Message> {
    fn from(s: Sticky<'a>) -> Self {
        Element::new(s)
    }
}
