//! Three small layouts the editor needs that iced and libewe don't have:
//!
//! - [`Sticky`]: Save and Cancel in view at the foot of a long form
//!   (`.safe-formfoot`: `position: sticky; bottom`, and `min-height: 100%`
//!   with `margin-top: auto` for a short one). The foot takes its place
//!   after the form, but is drawn with its bottom on the bottom of the
//!   scroll area it sits in, over the form; the form gets no pointer where
//!   the foot is drawn.
//! - [`Flow`]: chips and a text field that wrap (`.ewe-input--chips`:
//!   `flex-wrap`, the field `flex: 1` with a minimum width).
//! - [`EscWithin`]: Esc closes the generator, not the editor, while the
//!   focus (or the last press) is inside it (Generator.svelte's `keys`).

use ewe::iced::advanced::layout::{self, Layout};
use ewe::iced::advanced::widget::operation::{Focusable, Operation};
use ewe::iced::advanced::widget::{Id, Tree, Widget, tree};
use ewe::iced::advanced::{Clipboard, Renderer as _, Shell, mouse, overlay, renderer};
use ewe::iced::keyboard::{self, key::Named};
use ewe::iced::{Event, Length, Point, Rectangle, Size, Vector};
use ewe::prelude::*;

use crate::app::Message;

type Renderer = ewe::iced::Renderer;

// ── Sticky ──────────────────────────────────────────────────────────────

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

    fn layout(&mut self, tree: &mut Tree, renderer: &Renderer, limits: &layout::Limits) -> layout::Node {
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
        self.kids[0]
            .as_widget()
            .draw(&tree.children[0], renderer, theme, style, fl, form_cursor, viewport);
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
        self.kids[0]
            .as_widget()
            .mouse_interaction(&tree.children[0], fl, cursor, viewport, renderer)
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
            for ((el, t), l) in self.kids.iter_mut().zip(tree.children.iter_mut()).zip(&kids) {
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
        overlay::from_children(&mut self.kids, tree, layout, renderer, viewport, translation)
    }
}

impl<'a> From<Sticky<'a>> for Element<'a, Message> {
    fn from(s: Sticky<'a>) -> Self {
        Element::new(s)
    }
}

// ── Flow ────────────────────────────────────────────────────────────────

/// Children in a line that wraps, `gap` apart; the last one takes what is
/// left of its line, or a line of its own when less than `min` is left.
pub struct Flow<'a> {
    kids: Vec<Element<'a, Message>>,
    gap: f32,
    min: f32,
}

pub fn flow<'a>(kids: Vec<Element<'a, Message>>, gap: f32, min: f32) -> Flow<'a> {
    Flow { kids, gap, min }
}

impl Widget<Message, Theme, Renderer> for Flow<'_> {
    fn size(&self) -> Size<Length> {
        Size::new(Length::Fill, Length::Shrink)
    }

    fn children(&self) -> Vec<Tree> {
        self.kids.iter().map(Tree::new).collect()
    }

    fn diff(&self, tree: &mut Tree) {
        tree.diff_children(&self.kids);
    }

    fn layout(&mut self, tree: &mut Tree, renderer: &Renderer, limits: &layout::Limits) -> layout::Node {
        let w = limits.max().width;
        let n = self.kids.len();
        // (node, line)
        let mut placed: Vec<(layout::Node, usize)> = Vec::with_capacity(n);
        let (mut x, mut line) = (0.0_f32, 0_usize);
        for (i, (el, t)) in self.kids.iter_mut().zip(tree.children.iter_mut()).enumerate() {
            let last = i + 1 == n;
            let node = if last {
                let left = w - x;
                if x > 0.0 && left < self.min {
                    line += 1;
                    x = 0.0;
                }
                let lw = (w - x).max(0.0);
                let l = layout::Limits::new(Size::new(lw, 0.0), Size::new(lw, f32::INFINITY));
                el.as_widget_mut().layout(t, renderer, &l)
            } else {
                let l = layout::Limits::new(Size::ZERO, Size::new(w, f32::INFINITY));
                let node = el.as_widget_mut().layout(t, renderer, &l);
                if x > 0.0 && x + node.size().width > w {
                    line += 1;
                    x = 0.0;
                }
                node
            };
            let nw = node.size().width;
            placed.push((node.move_to(Point::new(x, 0.0)), line));
            x += nw + self.gap;
        }
        // each line as tall as its tallest, its children centred in it
        let lines = placed.last().map_or(0, |(_, l)| l + 1);
        let mut heights = vec![0.0_f32; lines];
        for (node, l) in &placed {
            heights[*l] = heights[*l].max(node.size().height);
        }
        let mut tops = Vec::with_capacity(lines);
        let mut y = 0.0;
        for h in &heights {
            tops.push(y);
            y += h + self.gap;
        }
        let total = if lines == 0 { 0.0 } else { y - self.gap };
        let nodes = placed
            .into_iter()
            .map(|(node, l)| {
                let at = node.bounds().position();
                let dy = (heights[l] - node.size().height) / 2.0;
                node.move_to(Point::new(at.x, tops[l] + dy))
            })
            .collect();
        layout::Node::with_children(Size::new(w, total), nodes)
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
        for ((el, t), l) in self.kids.iter().zip(&tree.children).zip(layout.children()) {
            el.as_widget()
                .draw(t, renderer, theme, style, l, cursor, viewport);
        }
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
        for ((el, t), l) in self
            .kids
            .iter_mut()
            .zip(tree.children.iter_mut())
            .zip(layout.children())
        {
            el.as_widget_mut()
                .update(t, event, l, cursor, renderer, clipboard, shell, viewport);
        }
    }

    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &Renderer,
    ) -> mouse::Interaction {
        self.kids
            .iter()
            .zip(&tree.children)
            .zip(layout.children())
            .map(|((el, t), l)| {
                el.as_widget()
                    .mouse_interaction(t, l, cursor, viewport, renderer)
            })
            .max()
            .unwrap_or_default()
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
            for ((el, t), l) in self.kids.iter_mut().zip(tree.children.iter_mut()).zip(&kids) {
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
        overlay::from_children(&mut self.kids, tree, layout, renderer, viewport, translation)
    }
}

impl<'a> From<Flow<'a>> for Element<'a, Message> {
    fn from(f: Flow<'a>) -> Self {
        Element::new(f)
    }
}

// ── EscWithin ───────────────────────────────────────────────────────────

/// `content` whose Esc is its own while the focus is inside it, or the last
/// press landed inside it (a browser focuses a pressed button; libewe's
/// controls don't take the focus on a click).
pub struct EscWithin<'a> {
    content: Element<'a, Message>,
    on_esc: Message,
}

pub fn esc_within<'a>(content: impl Into<Element<'a, Message>>, on_esc: Message) -> EscWithin<'a> {
    EscWithin {
        content: content.into(),
        on_esc,
    }
}

#[derive(Default)]
struct Inside(bool);

/// Is any control inside focused?
#[derive(Default)]
struct AnyFocused(bool);

impl Operation for AnyFocused {
    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
        operate(self);
    }
    fn focusable(&mut self, _id: Option<&Id>, _b: Rectangle, state: &mut dyn Focusable) {
        if state.is_focused() {
            self.0 = true;
        }
    }
}

impl Widget<Message, Theme, Renderer> for EscWithin<'_> {
    fn size(&self) -> Size<Length> {
        self.content.as_widget().size()
    }

    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<Inside>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(Inside::default())
    }

    fn children(&self) -> Vec<Tree> {
        vec![Tree::new(&self.content)]
    }

    fn diff(&self, tree: &mut Tree) {
        tree.diff_children(std::slice::from_ref(&self.content));
    }

    fn layout(&mut self, tree: &mut Tree, renderer: &Renderer, limits: &layout::Limits) -> layout::Node {
        let node = self
            .content
            .as_widget_mut()
            .layout(&mut tree.children[0], renderer, limits);
        let size = node.size();
        layout::Node::with_children(size, vec![node])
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
        if let Some(l) = layout.children().next() {
            self.content
                .as_widget()
                .draw(&tree.children[0], renderer, theme, style, l, cursor, viewport);
        }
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
        let Some(l) = layout.children().next() else {
            return;
        };
        match event {
            Event::Mouse(mouse::Event::ButtonPressed(_)) => {
                tree.state.downcast_mut::<Inside>().0 = cursor.is_over(layout.bounds());
            }
            Event::Keyboard(keyboard::Event::KeyPressed { key, modifiers, .. })
                if *key == keyboard::Key::Named(Named::Escape) && modifiers.is_empty() =>
            {
                let mut f = AnyFocused::default();
                self.content
                    .as_widget_mut()
                    .operate(&mut tree.children[0], l, renderer, &mut f);
                if f.0 || tree.state.downcast_ref::<Inside>().0 {
                    tree.state.downcast_mut::<Inside>().0 = false;
                    shell.publish(self.on_esc.clone());
                    shell.capture_event();
                    return;
                }
            }
            _ => {}
        }
        self.content.as_widget_mut().update(
            &mut tree.children[0],
            event,
            l,
            cursor,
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
        layout.children().next().map_or(mouse::Interaction::None, |l| {
            self.content
                .as_widget()
                .mouse_interaction(&tree.children[0], l, cursor, viewport, renderer)
        })
    }

    fn operate(
        &mut self,
        tree: &mut Tree,
        layout: Layout<'_>,
        renderer: &Renderer,
        operation: &mut dyn Operation,
    ) {
        if let Some(l) = layout.children().next() {
            self.content
                .as_widget_mut()
                .operate(&mut tree.children[0], l, renderer, operation);
        }
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut Tree,
        layout: Layout<'b>,
        renderer: &Renderer,
        viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, Message, Theme, Renderer>> {
        let l = layout.children().next()?;
        self.content.as_widget_mut().overlay(
            &mut tree.children[0],
            l,
            renderer,
            viewport,
            translation,
        )
    }
}

impl<'a> From<EscWithin<'a>> for Element<'a, Message> {
    fn from(e: EscWithin<'a>) -> Self {
        Element::new(e)
    }
}

// ── Overhang ────────────────────────────────────────────────────────────

/// `content` laid out `x` smaller at either side and `y` at the top and
/// the bottom than it is drawn (a CSS negative margin:
/// `.ewe-popover__head .ewe-iconbtn { margin: -space-xs }`; a 20 px slider
/// in a 16 px line).
pub struct Overhang<'a> {
    content: Element<'a, Message>,
    x: f32,
    y: f32,
}

pub fn overhang<'a>(content: impl Into<Element<'a, Message>>, x: f32, y: f32) -> Overhang<'a> {
    Overhang {
        content: content.into(),
        x,
        y,
    }
}

impl Widget<Message, Theme, Renderer> for Overhang<'_> {
    fn size(&self) -> Size<Length> {
        self.content.as_widget().size()
    }

    fn children(&self) -> Vec<Tree> {
        vec![Tree::new(&self.content)]
    }

    fn diff(&self, tree: &mut Tree) {
        tree.diff_children(std::slice::from_ref(&self.content));
    }

    fn layout(&mut self, tree: &mut Tree, renderer: &Renderer, limits: &layout::Limits) -> layout::Node {
        let (x, y) = (self.x, self.y);
        let max = limits.max();
        let grown = layout::Limits::new(Size::ZERO, Size::new(max.width + 2.0 * x, max.height + 2.0 * y));
        let node = self
            .content
            .as_widget_mut()
            .layout(&mut tree.children[0], renderer, &grown)
            .move_to(Point::new(-x, -y));
        let s = node.size();
        layout::Node::with_children(
            Size::new((s.width - 2.0 * x).max(0.0), (s.height - 2.0 * y).max(0.0)),
            vec![node],
        )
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
        if let Some(l) = layout.children().next() {
            self.content
                .as_widget()
                .draw(&tree.children[0], renderer, theme, style, l, cursor, viewport);
        }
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
        if let Some(l) = layout.children().next() {
            self.content.as_widget_mut().update(
                &mut tree.children[0],
                event,
                l,
                cursor,
                renderer,
                clipboard,
                shell,
                viewport,
            );
        }
    }

    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &Renderer,
    ) -> mouse::Interaction {
        layout.children().next().map_or(mouse::Interaction::None, |l| {
            self.content
                .as_widget()
                .mouse_interaction(&tree.children[0], l, cursor, viewport, renderer)
        })
    }

    fn operate(
        &mut self,
        tree: &mut Tree,
        layout: Layout<'_>,
        renderer: &Renderer,
        operation: &mut dyn Operation,
    ) {
        if let Some(l) = layout.children().next() {
            self.content
                .as_widget_mut()
                .operate(&mut tree.children[0], l, renderer, operation);
        }
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut Tree,
        layout: Layout<'b>,
        renderer: &Renderer,
        viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, Message, Theme, Renderer>> {
        let l = layout.children().next()?;
        self.content
            .as_widget_mut()
            .overlay(&mut tree.children[0], l, renderer, viewport, translation)
    }
}

impl<'a> From<Overhang<'a>> for Element<'a, Message> {
    fn from(o: Overhang<'a>) -> Self {
        Element::new(o)
    }
}
