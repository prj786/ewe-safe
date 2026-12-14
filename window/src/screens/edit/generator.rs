//! Generator.svelte: the password generator, a panel right under the
//! password field (it pushes the form down, never covers it): characters or
//! words, a preview from the daemon's `generate` (ewe Safe's own generator,
//! never the window's), the dice for another one, "Use this password" to
//! fill the field. Esc closes it, not the editor ([`super::widgets::EscWithin`]).
//!
//! **The secret**: the preview is a [`Secret`] from the moment the reply is
//! read ([`crate::back::Generated`]). "Use this password" moves it into the
//! password field; closing the generator (or the editor, or a lock) wipes
//! it. 0.5.3's generator had no copy button (the icon beside the preview is
//! the dice) and the window never puts it on the clipboard: it leaves the
//! window only in the item's `add`/`edit`.

use ewe::iced::widget::{column, container, row};
use ewe::iced::{Background, Border};
use ewe::prelude::*;
use ewe::theme::{Container, Text as TextClass};
use ewe::widget::{Segment, Variant, button, icon_button, segmented, slider, switch};

use crate::app::Message;
use crate::back::{Generated, Reply};
use crate::cx::Cx;
use crate::parts::kit::{md, sm, xs};
use crate::secret::Secret;

/// The slider ranges (Generator.svelte's `LEN`, `WORDS`).
pub const LEN: (u64, u64) = (8, 64);
pub const WORDS: (u64, u64) = (3, 10);

/// Characters or words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Way {
    #[default]
    Chars,
    Words,
}

/// The generator's own state, while it is open.
#[derive(Debug)]
pub struct Gen {
    pub way: Way,
    pub length: u64,
    pub words: u64,
    pub digits: bool,
    pub symbols: bool,
    /// The preview.
    pub value: Secret,
    pub bits: u64,
    /// The roll whose answer counts (older ones land nowhere).
    pub roll: u64,
}

impl Gen {
    /// Opened: the length and word count from `[safe]`.
    pub fn new(cx: &Cx) -> Gen {
        let num = |k: &str, d: u64| {
            let v = cx.setting(k);
            v.as_u64()
                .or_else(|| v.as_f64().map(|f| f as u64))
                .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
                .unwrap_or(d)
        };
        Gen {
            way: Way::Chars,
            length: num("generator_length", 20),
            words: num("generator_words", 5),
            digits: true,
            symbols: true,
            value: Secret::default(),
            bits: 0,
            roll: 0,
        }
    }

    /// `generate`'s arguments for what is chosen: (length, words, no_symbols,
    /// no_digits).
    pub fn ask(&self) -> (Option<u64>, Option<u64>, bool, bool) {
        match self.way {
            Way::Chars => (Some(self.length), None, !self.symbols, !self.digits),
            Way::Words => (None, Some(self.words), false, false),
        }
    }
}

#[derive(Debug, Clone)]
pub enum Msg {
    Way(Way),
    Length(f32),
    Words(f32),
    Digits(bool),
    Symbols(bool),
    /// The dice: another one.
    Roll,
    /// `generate` answered roll `n` of editor opening `seq`.
    Rolled(u64, u64, Result<Generated, Reply>),
    Use,
    Close,
}

/// "Very strong" … "Weak", from the bits.
pub fn strength(bits: u64) -> &'static str {
    match bits {
        100.. => "Very strong",
        80.. => "Strong",
        60.. => "Good",
        40.. => "Fair",
        _ => "Weak",
    }
}

/// The foot's line: "Very strong · about 120 bits" (nothing before the first answer).
pub fn line(bits: u64) -> String {
    if bits == 0 {
        String::new()
    } else {
        format!("{} · about {bits} bits", strength(bits))
    }
}

/// `.ewe-popover.safe-gen`: `surface-overlay`, a subtle edge, `rounded`, no shadow.
fn panel_look() -> Container<'static> {
    Container::Custom(Box::new(|_| {
        let t = ewe::theme::tokens();
        ewe::iced::widget::container::Style {
            background: Some(Background::Color(ewe::theme::color(t.color.surface_overlay))),
            text_color: Some(ewe::theme::color(t.color.text_primary)),
            border: Border {
                color: ewe::theme::color(t.color.border_subtle),
                width: t.shape.border_1,
                radius: t.shape.rounded.into(),
            },
            ..Default::default()
        }
    }))
}

/// `.safe-gen__preview`: `surface-sunken`, a subtle edge, `primary` round.
fn preview_look() -> Container<'static> {
    Container::Custom(Box::new(|_| {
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
    }))
}

/// `.safe-gen__line`: the label, the slider, the number.
fn slide<'a>(
    label: &'static str,
    range: (u64, u64),
    value: u64,
    on: impl Fn(f32) -> Message + 'a,
) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    row![
        container(sm(label).class(TextClass::Secondary)).width(2.0 * s.control_md),
        // the slider's 20 px band (its thumb and halo) in the 16 px line
        // the label sets (`.safe-gen__line`)
        super::widgets::overhang(
            slider(range.0 as f32..=range.1 as f32, value as f32)
                .step(1.0)
                .on_change(on)
                .width(Length::Fill),
            0.0,
            (s.space_md + s.space_xs - s.line_s) / 2.0,
        ),
        container(
            ewe::typography::apply(ewe::iced::widget::text(value.to_string()), Type::MonoNumeric)
                .class(TextClass::Primary)
        )
        .width(s.control_md)
        .align_right(s.control_md),
    ]
    .spacing(s.space_s)
    .align_y(Alignment::Center)
    .into()
}

/// `.ewe-switch-row`: the label at the start, the switch at the end.
fn switch_row<'a>(label: &'static str, on: bool, f: fn(bool) -> Msg) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    row![
        md(label).class(TextClass::Primary).width(Length::Fill),
        switch(on).on_toggle(move |v| super::m(super::Msg::Gen(f(v)))),
    ]
    .spacing(s.space_md)
    .align_y(Alignment::Center)
    .into()
}

/// The panel under the password field.
pub fn view<'a>(g: &'a Gen) -> Element<'a, Message> {
    let t = ewe::theme::tokens();
    let s = t.size;
    // the 1 px edges are inside iced's boxes, outside CSS's
    let edge = t.shape.border_1;
    let gm = |msg: Msg| super::m(super::Msg::Gen(msg));
    let head = row![
        md("Generate a password")
            .font(crate::parts::kit::sans(ewe::iced::font::Weight::Semibold))
            .class(TextClass::Primary)
            .width(Length::Fill),
        super::widgets::overhang(
            icon_button("x", "Close the generator")
                .size(ControlSize::Sm)
                .on_press(gm(Msg::Close)),
            s.space_xs,
            s.space_xs
        ),
    ]
    .spacing(s.space_s)
    .align_y(Alignment::Center);
    let kind = segmented(
        vec![
            Segment::new(Way::Chars, "Characters"),
            Segment::new(Way::Words, "Words"),
        ],
        g.way,
    )
    .on_change(move |w| gm(Msg::Way(w)))
    .size(ControlSize::Sm)
    .block(true);
    let preview = container(
        row![
            ewe::typography::apply(ewe::iced::widget::text(g.value.expose()), Type::Mono)
                .size(s.font_md)
                .line_height(ewe::iced::Pixels(s.line_md))
                .class(TextClass::Primary)
                .width(Length::Fill),
            icon_button("dices", "Another password")
                .size(ControlSize::Sm)
                .on_press(gm(Msg::Roll)),
        ]
        .spacing(s.space_s)
        .align_y(Alignment::Center),
    )
    .padding(s.space_s + s.space_xs + edge)
    .width(Length::Fill)
    .class(preview_look());
    let mut body = column![head, kind, preview].spacing(s.space_s + s.space_xs);
    match g.way {
        Way::Chars => {
            body = body.push(slide("Length", LEN, g.length, move |v| {
                gm(Msg::Length(v))
            }));
            body = body.push(
                row![
                    switch_row("Digits", g.digits, Msg::Digits),
                    switch_row("Symbols", g.symbols, Msg::Symbols),
                ]
                .spacing(s.space_md),
            );
        }
        Way::Words => {
            body = body.push(slide("Words", WORDS, g.words, move |v| gm(Msg::Words(v))));
        }
    }
    let use_it = button("Use this password")
        .icon("check")
        .variant(Variant::Secondary)
        .size(ControlSize::Sm)
        .on_press_maybe((!g.value.is_empty()).then(|| gm(Msg::Use)));
    body = body.push(
        row![
            xs(line(g.bits)).class(TextClass::Muted).width(Length::Fill),
            use_it
        ]
        .spacing(s.space_s)
        .align_y(Alignment::Start),
    );
    let panel = container(body)
        .padding(s.space_s + s.space_xs + edge)
        .width(Length::Fill)
        .class(panel_look());
    super::widgets::esc_within(panel, gm(Msg::Close)).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_strength_words_follow_the_bits() {
        assert_eq!(line(0), "");
        assert_eq!(line(120), "Very strong · about 120 bits");
        assert_eq!(line(116), "Very strong · about 116 bits");
        assert_eq!(line(65), "Good · about 65 bits");
        assert_eq!(line(48), "Fair · about 48 bits");
        assert_eq!(strength(80), "Strong");
        assert_eq!(strength(39), "Weak");
    }
}
