//! The editor's looks (ItemEdit.svelte's markup, app.css' `.safe-editor`,
//! `.safe-form`, `.safe-pwrow`, `.safe-pair`, `.safe-formfoot`): the head,
//! the fields of each kind, the chips of websites, apps and tags, the
//! generator under the password, and Save and Cancel at the foot.

use std::borrow::Cow;
use std::sync::OnceLock;

use ewe::iced::widget::{Column, button as iced_button, column, container, row, rule, space, text_input};
use ewe::iced::{Background, Border, Pixels};
use ewe::prelude::*;
use ewe::theme::{Container, Text as TextClass};
use ewe::typography::styled;
use ewe::widget::{menu, menu_item};
use ewe::widget::{Variant, badge, button, field, select, text_field};

use super::{Msg, NotesEdit, PARTS, State, card_facts, countries, generator, m, widgets};
use crate::app::Message;
use crate::back::Kind;
use crate::cx::Cx;
use crate::format;
use crate::parts::kit::{self, md, sm, xs};
use crate::secret::Secret;

/// A select's choice: what it sends, what it says.
#[derive(Debug, Clone, PartialEq)]
pub struct Opt {
    pub id: Cow<'static, str>,
    pub label: Cow<'static, str>,
}

impl std::fmt::Display for Opt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.label)
    }
}

/// "—", then every country by name.
fn country_opts() -> &'static [Opt] {
    static LIST: OnceLock<Vec<Opt>> = OnceLock::new();
    LIST.get_or_init(|| {
        let mut v = vec![Opt {
            id: Cow::Borrowed(""),
            label: Cow::Borrowed("—"),
        }];
        v.extend(countries().iter().map(|(c, n)| Opt {
            id: Cow::Borrowed(c),
            label: Cow::Borrowed(n),
        }));
        v
    })
}

/// The kind's word (ItemEdit.svelte's `NAMES`).
fn noun(kind: Kind) -> &'static str {
    match kind {
        Kind::Login => "login",
        Kind::Note => "note",
        Kind::SshKey => "SSH key",
        Kind::Card => "card",
        Kind::Address => "address",
        Kind::Other => "item",
    }
}

/// `.ewe-input--chips`: the input box (sunken, `border-strong`, `primary`
/// round), chips that wrap.
fn chips_look() -> Container<'static> {
    Container::Custom(Box::new(|_| {
        let t = ewe::theme::tokens();
        ewe::iced::widget::container::Style {
            background: Some(Background::Color(ewe::theme::color(t.color.surface_sunken))),
            text_color: Some(ewe::theme::color(t.color.text_primary)),
            border: Border {
                color: ewe::theme::color(t.color.border_strong),
                width: t.shape.border_1,
                radius: t.shape.primary.into(),
            },
            ..Default::default()
        }
    }))
}

/// `.ewe-input .ewe-tag`: a small pill with a `border-strong` edge.
fn chip_look() -> Container<'static> {
    Container::Custom(Box::new(|_| {
        let t = ewe::theme::tokens();
        ewe::iced::widget::container::Style {
            text_color: Some(ewe::theme::color(t.color.text_secondary)),
            border: Border {
                color: ewe::theme::color(t.color.border_strong),
                width: t.shape.border_1,
                radius: t.shape.full.into(),
            },
            ..Default::default()
        }
    }))
}

/// A chosen value in a chips box (`.ewe-tag--removable`): its words, an
/// optional glyph, and an `x` (an `.ewe-link`, `accent-text`) that removes it.
fn chip<'a>(glyph: Option<&'static str>, words: String, remove: Message, name: String) -> Element<'a, Message> {
    let t = ewe::theme::tokens();
    let s = t.size;
    let edge = t.shape.border_1;
    let mut r = row![].spacing(s.space_xxs).align_y(Alignment::Center);
    if let Some(g) = glyph {
        r = r.push(icon(g).px(s.icon_xs).class(TextClass::Secondary));
    }
    r = r.push(
        xs(words)
            .font(kit::sans(ewe::iced::font::Weight::Medium))
            .class(TextClass::Secondary)
            .wrapping(ewe::iced::widget::text::Wrapping::None),
    );
    let x = iced_button(icon("x").px(s.icon_xs).class(TextClass::Accent))
        .padding(Padding::ZERO)
        .on_press(remove.clone())
        .class(ewe::theme::Button::Link { quiet: false });
    r = r.push(
        ewe::focus::focusable(x)
            .on_activate(remove)
            .radius(t.shape.border_2),
    );
    let _ = name;
    container(r)
        .padding(Padding {
            top: 0.0,
            right: s.space_xxs,
            bottom: 0.0,
            left: s.space_xs,
        })
        .center_y(s.control_md - 3.0 * s.space_xs + 2.0 * edge)
        .class(chip_look())
        .into()
}

/// The text box at the end of a chips box (`.ewe-input__text`: a bare input
/// in the box's own font, `flex: 1`, at least `control-2xl` wide).
fn chip_input<'a>(placeholder: &'static str, value: &str, on: fn(String) -> Msg, submit: Msg) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    text_input(placeholder, value)
        .on_input(move |v| m(on(v)))
        .on_submit(m(submit))
        .size(s.font_md)
        .line_height(Pixels(s.line_md))
        .padding(Padding::from([0.0, s.space_xxs]))
        .font(ewe::font::SANS)
        .width(Length::Fill)
        .class(ewe::theme::TextField::Bare)
        .into()
}

/// The chips box around `kids` (the last one fills its line).
fn chips_box<'a>(kids: Vec<Element<'a, Message>>) -> Element<'a, Message> {
    let t = ewe::theme::tokens();
    let s = t.size;
    let edge = t.shape.border_1;
    let inner = s.control_md - 2.0 * (s.space_xxs + edge);
    // a min-height strut in a row of its own (a strut adds a row's spacing)
    let body = row![
        space().height(inner),
        widgets::flow(kids, s.space_xxs, s.control_2xl)
    ]
    .align_y(Alignment::Center);
    container(body)
        .padding(Padding::from([s.space_xxs + edge, s.space_xs + edge]))
        .width(Length::Fill)
        .class(chips_look())
        .into()
}

/// A secret field: dots until its eye is pressed.
fn secret_field<'a>(
    placeholder: &'static str,
    value: &'a Secret,
    shown: bool,
    on: fn(Secret) -> Msg,
    toggle: Msg,
    names: (&'static str, &'static str),
) -> ewe::widget::TextField<'a, Message> {
    text_field(placeholder, value.expose())
        .mono(true)
        .secure(!shown)
        .on_input(move |v| m(on(Secret::new(v))))
        .on_submit(m(Msg::Save))
        .trailing_action(
            if shown { "eye-off" } else { "eye" },
            if shown { names.1 } else { names.0 },
            m(toggle),
        )
}

/// Two fields side by side (`.safe-pair`).
fn pair<'a>(a: impl Into<Element<'a, Message>>, b: impl Into<Element<'a, Message>>) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    row![
        container(a).width(Length::FillPortion(1)),
        container(b).width(Length::FillPortion(1))
    ]
    .spacing(s.space_s + s.space_xs)
    .align_y(Alignment::Start)
    .into()
}

/// A plain text field with its label.
fn plain<'a>(
    label: &'static str,
    placeholder: &'static str,
    value: &'a str,
    on: impl Fn(String) -> Msg + 'a,
) -> ewe::widget::TextField<'a, Message> {
    text_field(placeholder, value)
        .label(label)
        .on_input(move |v| m(on(v)))
        .on_submit(m(Msg::Save))
}

/// A line under a field in a tone, with its glyph (`.ewe-field__helper`).
fn helper<'a>(glyph: &'static str, words: String, tone: Tone) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    row![
        icon(glyph).px(s.line_xs).class(TextClass::Tone(tone)),
        xs(words).class(TextClass::Tone(tone)).width(Length::Fill)
    ]
    .spacing(s.space_xs)
    .align_y(Alignment::Start)
    .into()
}

fn card_fields<'a>(st: &'a State, cols: &mut Vec<Element<'a, Message>>) {
    let s = ewe::theme::tokens().size;
    let (brand_now, warning, _) = card_facts(st);
    let mut head = row![styled(Type::Label, "Card number").class(TextClass::Primary)]
        .spacing(s.space_s)
        .align_y(Alignment::Center);
    if !brand_now.is_empty() {
        head = head.push(space().width(Length::Fill));
        head = head.push(badge(format::brand_name(brand_now)).tone(Tone::Accent));
    }
    let number = secret_field(
        "1234 5678 9012 3456",
        &st.number,
        st.show_number,
        Msg::Number,
        Msg::ToggleNumber,
        ("Show the number", "Hide the number"),
    )
    .icon("credit-card");
    let mut c = column![head, number].spacing(s.space_xs);
    if !warning.is_empty() {
        c = c.push(helper(
            "triangle-alert",
            format!("{warning} ewe Safe saves it anyway."),
            Tone::Warning,
        ));
    }
    cols.push(c.into());
    let expiry = text_field("MM/YY", st.expiry.as_str())
        .label("Expiry date")
        .mono(true)
        .on_input(|v| m(Msg::Expiry(v)))
        .on_submit(m(Msg::Save));
    let code = secret_field(
        "CVC",
        &st.code,
        st.show_code,
        Msg::Code,
        Msg::ToggleCode,
        ("Show the code", "Hide the code"),
    )
    .label("Security code");
    cols.push(pair(expiry, code));
    let holder = plain("Name on card", "", &st.holder, Msg::Holder);
    let pin = secret_field("", &st.pin, st.show_pin, Msg::Pin, Msg::TogglePin, ("Show the PIN", "Hide the PIN"))
        .label("PIN")
        .optional(true);
    cols.push(pair(holder, pin));
    let d = super::digits_of(st.number.expose());
    let from = if d.is_empty() {
        "From the number".to_string()
    } else {
        format!("From the number ({})", format::brand_name(format::brand_of(&d)))
    };
    let mut opts = vec![Opt {
        id: Cow::Borrowed(""),
        label: Cow::Owned(from),
    }];
    opts.extend(format::BRANDS.iter().map(|(id, n)| Opt {
        id: Cow::Borrowed(id),
        label: Cow::Borrowed(n),
    }));
    let chosen = opts.iter().find(|o| o.id == st.brand.as_str()).cloned();
    cols.push(
        select(opts, chosen)
            .label("Brand")
            .on_change(|o: Opt| m(Msg::Brand(o.id.into_owned())))
            .into(),
    );
}

fn address_fields<'a>(st: &'a State, cols: &mut Vec<Element<'a, Message>>) {
    let a = &st.addr;
    let part = |n: usize, label: &'static str, ph: &'static str, optional: bool| {
        text_field(ph, a[n].as_str())
            .label(label)
            .optional(optional)
            .on_input(move |v| m(Msg::Part(n, v)))
            .on_submit(m(Msg::Save))
    };
    cols.push(part(0, "Full name", "", false).into());
    cols.push(part(1, "Organization", "", true).into());
    cols.push(part(2, "Address line 1", "Street and number", false).into());
    cols.push(part(3, "Address line 2", "Flat, floor, building", true).into());
    cols.push(pair(part(4, "City", "", false), part(6, "Postal code", "", false).mono(true)));
    let code = a[7].as_str();
    let mut opts: Cow<'static, [Opt]> = Cow::Borrowed(country_opts());
    if !code.is_empty() && !opts.iter().any(|o| o.id == code) {
        let mut v = opts.into_owned();
        v.insert(
            1,
            Opt {
                id: Cow::Owned(code.to_string()),
                label: Cow::Owned(format::country_name(code)),
            },
        );
        opts = Cow::Owned(v);
    }
    let chosen = opts.iter().find(|o| o.id == code).cloned();
    let country = select(opts, chosen)
        .label("Country")
        .on_change(|o: Opt| m(Msg::Part(7, o.id.into_owned())));
    cols.push(pair(part(5, "Region", "State, province", true), country));
    cols.push(pair(part(8, "Phone", "", true), part(9, "Email", "", true)));
    debug_assert_eq!(PARTS[7], "country");
}

fn login_fields<'a>(st: &'a State, cols: &mut Vec<Element<'a, Message>>) {
    let s = ewe::theme::tokens().size;
    cols.push(plain("Username", "", &st.username, Msg::Username).into());
    let pw = secret_field(
        "",
        &st.password,
        st.show_pw,
        Msg::Password,
        Msg::TogglePassword,
        ("Show password", "Hide password"),
    )
    .label("Password")
    .id(super::password_id());
    let generate = button("Generate")
        .icon("dices")
        .variant(Variant::Secondary)
        .on_press(m(Msg::ToggleGen));
    cols.push(
        row![
            container(pw).width(Length::Fill),
            column![space().height(s.line_s + s.space_xs), generate]
        ]
        .spacing(s.space_s)
        .align_y(Alignment::Start)
        .into(),
    );
    if let Some(g) = &st.pwgen {
        cols.push(generator::view(g));
    }
    // websites
    let mut kids: Vec<Element<'a, Message>> = st
        .urls
        .iter()
        .map(|u| {
            chip(
                None,
                format::bare_url(u).to_string(),
                m(Msg::RemoveUrl(u.to_string())),
                format!("Remove {u}"),
            )
        })
        .collect();
    kids.push(chip_input("Add a website", &st.url_text, Msg::UrlText, Msg::AddUrl));
    cols.push(field(chips_box(kids)).label("Websites").into());
    // apps for Super+P
    let mut kids: Vec<Element<'a, Message>> = st
        .apps
        .iter()
        .map(|a| {
            chip(
                Some("app-window"),
                a.clone(),
                m(Msg::RemoveApp(a.clone())),
                format!("Remove {a}"),
            )
        })
        .collect();
    let pick = iced_button(md("Pick a window…").class(TextClass::Muted))
        .padding(Padding::ZERO)
        .on_press(m(Msg::Pick))
        .class(ewe::theme::Button::Link { quiet: false });
    kids.push(row![pick, space().width(Length::Fill)].into());
    let apps = field(chips_box(kids))
        .label("Apps")
        .optional(true)
        .helper("Super+P fills this login into these apps.");
    cols.push(container(apps).id(super::apps_id()).into());
}

/// The picker under Apps (`.ewe-menu.safe-pick`): the open windows' classes.
fn picker<'a>(st: &'a State) -> Option<ewe::widget::menu::Menu<'a, Message>> {
    let classes = st.picker.as_ref()?;
    let mut mm = menu();
    if classes.is_empty() {
        mm = mm.item(menu_item("No other windows are open.").disabled(true));
    }
    for c in classes {
        mm = mm.item(menu_item(c.clone()).icon("app-window").on_press(m(Msg::AddApp(c.clone()))));
    }
    Some(mm)
}

/// The notes (`.ewe-input--multiline` around a `rows="4"` textarea): four
/// lines of 18 px, `space-s` + `space-xs` above and below them, `space-s`
/// at the sides, inside the box's 1 px edge — 98 px tall until it grows.
/// (libewe's textarea counts its padding twice: four rows are 106 px.)
fn notes_box<'a>(st: &'a State) -> Element<'a, Message> {
    use ewe::iced::keyboard::{Key, key::Named};
    use ewe::iced::widget::text_editor::Binding;
    let t = ewe::theme::tokens();
    let s = t.size;
    let edge = t.shape.border_1;
    let (y, x) = (s.space_s + s.space_xs + edge, s.space_s + edge);
    ewe::iced::widget::text_editor(&st.notes.0)
        .on_action(|a| m(Msg::Notes(NotesEdit(a))))
        .size(s.font_md)
        .line_height(Pixels(s.line_md))
        .font(ewe::font::SANS)
        .padding(Padding::from([y, x]))
        .height(Length::Shrink)
        .min_height(4.0 * s.line_md)
        .max_height(10.0 * s.line_md)
        .wrapping(ewe::iced::widget::text::Wrapping::WordOrGlyph)
        // Tab leaves the box (libewe's textarea): it never inserts a tab
        .key_binding(|press| {
            if matches!(press.key, Key::Named(Named::Tab)) {
                None
            } else {
                Binding::from_key_press(press)
            }
        })
        .class(ewe::theme::TextField::Default)
        .into()
}

/// The editor in the item column.
pub fn view<'a>(st: &'a State, cx: &'a Cx) -> Element<'a, Message> {
    if st.open.is_none() || st.open != cx.ui.editing {
        return kit::nothing();
    }
    let t = ewe::theme::tokens();
    let s = t.size;
    let max = s.panel_lg + s.space_xl + s.space_md;
    let kind = st.kind;
    let (is_card, is_address, is_login) = (kind == Kind::Card, kind == Kind::Address, kind == Kind::Login);
    let (_, _, card_title) = card_facts(st);

    // the head (`.safe-dhead`)
    let letter = is_login.then(|| {
        if st.title.is_empty() {
            "?".to_string()
        } else {
            format::letter(&st.title)
        }
    });
    let glyph = match kind {
        Kind::SshKey => "terminal",
        Kind::Card => "credit-card",
        Kind::Address => "map-pin",
        _ => "file-text",
    };
    let words = format!("{} {}", if st.new { "New" } else { "Edit" }, noun(kind));
    let head = row![
        kit::letter_tile_lg(letter, glyph),
        column![
            kit::ty(Type::H3, words).class(TextClass::Primary),
            sm("Changes are saved and synced when you press Save.").class(TextClass::Secondary),
        ]
        .width(Length::Fill)
    ]
    .spacing(s.space_s + s.space_xs)
    .align_y(Alignment::Center);

    // the fields (`.safe-form`)
    let mut cols: Vec<Element<'a, Message>> = Vec::new();
    let title_ph: Cow<'a, str> = match kind {
        Kind::Login => "For example, GitHub".into(),
        Kind::Card => card_title.clone().into(),
        Kind::Address => "Home".into(),
        _ => "For example, Home Wi-Fi".into(),
    };
    let mut title = text_field(title_ph, st.title.as_str())
        .label("Title")
        .on_input(|v| m(Msg::Title(v)))
        .on_submit(m(Msg::Save));
    if is_card || is_address {
        let named = if is_card { card_title.as_str() } else { "Home" };
        title = title.helper(format!("Left empty, it is “{named}”."));
    }
    cols.push(title.into());
    if is_card {
        card_fields(st, &mut cols);
    }
    if is_address {
        address_fields(st, &mut cols);
    }
    if is_login {
        login_fields(st, &mut cols);
    }
    // tags
    let mut kids: Vec<Element<'a, Message>> = st
        .tags
        .iter()
        .map(|tg| chip(None, tg.clone(), m(Msg::RemoveTag(tg.clone())), format!("Remove {tg}")))
        .collect();
    kids.push(chip_input("Add a tag", &st.tag_text, Msg::TagText, Msg::AddTag));
    cols.push(field(chips_box(kids)).label("Tags").optional(true).into());
    // notes
    cols.push(
        field(notes_box(st))
            .label(if kind == Kind::Note { "Note" } else { "Notes" })
            .optional(kind != Kind::Note && kind != Kind::SshKey)
            .into(),
    );
    if !st.error.is_empty() {
        cols.push(helper("circle-x", st.error.clone(), Tone::Danger));
    }
    if is_card || is_address {
        cols.push(
            row![
                icon("shield-check")
                    .px(s.icon_sm)
                    .class(TextClass::Tone(Tone::Success)),
                xs(format::ENCRYPTED_NOTE).class(TextClass::Muted).width(Length::Fill)
            ]
            .spacing(s.space_xs)
            .align_y(Alignment::Start)
            .into(),
        );
    }
    let form = Column::with_children(cols).spacing(s.space_s + s.space_xs);
    let body = container(column![head, form].spacing(s.space_md))
        .max_width(max)
        .width(Length::Fill);
    let body = ewe::widget::menu_at(
        body,
        picker(st).map(|mm| (ewe::widget::MenuAt::Widget(super::apps_id()), mm)),
    )
    .on_close(m(Msg::ClosePicker));

    // Save and Cancel (`.safe-formfoot`)
    let save = button(if st.saving { "Saving…" } else { "Save" })
        .primary()
        .on_press_maybe((!st.saving).then(|| m(Msg::Save)));
    let cancel = button("Cancel").variant(Variant::Ghost).on_press(m(Msg::Cancel));
    let under = s.space_md + s.space_xs;
    let buttons = container(
        row![space().width(Length::Fill), cancel, save]
            .spacing(s.space_s)
            .align_y(Alignment::Center),
    )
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
    widgets::sticky(body, foot, s.space_md, under).into()
}

/// `.safe-formfoot`: the pane's own `surface-raised`, a subtle line on top.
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
