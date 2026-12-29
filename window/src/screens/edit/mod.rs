//! ItemEdit.svelte + Generator.svelte (and cards.js' card and address
//! forms) — **the items slice** (docs/SAFE-LIBEWE.md, "Phase 2: the
//! split"). A new login or note, or an edit: title, username, password with
//! the generator (a panel under the field, open by itself for a new login),
//! websites, apps for Super+P, tags, notes. Save and Cancel stay in view at
//! the foot of a long form. Edits send only what changed (PROTOCOL.md
//! `edit`: websites are replaced, apps and tags are added and removed). A
//! card: its number in groups as typed with the brand found from it, the
//! expiry as MM/YY, the security code and the PIN; an address: its parts and
//! a country. Only the parts that changed go in the `card` or `address`
//! object. Shown in the item column while `cx.ui.editing` is set; `Esc`
//! closes it (items.rs), or the generator when it is in there.
//!
//! **Secrets** (docs/SAFE-LIBEWE.md, "Secrets"): the password, a card's
//! number, security code and PIN, the notes and the generator's password are
//! [`Secret`]s. An edit loads a login's password and a card's three fields
//! with one `reveal` each — **into secure fields shown as dots** with an eye
//! to show them (the lead's decision): shown again only on the eye, hidden
//! again on Save, Cancel, a lock and another item. Save moves each secret
//! that goes into the one `add` or `edit` request ([`ItemArgs`]), which
//! `safe_client` wipes once sent; the rest go with the editor
//! ([`forget`]: replaced by a fresh state, every `Secret` zeroed as it
//! drops). An answer for an editor that has gone (another item, closed,
//! locked) lands nowhere: every answer carries the opening's number.
//!
//! What is out of reach (as everywhere in the window): iced's text inputs
//! and the notes' text editor keep their own copies of what they show.

pub mod generator;
mod view;
mod widgets;

use std::sync::OnceLock;

use ewe::iced::widget::text_editor;
use ewe::iced::widget::{Id, operation};
use ewe::prelude::*;
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::app::{Message, after};
use crate::back::{ItemArgs, Item, Kind, Reply, Revealed, Shown};
use crate::cx::{Cx, Editing, View};
use crate::demo::Demo;
use crate::format;
use crate::screens::{Layers, ScreenMsg, Showing};
use crate::secret::Secret;

pub use generator::{Gen, Way};
pub use view::view;

/// An address's parts, in the form's order (ItemEdit.svelte's `PARTS`).
pub const PARTS: [&str; 10] = [
    "full_name",
    "organization",
    "line1",
    "line2",
    "city",
    "region",
    "postal_code",
    "country",
    "phone",
    "email",
];

/// The notes being typed: iced's text editor (it keeps its own copy, out of
/// reach like a text input's). Never printed.
#[derive(Default)]
pub struct Notes(pub text_editor::Content);

impl std::fmt::Debug for Notes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Notes(…)")
    }
}

impl Notes {
    fn of(s: &Secret) -> Notes {
        Notes(text_editor::Content::with_text(s.expose()))
    }

    /// What is typed, as a secret.
    pub fn secret(&self) -> Secret {
        Secret::new(self.0.text())
    }
}

/// A key or a paste in the notes: never printed (a paste is the text).
#[derive(Clone)]
pub struct NotesEdit(pub text_editor::Action);

impl std::fmt::Debug for NotesEdit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NotesEdit(…)")
    }
}

/// A card's secrets as the editor opened with them (what an edit compares
/// against): the number's digits, the code, the PIN; the brand chosen.
/// The fields the person changed since the editor opened.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Touched {
    pub password: bool,
    pub number: bool,
    pub code: bool,
    pub pin: bool,
    pub brand: bool,
    pub notes: bool,
    /// An address's parts, as [`PARTS`].
    pub addr: [bool; 10],
}

#[derive(Debug, Default)]
pub struct WasCard {
    pub number: Secret,
    pub code: Secret,
    pub pin: Secret,
    pub brand: String,
}

/// ItemEdit.svelte's own variables, for the editor that is open. Its
/// `Debug` prints no personal data (the item's title, the user name, a
/// card's holder and expiry, an address): lengths and ids only.
#[derive(Default)]
pub struct State {
    /// What this editor was opened for; None while none is open.
    pub open: Option<Editing>,
    /// The opening's number: an answer for an earlier one lands nowhere.
    pub seq: u64,
    pub kind: Kind,
    pub new: bool,
    /// The item as it was when the editor opened (an edit).
    pub was: Option<Item>,
    pub title: String,
    pub username: String,
    /// The account this login goes through ("Google"), "" for its own.
    pub signs_in: String,
    pub password: Secret,
    pub show_pw: bool,
    pub urls: Vec<String>,
    pub apps: Vec<String>,
    pub tags: Vec<String>,
    pub notes: Notes,
    pub url_text: String,
    pub tag_text: String,
    /// The generator, while it is open.
    pub pwgen: Option<Gen>,
    /// The open windows' classes, while picking (Pick a window…).
    pub picker: Option<Vec<String>>,
    pub saving: bool,
    pub error: String,
    /// The password and the notes as the editor opened with them.
    pub was_password: Secret,
    pub was_notes: Secret,
    /// A card: the number in its groups as typed.
    pub number: Secret,
    pub code: Secret,
    pub pin: Secret,
    pub holder: String,
    /// "MM/YY" as typed.
    pub expiry: String,
    /// A brand chosen ("" = from the number).
    pub brand: String,
    pub show_number: bool,
    pub show_code: bool,
    pub show_pin: bool,
    pub was_card: WasCard,
    /// An address: the parts, as [`PARTS`].
    pub addr: [String; 10],
    pub was_addr: [String; 10],
    /// Answers the opening still waits for (`show`, the reveals): the
    /// secret fields and Save wait for them too.
    pub loading: u8,
    /// What the person changed since the editor opened: a late `show` or
    /// `reveal` never writes over it.
    pub touched: Touched,
    /// Every generator roll's number.
    pub rolls: u64,
    /// The picker's ask: a late list for a closed picker lands nowhere.
    pub picks: u64,
}

/// What the editor hears. Its `Debug` prints no personal data: what is
/// typed shows as its length, an answer as ok or not.
#[derive(Clone)]
pub enum Msg {
    /// `show` answered for opening `seq`.
    Shown(u64, Box<Result<Shown, Reply>>),
    /// `reveal` answered for opening `seq`: the field and its value.
    Revealed(u64, String, Result<Revealed, Reply>),
    Title(String),
    Username(String),
    SignsIn(String),
    Password(Secret),
    TogglePassword,
    Number(Secret),
    ToggleNumber,
    Expiry(String),
    Code(Secret),
    ToggleCode,
    Holder(String),
    Pin(Secret),
    TogglePin,
    Brand(String),
    /// An address part ([`PARTS`] index) typed or chosen.
    Part(usize, String),
    UrlText(String),
    AddUrl,
    RemoveUrl(String),
    TagText(String),
    AddTag,
    RemoveTag(String),
    /// Pick a window…: the open windows' classes.
    Pick,
    Picked(u64, Reply),
    AddApp(String),
    RemoveApp(String),
    ClosePicker,
    Notes(NotesEdit),
    /// Generate: open or close the generator.
    ToggleGen,
    Gen(generator::Msg),
    Save,
    /// `add`/`edit` answered for opening `seq`: what the toast names.
    Saved(u64, String, Reply),
    Cancel,
    /// A scene's `scrollEnd`.
    ScrollEnd,
}

impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use crate::secret::redacted as r;
        let lens = |v: &[String]| v.iter().map(|x| x.chars().count()).collect::<Vec<_>>();
        f.debug_struct("edit::State")
            .field("open", &self.open)
            .field("seq", &self.seq)
            .field("kind", &self.kind)
            .field("new", &self.new)
            .field("was", &self.was.as_ref().map(|w| &w.id))
            .field("title", &r(&self.title))
            .field("username", &r(&self.username))
            .field("signs_in", &self.signs_in)
            .field("password", &self.password)
            .field("show_pw", &self.show_pw)
            .field("urls", &lens(&self.urls))
            .field("apps", &self.apps.len())
            .field("tags", &lens(&self.tags))
            .field("notes", &self.notes)
            .field("url_text", &r(&self.url_text))
            .field("tag_text", &r(&self.tag_text))
            .field("pwgen", &self.pwgen)
            .field("picker", &self.picker.as_ref().map(Vec::len))
            .field("saving", &self.saving)
            .field("error", &r(&self.error))
            .field("was_password", &self.was_password)
            .field("was_notes", &self.was_notes)
            .field("number", &self.number)
            .field("code", &self.code)
            .field("pin", &self.pin)
            .field("holder", &r(&self.holder))
            .field("expiry", &r(&self.expiry))
            .field("brand", &self.brand)
            .field("show", &(self.show_number, self.show_code, self.show_pin))
            .field("was_card", &self.was_card)
            .field("addr", &lens(&self.addr))
            .field("was_addr", &lens(&self.was_addr))
            .field("loading", &self.loading)
            .field("touched", &self.touched)
            .field("rolls", &self.rolls)
            .field("picks", &self.picks)
            .finish()
    }
}

impl std::fmt::Debug for Msg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use crate::secret::redacted as r;
        let ok = |good: bool| if good { "ok" } else { "error" };
        match self {
            Msg::Shown(n, res) => write!(f, "Shown({n}, {})", ok(res.is_ok())),
            Msg::Revealed(n, field, res) => write!(f, "Revealed({n}, {field}, {})", ok(res.is_ok())),
            Msg::Title(v) => write!(f, "Title({:?})", r(v)),
            Msg::Username(v) => write!(f, "Username({:?})", r(v)),
            Msg::SignsIn(v) => write!(f, "SignsIn({v:?})"),
            Msg::Password(v) => write!(f, "Password({v:?})"),
            Msg::TogglePassword => f.write_str("TogglePassword"),
            Msg::Number(v) => write!(f, "Number({v:?})"),
            Msg::ToggleNumber => f.write_str("ToggleNumber"),
            Msg::Expiry(v) => write!(f, "Expiry({:?})", r(v)),
            Msg::Code(v) => write!(f, "Code({v:?})"),
            Msg::ToggleCode => f.write_str("ToggleCode"),
            Msg::Holder(v) => write!(f, "Holder({:?})", r(v)),
            Msg::Pin(v) => write!(f, "Pin({v:?})"),
            Msg::TogglePin => f.write_str("TogglePin"),
            Msg::Brand(v) => write!(f, "Brand({v:?})"),
            Msg::Part(n, v) => write!(f, "Part({n}, {:?})", r(v)),
            Msg::UrlText(v) => write!(f, "UrlText({:?})", r(v)),
            Msg::AddUrl => f.write_str("AddUrl"),
            Msg::RemoveUrl(v) => write!(f, "RemoveUrl({:?})", r(v)),
            Msg::TagText(v) => write!(f, "TagText({:?})", r(v)),
            Msg::AddTag => f.write_str("AddTag"),
            Msg::RemoveTag(v) => write!(f, "RemoveTag({:?})", r(v)),
            Msg::Pick => f.write_str("Pick"),
            Msg::Picked(n, res) => write!(f, "Picked({n}, {})", ok(res.ok())),
            Msg::AddApp(v) => write!(f, "AddApp({v:?})"),
            Msg::RemoveApp(v) => write!(f, "RemoveApp({v:?})"),
            Msg::ClosePicker => f.write_str("ClosePicker"),
            Msg::Notes(e) => write!(f, "Notes({e:?})"),
            Msg::ToggleGen => f.write_str("ToggleGen"),
            Msg::Gen(g) => write!(f, "Gen({g:?})"),
            Msg::Save => f.write_str("Save"),
            Msg::Saved(n, name, res) => write!(f, "Saved({n}, {:?}, {})", r(name), ok(res.ok())),
            Msg::Cancel => f.write_str("Cancel"),
            Msg::ScrollEnd => f.write_str("ScrollEnd"),
        }
    }
}

pub(crate) fn m(msg: Msg) -> Message {
    Message::Screen(ScreenMsg::Edit(msg))
}

/// The item column's scroll area.
fn detail_scroll() -> Id {
    crate::screens::items::detail_scroll_id()
}

pub fn password_id() -> Id {
    Id::new("edit-password")
}

pub fn apps_id() -> Id {
    Id::new("edit-apps")
}

// ── a secret's text, handled without unwiped copies ─────────────────────

/// The digits of `text`, in a buffer wiped when it goes.
pub fn digits_of(text: &str) -> Zeroizing<String> {
    let mut d = Zeroizing::new(String::with_capacity(text.len()));
    d.extend(text.chars().filter(char::is_ascii_digit));
    d
}

/// The number in the groups its card prints (cards.js `grouped`), as a secret.
pub fn grouped(text: &str, brand: &str) -> Secret {
    let all = digits_of(text);
    let d = &all[..all.len().min(19)];
    let b = if brand.is_empty() {
        format::brand_of(d)
    } else {
        brand
    };
    let sizes: &[usize] = if b == "amex" {
        &[4, 6, 5]
    } else if b == "diners" && d.len() == 14 {
        &[4, 6, 4]
    } else {
        &[]
    };
    let mut out = String::with_capacity(d.len() + 5);
    let mut at = 0;
    let push = |out: &mut String, part: &str| {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(part);
    };
    for n in sizes {
        if at >= d.len() {
            break;
        }
        push(&mut out, &d[at..(at + n).min(d.len())]);
        at += n;
    }
    while at < d.len() {
        push(&mut out, &d[at..(at + 4).min(d.len())]);
        at += 4;
    }
    Secret::new(out)
}

/// `s` without its spaces at either end, as a new secret (the old one is
/// wiped as it goes).
fn trimmed(s: Secret) -> Secret {
    let t = s.expose().trim();
    if t.len() == s.expose().len() {
        s
    } else {
        Secret::new(t.to_string())
    }
}

/// The card's derived facts: (the brand now, the check's warning, its title).
pub fn card_facts(st: &State) -> (&'static str, &'static str, String) {
    let d = digits_of(st.number.expose());
    let brand_now: &'static str = if !st.brand.is_empty() {
        format::BRANDS
            .iter()
            .find(|(id, _)| *id == st.brand)
            .map_or("other", |(id, _)| id)
    } else if d.is_empty() {
        ""
    } else {
        format::brand_of(&d)
    };
    let warning = if d.len() >= 12 { format::check(&d) } else { "" };
    let title = if d.len() >= 10 {
        format!("{} •• {}", format::brand_name(brand_now), &d[d.len() - 4..])
    } else {
        format::brand_name(brand_now).to_string()
    };
    (brand_now, warning, title)
}

/// "MM/YY" or nothing.
fn expiry_ok(e: &str) -> bool {
    let b = e.as_bytes();
    b.len() == 5
        && b[2] == b'/'
        && b[..2].iter().all(u8::is_ascii_digit)
        && b[3..].iter().all(u8::is_ascii_digit)
}

/// Every country by its English name (cards.js `countries`), the select's list.
pub fn countries() -> &'static [(&'static str, &'static str)] {
    static LIST: OnceLock<Vec<(&'static str, &'static str)>> = OnceLock::new();
    LIST.get_or_init(|| {
        let mut v: Vec<_> = crate::countries::COUNTRIES.to_vec();
        v.sort_by(|a, b| a.1.to_lowercase().cmp(&b.1.to_lowercase()).then(a.1.cmp(b.1)));
        v
    })
}

// ── opening ─────────────────────────────────────────────────────────────

/// The editor `e` opens: the form from the item as it is now (later changes
/// to it are not ours to follow), then an edit's notes and secrets.
fn start(st: &mut State, cx: &mut Cx, e: Editing) -> Task<Message> {
    let was = if e.new {
        None
    } else {
        match cx.items.iter().find(|i| Some(&i.id) == e.id.as_ref()) {
            Some(i) => Some(i.clone()),
            // the items aren't read yet: open once they are
            None => return Task::none(),
        }
    };
    let (seq, rolls, picks) = (st.seq + 1, st.rolls, st.picks);
    // the old state drops here: every secret in it is wiped
    *st = State {
        seq,
        rolls,
        picks,
        ..State::default()
    };
    let kind = was.as_ref().map_or(e.kind, |i| i.kind);
    st.kind = kind;
    st.new = e.new;
    st.open = Some(e);
    st.show_pw = st.new;
    st.show_number = st.new;
    st.show_code = st.new;
    if let Some(w) = &was {
        st.title = w.title.clone();
        st.username = w.username.clone();
        st.signs_in = w.signs_in_with().to_string();
        st.urls = w.urls.clone();
        st.apps = w.apps.clone();
        st.tags = w.tags.clone();
        if let Some(c) = &w.card {
            st.holder = c.holder.clone();
            st.expiry = format::expiry_short(&c.expiry);
            if !c.has_number {
                st.brand = chosen_brand(&c.brand, "");
                st.was_card.brand = st.brand.clone();
            }
        }
        if let Some(a) = &w.address {
            st.addr[0] = a.name.clone();
            st.addr[2] = a.line1.clone();
            st.addr[4] = a.city.clone();
            st.addr[7] = a.country.clone();
        }
    }
    let mut tasks = Vec::new();
    // `ui.genOpen` is for this editor only, whatever opens the generator
    let asked = std::mem::take(&mut cx.ui.gen_open);
    if (st.new && kind == Kind::Login) || asked {
        st.pwgen = Some(Gen::new(cx));
        tasks.push(roll(st, cx));
    }
    if let Some(w) = was {
        let api = cx.api.clone();
        let id = w.id.clone();
        let notes_too = kind != Kind::Login;
        st.loading += 1;
        tasks.push(Task::perform(
            async move { api.show(id, notes_too).await },
            move |r| m(Msg::Shown(seq, Box::new(r))),
        ));
        let mut fields: Vec<&'static str> = Vec::new();
        if let Some(c) = &w.card {
            if c.has_number {
                fields.push("number");
            }
            if c.has_security_code {
                fields.push("security_code");
            }
            if c.has_pin {
                fields.push("pin");
            }
        }
        if kind == Kind::Login && w.has_password {
            fields.push("password");
        }
        for f in fields {
            let api = cx.api.clone();
            let id = w.id.clone();
            st.loading += 1;
            tasks.push(Task::perform(
                async move { api.reveal(id, f.to_string()).await },
                move |r| m(Msg::Revealed(seq, f.to_string(), r)),
            ));
        }
        st.was = Some(w);
    }
    Task::batch(tasks)
}

/// The brand kept chosen: one that isn't the number's own (`""` = from the number).
fn chosen_brand(brand: &str, digits: &str) -> String {
    if !brand.is_empty() && brand != format::brand_of(digits) {
        brand.to_string()
    } else {
        String::new()
    }
}

/// Ask the daemon for a password with the generator's choices.
fn roll(st: &mut State, cx: &Cx) -> Task<Message> {
    let Some(g) = st.pwgen.as_mut() else {
        return Task::none();
    };
    st.rolls += 1;
    g.roll = st.rolls;
    let (n, seq) = (st.rolls, st.seq);
    let (length, words, no_symbols, no_digits) = g.ask();
    let api = cx.api.clone();
    Task::perform(
        async move { api.generate(length, words, no_symbols, no_digits).await },
        move |r| m(Msg::Gen(generator::Msg::Rolled(seq, n, r))),
    )
}

// ── update ──────────────────────────────────────────────────────────────

pub fn update(st: &mut State, cx: &mut Cx, msg: Msg) -> Task<Message> {
    // an answer for this opening, while it is open and the safe too
    let live = |st: &State, cx: &Cx, seq: u64| seq == st.seq && st.open.is_some() && !cx.locked();
    match msg {
        Msg::Shown(seq, r) => {
            if !live(st, cx, seq) {
                return Task::none();
            }
            st.loading = st.loading.saturating_sub(1);
            if let Ok(shown) = *r {
                // what the item holds is what Save compares with; what the
                // person typed meanwhile stays in the form
                if !st.touched.notes {
                    st.notes = Notes::of(&shown.notes);
                }
                st.was_notes = shown.notes;
                if st.kind == Kind::Address
                    && let Some(a) = shown.item.address
                {
                    for (n, k) in PARTS.iter().enumerate() {
                        st.was_addr[n] = a.part(k).to_string();
                        if !st.touched.addr[n] {
                            st.addr[n] = st.was_addr[n].clone();
                        }
                    }
                }
            }
            Task::none()
        }
        Msg::Revealed(seq, field, r) => {
            if !live(st, cx, seq) {
                return Task::none();
            }
            st.loading = st.loading.saturating_sub(1);
            let Ok(rv) = r else {
                return Task::none();
            };
            // the item's value is what Save compares with; it goes into the
            // field only while the person hasn't typed there (a late answer
            // never writes over what they typed)
            let t = st.touched;
            match field.as_str() {
                "password" => {
                    st.was_password = rv.value.clone();
                    if !t.password {
                        st.password = rv.value;
                    }
                }
                "number" => {
                    let d = digits_of(rv.value.expose());
                    let had = st
                        .was
                        .as_ref()
                        .and_then(|w| w.card.as_ref())
                        .map(|c| c.brand.clone())
                        .unwrap_or_default();
                    // a brand that isn't the number's own was chosen: keep it chosen
                    let brand = chosen_brand(&had, &d);
                    st.was_card.brand = brand.clone();
                    st.was_card.number = Secret::new(d.to_string());
                    if !t.number && !t.brand {
                        st.brand = brand;
                    }
                    if !t.number {
                        st.number = grouped(&d, &st.brand);
                    }
                }
                "security_code" => {
                    st.was_card.code = rv.value.clone();
                    if !t.code {
                        st.code = rv.value;
                    }
                }
                "pin" => {
                    st.was_card.pin = rv.value.clone();
                    if !t.pin {
                        st.pin = rv.value;
                    }
                }
                _ => {}
            }
            Task::none()
        }
        Msg::Title(t) => {
            st.title = t;
            Task::none()
        }
        Msg::Username(u) => {
            st.username = u;
            Task::none()
        }
        Msg::SignsIn(p) => {
            st.signs_in = p;
            Task::none()
        }
        Msg::Password(p) => {
            st.touched.password = true;
            st.password = p;
            Task::none()
        }
        Msg::TogglePassword => {
            st.show_pw = !st.show_pw;
            Task::none()
        }
        Msg::Number(n) => {
            st.touched.number = true;
            st.number = grouped(n.expose(), &st.brand);
            Task::none()
        }
        Msg::ToggleNumber => {
            st.show_number = !st.show_number;
            Task::none()
        }
        Msg::Expiry(e) => {
            st.expiry = format::expiry_typed(&e);
            Task::none()
        }
        Msg::Code(c) => {
            st.touched.code = true;
            st.code = c;
            Task::none()
        }
        Msg::ToggleCode => {
            st.show_code = !st.show_code;
            Task::none()
        }
        Msg::Holder(h) => {
            st.holder = h;
            Task::none()
        }
        Msg::Pin(p) => {
            st.touched.pin = true;
            st.pin = p;
            Task::none()
        }
        Msg::TogglePin => {
            st.show_pin = !st.show_pin;
            Task::none()
        }
        Msg::Brand(b) => {
            st.touched.brand = true;
            st.brand = b;
            Task::none()
        }
        Msg::Part(n, v) => {
            if let Some(t) = st.touched.addr.get_mut(n) {
                *t = true;
            }
            if let Some(p) = st.addr.get_mut(n) {
                *p = v;
            }
            Task::none()
        }
        Msg::UrlText(t) => {
            st.url_text = t;
            Task::none()
        }
        Msg::AddUrl => {
            add_url(st);
            Task::none()
        }
        Msg::RemoveUrl(u) => {
            st.urls.retain(|x| *x != u);
            Task::none()
        }
        Msg::TagText(t) => {
            st.tag_text = t;
            Task::none()
        }
        Msg::AddTag => {
            add_tag(st);
            Task::none()
        }
        Msg::RemoveTag(t) => {
            st.tags.retain(|x| *x != t);
            Task::none()
        }
        Msg::Pick => {
            if st.picker.is_some() {
                st.picker = None;
                return Task::none();
            }
            st.picks += 1;
            let (n, api) = (st.picks, cx.api.clone());
            Task::perform(async move { api.window_classes().await }, move |r| {
                m(Msg::Picked(n, r))
            })
        }
        Msg::Picked(n, r) => {
            if n != st.picks || st.open.is_none() {
                return Task::none();
            }
            let classes: Vec<String> = r
                .get("classes")
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect())
                .unwrap_or_default();
            st.picker = Some(classes.into_iter().filter(|c| !st.apps.contains(c)).collect());
            Task::none()
        }
        Msg::AddApp(c) => {
            if !st.apps.contains(&c) {
                st.apps.push(c);
            }
            st.picker = None;
            Task::none()
        }
        Msg::RemoveApp(a) => {
            st.apps.retain(|x| *x != a);
            Task::none()
        }
        Msg::ClosePicker => {
            st.picker = None;
            st.picks += 1;
            Task::none()
        }
        Msg::Notes(NotesEdit(a)) => {
            st.touched.notes |= a.is_edit();
            st.notes.0.perform(a);
            Task::none()
        }
        Msg::ToggleGen => {
            if st.pwgen.take().is_some() {
                return Task::none();
            }
            st.pwgen = Some(Gen::new(cx));
            roll(st, cx)
        }
        Msg::Gen(g) => gen_update(st, cx, g),
        Msg::Save => save(st, cx),
        Msg::Saved(seq, named, r) => {
            if matches!(cx.busy, "add" | "edit") {
                cx.busy = "";
            }
            cx.take(&r);
            if seq != st.seq {
                // the editor went while it saved: the daemon's `changed` tells the rest
                return Task::none();
            }
            st.saving = false;
            if !r.ok() {
                st.error = r.message().unwrap_or("Couldn’t save.").to_string();
                return Task::none();
            }
            match r.get("warning").as_str() {
                Some(w) if !w.is_empty() => cx.say(w, "triangle-alert", Some(6000)),
                _ => cx.say(
                    if st.new {
                        format!("Added “{named}”.")
                    } else {
                        "Saved.".to_string()
                    },
                    "circle-check",
                    None,
                ),
            }
            // `add` answers `item_id` (`id` is the socket's own request id)
            if st.new
                && let Some(id) = r.get("item_id").as_str()
            {
                cx.ui.selected = Some(id.to_string());
            }
            cx.ui.editing = None;
            crate::demo::echo_changed(cx, true)
        }
        Msg::Cancel => {
            cx.ui.editing = None;
            forget(st);
            Task::none()
        }
        // the reference shooter's `scrollEnd` moved every scroll area
        Msg::ScrollEnd => Task::batch([
            operation::snap_to(detail_scroll(), operation::RelativeOffset { x: 0.0, y: 1.0 }),
            operation::snap_to(
                crate::screens::items::list_scroll_id(),
                operation::RelativeOffset { x: 0.0, y: 1.0 },
            ),
        ]),
    }
}

fn add_url(st: &mut State) {
    let u = st.url_text.trim().to_string();
    if !u.is_empty() && !st.urls.contains(&u) {
        st.urls.push(u);
    }
    st.url_text.clear();
}

fn add_tag(st: &mut State) {
    let t = st.tag_text.trim().to_string();
    if !t.is_empty() && !st.tags.iter().any(|x| x.to_lowercase() == t.to_lowercase()) {
        st.tags.push(t);
    }
    st.tag_text.clear();
}

fn gen_update(st: &mut State, cx: &mut Cx, msg: generator::Msg) -> Task<Message> {
    use generator::Msg as G;
    if let G::Rolled(seq, n, r) = msg {
        if seq != st.seq || st.open.is_none() || cx.locked() {
            return Task::none();
        }
        if let (Some(g), Ok(gv)) = (st.pwgen.as_mut(), r)
            && g.roll == n
        {
            g.value = gv.value;
            g.bits = gv.bits;
        }
        return Task::none();
    }
    let Some(g) = st.pwgen.as_mut() else {
        return Task::none();
    };
    let again = match msg {
        G::Way(w) => {
            let changed = g.way != w;
            g.way = w;
            changed
        }
        G::Length(v) => {
            let v = (v.round() as u64).clamp(generator::LEN.0, generator::LEN.1);
            let changed = g.length != v;
            g.length = v;
            changed
        }
        G::Words(v) => {
            let v = (v.round() as u64).clamp(generator::WORDS.0, generator::WORDS.1);
            let changed = g.words != v;
            g.words = v;
            changed
        }
        G::Digits(on) => {
            g.digits = on;
            true
        }
        G::Symbols(on) => {
            g.symbols = on;
            true
        }
        G::Roll => true,
        G::Use => {
            if !g.value.is_empty() {
                // moved into the field: the generator keeps no copy
                st.password = std::mem::take(&mut g.value);
                st.touched.password = true;
                st.show_pw = true;
            }
            st.pwgen = None;
            return Task::none();
        }
        G::Close => {
            st.pwgen = None;
            return Task::none();
        }
        G::Rolled(..) => false,
    };
    if again { roll(st, cx) } else { Task::none() }
}

/// Save (ItemEdit.svelte `save`): a new item's every field, or an edit's
/// changes only; each secret that goes is moved into the one request.
fn save(st: &mut State, cx: &mut Cx) -> Task<Message> {
    // an edit saves once it has what it compares with (`show`, the reveals)
    if st.saving || st.open.is_none() || st.loading > 0 {
        return Task::none();
    }
    if !st.url_text.trim().is_empty() {
        add_url(st);
    }
    if !st.tag_text.trim().is_empty() {
        add_tag(st);
    }
    let (is_card, is_address, is_login) = (
        st.kind == Kind::Card,
        st.kind == Kind::Address,
        st.kind == Kind::Login,
    );
    if st.title.trim().is_empty() && !is_card && !is_address {
        st.error = "A title is needed.".into();
        return Task::none();
    }
    if is_card && !st.expiry.is_empty() && !expiry_ok(&st.expiry) {
        st.error = "The expiry is a month and a year: MM/YY.".into();
        return Task::none();
    }
    st.error.clear();
    let (_, _, card_title) = card_facts(st);
    let title = st.title.trim().to_string();
    let named = if !title.is_empty() {
        title.clone()
    } else if is_card {
        card_title
    } else if is_address {
        "Home".into()
    } else {
        String::new()
    };
    let notes = st.notes.secret();
    let mut a = ItemArgs::new();
    let mut changes = false;
    if st.new {
        a = a.set("kind", st.kind.word()).set("tag", st.tags.clone());
        if !title.is_empty() {
            a = a.set("title", title);
        }
        if is_card {
            let number = Secret::new(digits_of(st.number.expose()).to_string());
            let parts: [(&str, Secret); 6] = [
                ("holder", Secret::new(st.holder.trim().to_string())),
                ("number", number),
                ("expiry", Secret::new(st.expiry.clone())),
                ("security_code", trimmed(std::mem::take(&mut st.code))),
                ("pin", trimmed(std::mem::take(&mut st.pin))),
                ("brand", Secret::new(st.brand.clone())),
            ];
            for (k, v) in parts {
                if !v.is_empty() {
                    a = a.card(k, v);
                }
            }
            st.number.clear();
        }
        if is_address {
            let mut o = Map::new();
            for (n, k) in PARTS.iter().enumerate() {
                if !st.addr[n].trim().is_empty() {
                    o.insert((*k).into(), Value::from(st.addr[n].clone()));
                }
            }
            a = a.set("address", Value::Object(o));
        }
        if is_login {
            a = a
                .set("username", st.username.clone())
                .set("url", st.urls.clone())
                .set("app", st.apps.clone());
            if !st.signs_in.is_empty() {
                a = a.set("sign_in_with", st.signs_in.clone());
            }
            if !st.password.is_empty() {
                a = a.secret("password_value", std::mem::take(&mut st.password));
            }
        }
        if !notes.is_empty() {
            a = a.secret("notes", notes);
        }
        changes = true;
    } else {
        let Some(was) = st.was.clone() else {
            return Task::none();
        };
        if !title.is_empty() && title != was.title {
            a = a.set("title", title);
            changes = true;
        }
        if is_card {
            let c = was.card.clone().unwrap_or_default();
            let mut any = false;
            if st.holder.trim() != c.holder {
                a = a.card("holder", Secret::new(st.holder.trim().to_string()));
                any = true;
            }
            let number = digits_of(st.number.expose());
            if *number != st.was_card.number.expose() {
                a = a.card("number", Secret::new(number.to_string()));
                st.number.clear();
                st.was_card.number.clear();
                any = true;
            }
            if st.expiry != format::expiry_short(&c.expiry) {
                a = a.card("expiry", Secret::new(st.expiry.clone()));
                any = true;
            }
            if st.code.expose().trim() != st.was_card.code.expose() {
                a = a.card("security_code", trimmed(std::mem::take(&mut st.code)));
                st.was_card.code.clear();
                any = true;
            }
            if st.pin.expose().trim() != st.was_card.pin.expose() {
                a = a.card("pin", trimmed(std::mem::take(&mut st.pin)));
                st.was_card.pin.clear();
                any = true;
            }
            if st.brand != st.was_card.brand {
                a = a.card("brand", Secret::new(st.brand.clone()));
                any = true;
            }
            changes |= any;
        }
        if is_address {
            let mut o = Map::new();
            for (n, k) in PARTS.iter().enumerate() {
                let v = st.addr[n].trim();
                if v != st.was_addr[n] {
                    o.insert((*k).into(), Value::from(v));
                }
            }
            if !o.is_empty() {
                a = a.set("address", Value::Object(o));
                changes = true;
            }
        }
        let add_t: Vec<String> = st
            .tags
            .iter()
            .filter(|t| !was.tags.contains(t))
            .cloned()
            .collect();
        let rem_t: Vec<String> = was
            .tags
            .iter()
            .filter(|t| !st.tags.contains(t))
            .cloned()
            .collect();
        if !add_t.is_empty() {
            a = a.set("tag", add_t);
            changes = true;
        }
        if !rem_t.is_empty() {
            a = a.set("remove_tag", rem_t);
            changes = true;
        }
        if is_login {
            if st.username != was.username {
                a = a.set("username", st.username.clone());
                changes = true;
            }
            if st.signs_in != was.signs_in_with() {
                a = a.set("sign_in_with", st.signs_in.clone());
                changes = true;
            }
            if !st.password.is_empty() && st.password.expose() != st.was_password.expose() {
                a = a.secret("password_value", std::mem::take(&mut st.password));
                changes = true;
            }
            if st.urls != was.urls {
                a = a.set("clear_url", true).set("url", st.urls.clone());
                changes = true;
            }
            let add_a: Vec<String> = st
                .apps
                .iter()
                .filter(|x| !was.apps.contains(x))
                .cloned()
                .collect();
            let rem_a: Vec<String> = was
                .apps
                .iter()
                .filter(|x| !st.apps.contains(x))
                .cloned()
                .collect();
            if !add_a.is_empty() {
                a = a.set("app", add_a);
                changes = true;
            }
            if !rem_a.is_empty() {
                a = a.set("remove_app", rem_a);
                changes = true;
            }
        }
        if notes.expose() != st.was_notes.expose() {
            a = a.secret("notes", notes);
            st.was_notes.clear();
            changes = true;
        }
    }
    // shown again only on the eye
    st.show_pw = false;
    st.show_number = false;
    st.show_code = false;
    st.show_pin = false;
    st.saving = true;
    let seq = st.seq;
    if !changes {
        return Task::done(m(Msg::Saved(seq, named, Reply(json!({"ok": true})))));
    }
    let api = cx.api.clone();
    if st.new {
        cx.busy = "add";
        Task::perform(async move { api.add(a).await }, move |r| {
            m(Msg::Saved(seq, named.clone(), r))
        })
    } else {
        cx.busy = "edit";
        let id = st.was.as_ref().map(|w| w.id.clone()).unwrap_or_default();
        Task::perform(async move { api.edit(id, a).await }, move |r| {
            m(Msg::Saved(seq, named.clone(), r))
        })
    }
}

/// The safe locked, the editor closed, the window closes: every secret goes
/// (a fresh state; the old one's `Secret`s are zeroed as they drop).
pub fn forget(st: &mut State) {
    let (seq, rolls, picks) = (st.seq + 1, st.rolls, st.picks + 1);
    *st = State {
        seq,
        rolls,
        picks,
        ..State::default()
    };
}

/// After every update: the editor follows `cx.ui.editing` (Main.svelte
/// re-keys ItemEdit for every new edit) — opened, changed to another item,
/// or gone (closed, another view, the safe locked).
pub fn follow(st: &mut State, cx: &mut Cx, on: Showing) -> Task<Message> {
    let want = match (&cx.ui.editing, on) {
        (Some(e), Showing::Open(View::Items)) if !(e.new && e.kind == Kind::SshKey) => {
            Some(e.clone())
        }
        _ => None,
    };
    if want == st.open {
        return Task::none();
    }
    if st.open.is_some() {
        forget(st);
    }
    match want {
        Some(e) => start(st, cx, e),
        None => Task::none(),
    }
}

pub fn subscription(_st: &State, _cx: &Cx) -> Subscription<Message> {
    Subscription::none()
}

pub fn layers<'a>(_st: &'a State, _cx: &'a Cx) -> Layers<'a> {
    Layers::default()
}

// ── scenes ──────────────────────────────────────────────────────────────

/// What a scene opens (devmock.js `arrange`: `edit=`, `new=`, `gen=1`).
fn scene_editing(b: &str) -> Option<Editing> {
    use crate::demo::{MOCK_ADDRESS, MOCK_CARD};
    let github = || Editing::edit(GITHUB, Kind::Login);
    Some(match b {
        "edit-new-login" | "edit-new-login-end" | "edit-new-login-error" => {
            Editing::new_of(Kind::Login)
        }
        "generator" | "generator-words" | "generator-no-symbols" | "generator-short" => {
            Editing::new_of(Kind::Login)
        }
        "edit-login" | "edit-login-shown" | "edit-login-end" | "edit-login-picker"
        | "edit-saving" | "generator-edit" => github(),
        "edit-new-note" => Editing::new_of(Kind::Note),
        "edit-new-card" | "edit-new-card-typed" | "edit-new-card-error" => {
            Editing::new_of(Kind::Card)
        }
        "edit-card" | "edit-card-end" => Editing::edit(MOCK_CARD, Kind::Card),
        "edit-new-address" => Editing::new_of(Kind::Address),
        "edit-address" | "edit-address-end" => Editing::edit(MOCK_ADDRESS, Kind::Address),
        _ => return None,
    })
}

/// The fixture's GitHub login.
pub const GITHUB: &str = "0b6d2a1c-3333-4c3d-8e9f-0a1b2c3d4e03";

/// A scene: the editor opened as the reference shot had it, then its steps
/// (what `__shot` typed and pressed, 0.6 s apart).
pub fn scene(_st: &mut State, cx: &mut Cx, scene: &str) -> Task<Message> {
    let b = crate::demo::scene_base(scene);
    let Some(e) = scene_editing(b) else {
        return Task::none();
    };
    use crate::cx::Filter;
    match (e.new, e.kind) {
        (_, Kind::Card) | (_, Kind::Address) => cx.ui.pick(Filter::kind(e.kind)),
        _ => {}
    }
    if !e.new {
        cx.ui.selected = e.id.clone();
    }
    cx.ui.gen_open = b == "generator-edit";
    cx.ui.view = View::Items;
    cx.ui.editing = Some(e);
    use generator::Msg as G;
    let end = m(Msg::ScrollEnd);
    let steps: Vec<Message> = match b {
        "edit-new-login-end" | "edit-login-end" | "edit-card-end" | "edit-address-end" => {
            vec![end]
        }
        "edit-new-login-error" => vec![m(Msg::Gen(G::Close)), m(Msg::Save), end],
        "edit-login-shown" => vec![m(Msg::TogglePassword)],
        "edit-login-picker" => vec![m(Msg::Pick)],
        "edit-new-card-typed" => vec![
            m(Msg::Number(Secret::new("4242 4242 4242 4241".into()))),
            m(Msg::Expiry("08/29".into())),
            m(Msg::Holder("Sam Shepherd".into())),
        ],
        "edit-new-card-error" => vec![m(Msg::Expiry("1".into())), m(Msg::Save), end],
        "edit-saving" => vec![m(Msg::Title("GitHub (work)".into())), m(Msg::Save), end],
        "generator-words" => vec![m(Msg::Gen(G::Way(Way::Words)))],
        "generator-no-symbols" => vec![m(Msg::Gen(G::Symbols(false)))],
        "generator-short" => vec![m(Msg::Gen(G::Length(8.0)))],
        _ => Vec::new(),
    };
    // the editor opens (and reads its item) first; each step 0.6 s after the last
    let mut tasks = Vec::new();
    for (n, s) in steps.into_iter().enumerate() {
        tasks.push(after(STEP * (n as u32 + 1), s));
    }
    Task::batch(tasks)
}

/// A step after the last (the reference shots waited 0.6 s for WebKit; the demo answers at once).
const STEP: std::time::Duration = std::time::Duration::from_millis(150); // ewe-lint: allow(raw-duration)

/// devmock.js' `add` and `edit` (the demo's own `edit` knows only a login's
/// fields): what a Save in a scene or a test meets.
pub fn demo(d: &Demo, verb: &str, args: &Value) -> Option<Value> {
    if verb != "add" && verb != "edit" {
        return None;
    }
    let mut st = d.state.lock().expect("the demo's state");
    let fail = |e: &str, msg: &str| json!({"ok": false, "error": e, "message": msg});
    if st.sw.daemon_down {
        return Some(json!({"ok": false, "error": "daemon-unavailable", "message": "Safe's service isn't running (mock)."}));
    }
    if st.sw.not_set_up {
        return Some(fail("not-set-up", "There's no safe on this computer yet."));
    }
    if st.sw.locked {
        return Some(fail("locked", "Safe is locked."));
    }
    let sync = json!({"state": "in-sync", "pending": false, "by_machine": "laptop"});
    let s = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let list = |v: &Value, k: &str| -> Vec<Value> { v.get(k).and_then(Value::as_array).cloned().unwrap_or_default() };
    let modified = crate::demo::clock()
        .timestamp()
        .strftime("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    if verb == "add" {
        if st.sw.read_only {
            return Some(fail("read-only", "Safe can't save this file."));
        }
        let n = st.items.len() + 1;
        let id = format!("0b6d2a1c-ad{n:02}-4c3d-8e9f-0a1b2c3d4e0a");
        let kind = s(args, "kind");
        let kind = if kind.is_empty() { "login".to_string() } else { kind };
        let mut item = json!({
            "id": id, "kind": kind, "title": s(args, "title"), "username": s(args, "username"),
            "urls": list(args, "url"), "apps": list(args, "app"), "tags": list(args, "tag"),
            "folder": "", "has_password": args.get("password_value").is_some(), "has_otp": false,
            "modified": modified, "sign_in_with": signs_in(args), "passkey": null, "ssh": null, "card": null, "address": null,
            "_notes": s(args, "notes"), "_password": s(args, "password_value"),
        });
        if kind == "card" {
            let mut c = args.get("card").cloned().unwrap_or_else(|| json!({}));
            let e = s(&c, "expiry");
            c["number"] = json!(format::digits(&s(&c, "number")));
            c["expiry"] = json!(long_expiry(&e));
            item["card"] = card_info(&c);
            if s(&item, "title").is_empty() {
                let info = &item["card"];
                let last4 = s(info, "last4");
                item["title"] = json!(if last4.is_empty() {
                    format::brand_name(&s(info, "brand")).to_string()
                } else {
                    format!("{} •• {last4}", format::brand_name(&s(info, "brand")))
                });
            }
            item["_card"] = c;
        }
        if kind == "address" {
            let a = args.get("address").cloned().unwrap_or_else(|| json!({}));
            if s(&item, "title").is_empty() {
                item["title"] = json!("Home");
            }
            item["address"] = json!({"name": s(&a, "full_name"), "line1": s(&a, "line1"), "city": s(&a, "city"), "country": s(&a, "country")});
            item["_address"] = a;
        }
        st.items.push(item);
        return Some(json!({"ok": true, "item_id": id, "sync": sync}));
    }
    let id = s(args, "id");
    let Some(i) = st.items.iter_mut().find(|i| i["id"] == id.as_str()) else {
        return Some(fail("not-found", &format!("No item {id}.")));
    };
    if let Some(t) = args.get("title").and_then(Value::as_str).filter(|t| !t.is_empty()) {
        i["title"] = json!(t);
    }
    if let Some(u) = args.get("username") {
        i["username"] = u.clone();
    }
    if args.get("sign_in_with").is_some() {
        i["sign_in_with"] = signs_in(args);
    }
    if let Some(p) = args.get("password_value").and_then(Value::as_str).filter(|p| !p.is_empty()) {
        i["_password"] = json!(p);
        i["has_password"] = json!(true);
    }
    if let Some(n) = args.get("notes") {
        i["_notes"] = n.clone();
    }
    if args.get("clear_url").and_then(Value::as_bool) == Some(true) {
        i["urls"] = json!([]);
    }
    let mut add_to = |field: &str, add: Vec<Value>, rem: Vec<Value>| {
        let mut v = list(i, field);
        for x in add {
            if !v.contains(&x) {
                v.push(x);
            }
        }
        v.retain(|x| !rem.contains(x));
        i[field] = Value::Array(v);
    };
    add_to("urls", list(args, "url"), Vec::new());
    add_to("apps", list(args, "app"), list(args, "remove_app"));
    add_to("tags", list(args, "tag"), list(args, "remove_tag"));
    if let Some(c) = args.get("card").filter(|_| i["kind"] == "card") {
        let mut was = i["_card"].clone();
        if let (Value::Object(w), Value::Object(n)) = (&mut was, c) {
            for (k, v) in n {
                let v = match k.as_str() {
                    "number" => json!(format::digits(v.as_str().unwrap_or(""))),
                    "expiry" => json!(long_expiry(v.as_str().unwrap_or(""))),
                    _ => v.clone(),
                };
                w.insert(k.clone(), v);
            }
            if n.contains_key("number") && !n.contains_key("brand") {
                w.insert("brand".into(), json!(""));
            }
        }
        i["card"] = card_info(&was);
        i["_card"] = was;
    }
    if let Some(Value::Object(a)) = args.get("address").filter(|_| i["kind"] == "address") {
        let mut was = i["_address"].clone();
        if let Value::Object(w) = &mut was {
            for (k, v) in a {
                w.insert(k.clone(), v.clone());
            }
        }
        i["address"] = json!({"name": s(&was, "full_name"), "line1": s(&was, "line1"), "city": s(&was, "city"), "country": s(&was, "country")});
        i["_address"] = was;
    }
    if args.get("remove_passkey").and_then(Value::as_bool) == Some(true) {
        i["passkey"] = Value::Null;
        if let Some(t) = i["tags"].as_array_mut() {
            t.retain(|x| x != "Passkey");
        }
    }
    i["modified"] = json!(modified);
    Some(json!({"ok": true, "sync": sync}))
}

/// The demo's answer for `sign_in_with`: "Google" → `{provider, name}`.
fn signs_in(args: &Value) -> Value {
    match args.get("sign_in_with").and_then(Value::as_str) {
        Some(p) if !p.is_empty() => json!({"provider": p.to_lowercase(), "name": p}),
        _ => Value::Null,
    }
}

/// "08/29" → "08/2029".
fn long_expiry(e: &str) -> String {
    if expiry_ok(e) {
        format!("{}/20{}", &e[..2], &e[3..])
    } else {
        e.to_string()
    }
}

/// A card's summary from its fields (devmock.js `cardInfo`).
fn card_info(c: &Value) -> Value {
    let s = |k: &str| c.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let number = format::digits(&s("number"));
    let brand = if s("brand").is_empty() {
        format::brand_of(&number).to_string()
    } else {
        s("brand")
    };
    json!({
        "brand": brand,
        "last4": if number.len() >= 10 { number[number.len() - 4..].to_string() } else { String::new() },
        "expiry": s("expiry"),
        "holder": s("holder"),
        "has_number": !number.is_empty(),
        "has_security_code": !s("security_code").is_empty(),
        "has_pin": !s("pin").is_empty(),
    })
}

/// A scene's data: Saving… holds `edit`.
pub fn demo_scene(d: &mut Demo, scene: &str) {
    let b = crate::demo::scene_base(scene);
    if scene_editing(b).is_some() {
        // the editor's scenes run on an open safe (mock-shots.sh's `$U`)
        d.state.lock().expect("the demo's state").sw.locked = false;
    }
    if b == "edit-saving" {
        d.hung.push("edit".into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_number_goes_in_its_cards_groups() {
        assert_eq!(grouped("4242424242424242", "").expose(), "4242 4242 4242 4242");
        assert_eq!(grouped("3782 822463 10005", "").expose(), "3782 822463 10005");
        assert_eq!(grouped("378282246310005", "visa").expose(), "3782 8224 6310 005");
        assert_eq!(grouped("4242 42x", "").expose(), "4242 42");
        assert_eq!(grouped("", "").expose(), "");
        for (t, b) in [("5555555555554444", ""), ("36227206271667", ""), ("1234567890123456789012", "")] {
            assert_eq!(grouped(t, b).expose(), format::grouped(t, b), "{t}");
        }
    }

    #[test]
    fn the_expiry_is_mm_yy() {
        assert!(expiry_ok("08/29"));
        assert!(!expiry_ok("1"));
        assert!(!expiry_ok("08/2029"));
        assert_eq!(long_expiry("08/29"), "08/2029");
    }

    #[test]
    fn the_countries_go_by_name() {
        let c = countries();
        assert!(c.len() > 200);
        assert!(c.windows(2).all(|w| w[0].1.to_lowercase() <= w[1].1.to_lowercase()));
        assert_eq!(c[0].1, "Afghanistan");
    }

    #[test]
    fn notes_and_their_edits_never_print() {
        let n = Notes::of(&Secret::new("recovery 1234".into()));
        let e = NotesEdit(text_editor::Action::Edit(text_editor::Edit::Paste(
            std::sync::Arc::new("pasted 5678".into()),
        )));
        let d = format!("{n:?} {e:?} {:?}", m(Msg::Notes(e.clone())));
        assert!(!d.contains("1234") && !d.contains("5678"), "{d}");
        assert_eq!(n.secret().expose(), "recovery 1234");
    }
}
