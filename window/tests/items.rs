//! The items slice: the editor (new and edit, every kind), the generator,
//! and the `--confirm` prompt — what each step asks of the daemon (the
//! recording stand-in: exact verbs and fields), each secret in exactly the
//! one request it belongs to, what the window keeps afterwards, what `{:?}`
//! prints; then the same against a real sandboxed `ewe-safed`.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::*;
use ewe::iced::widget::text_editor::{Action, Edit};
use safe_window::Message;
use safe_window::app::{KeyAct, NO_ANSWER, prompt_outcome};
use safe_window::back::events::{Event, SafeEvent};
use safe_window::back::{Api, Kind, PlaceArgs, Reply};
use safe_window::cx::{Editing, Filter};
use safe_window::demo::{Demo, MOCK_ADDRESS, MOCK_CARD};
use safe_window::launch::Launch;
use safe_window::parts::detail::Msg as D;
use safe_window::screens::edit::{Msg as E, NotesEdit, Way};
use safe_window::screens::{ScreenMsg, confirm, items};
use safe_window::secret::Secret;
use serde_json::{Value, json};

const GITHUB: &str = "0b6d2a1c-3333-4c3d-8e9f-0a1b2c3d4e03";
const DISCORD: &str = "0b6d2a1c-1111-4c3d-8e9f-0a1b2c3d4e01";
/// Signs in with Google, no password of its own.
const SPOTIFY: &str = "0b6d2a1c-9999-4c3d-8e9f-0a1b2c3d4e09";
/// The fixture's GitHub password (devmock's, fake).
const GITHUB_PW: &str = "Tq7!vR2#mZp9wL4@xK8s";
/// Test values only, never a real secret.
const NEW_PW: &str = "typed-pw-4417-Qz";
const NOTES: &str = "notes-secret-9931";

fn e(msg: E) -> Message {
    Message::Screen(ScreenMsg::Edit(msg))
}

fn detail(m: D) -> Message {
    Message::Screen(ScreenMsg::Items(items::Msg::Detail(m)))
}

fn select(id: &str) -> Message {
    Message::Screen(ScreenMsg::Items(items::Msg::Select(id.into())))
}

/// The New menu's kind (the list's New button).
fn new_of(k: Kind) -> Message {
    Message::Screen(ScreenMsg::Items(items::Msg::New(k)))
}

fn titled<'a>(a: &'a safe_window::Safe, title: &str) -> &'a safe_window::back::Item {
    let found = a.cx.items.iter().find(|i| i.title == title);
    found.unwrap_or_else(|| panic!("no item called {title}"))
}

fn paste(text: &str) -> Message {
    e(E::Notes(NotesEdit(Action::Edit(Edit::Paste(Arc::new(
        text.to_string(),
    ))))))
}

/// Nothing the window prints holds any of `secrets`.
fn assert_quiet(a: &safe_window::Safe, run: &Runner, secrets: &[&str]) {
    let dump = format!("{} {:?} {:?}", debug(&a.screens), run.log, a.cx.said);
    for s in secrets {
        assert!(!dump.contains(s), "{s} printed");
    }
}

/// The window open, `id`'s editor opened from its detail, its answers in.
fn editing(tap: &Arc<Tap>, run: &mut Runner, id: &str) -> safe_window::Safe {
    let mut a = started(tap, run);
    run.send(&mut a, select(id));
    run.settle(&mut a, STEP);
    tap.take();
    run.send(&mut a, detail(D::Edit));
    run.settle(&mut a, STEP);
    a
}

#[test]
fn a_new_login_sends_one_add_with_each_secret_once() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    tap.take();
    run.send(&mut a, Message::Key(KeyAct::New));
    run.settle(&mut a, STEP);
    // a new login opens with the generator, which asks the daemon
    assert!(
        a.screens
            .edit
            .open
            .as_ref()
            .is_some_and(|o| o.new && o.kind == Kind::Login)
    );
    assert!(a.screens.edit.pwgen.is_some());
    assert_eq!(tap.of("generate"), [json!({"length": 20})]);
    let generated = a
        .screens
        .edit
        .pwgen
        .as_ref()
        .unwrap()
        .value
        .expose()
        .to_string();
    assert_eq!(generated, "m2y$KhWu9FdSq5B*NkZx");
    // shown while typed, as 0.5.3 (a new item's own password)
    assert!(a.screens.edit.show_pw);
    for m in [
        e(E::Title("Bank".into())),
        e(E::Username("sam".into())),
        e(E::Password(Secret::new(NEW_PW.into()))),
        e(E::UrlText("https://bank.example.com".into())),
        e(E::AddUrl),
        e(E::TagText("money".into())),
        paste(NOTES),
    ] {
        run.send(&mut a, m);
    }
    run.send(&mut a, e(E::Save));
    run.settle(&mut a, STEP);
    let adds = tap.of("add");
    assert_eq!(adds.len(), 1);
    assert_eq!(
        adds[0],
        json!({
            "kind": "login", "title": "Bank", "username": "sam",
            "url": ["https://bank.example.com"], "app": [], "tag": ["money"],
            "password_value": NEW_PW, "notes": NOTES,
        })
    );
    // each secret in exactly that one request; the generated one in none
    assert_eq!(tap.holding(NEW_PW).len(), 1);
    assert_eq!(tap.holding(NOTES).len(), 1);
    assert!(tap.holding(&generated).is_empty());
    // done: the editor closed, the new item selected, said
    assert!(a.cx.ui.editing.is_none() && a.screens.edit.open.is_none());
    assert!(a.screens.edit.password.is_empty());
    assert_eq!(a.cx.said.as_deref(), Some("Added “Bank”."));
    assert!(
        a.cx.ui
            .selected
            .as_deref()
            .is_some_and(|s| s.contains("-ad"))
    );
    assert_quiet(&a, &run, &[NEW_PW, NOTES, &generated]);
}

#[test]
fn a_login_can_go_through_another_account_and_back() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    // the fixture's Spotify signs in with Google: the editor says so, and an
    // unchanged one sends nothing about it
    let mut a = editing(&tap, &mut run, SPOTIFY);
    assert_eq!(a.screens.edit.signs_in, "Google");
    run.send(&mut a, e(E::Title("Spotify Family".into())));
    run.send(&mut a, e(E::Save));
    run.settle(&mut a, STEP);
    assert_eq!(
        tap.of("edit"),
        [json!({"id": SPOTIFY, "title": "Spotify Family"})]
    );
    // its own password again: "" takes the account away
    tap.take();
    run.send(&mut a, detail(D::Edit));
    run.settle(&mut a, STEP);
    run.send(&mut a, e(E::SignsIn(String::new())));
    run.send(&mut a, e(E::Save));
    run.settle(&mut a, STEP);
    assert_eq!(tap.of("edit"), [json!({"id": SPOTIFY, "sign_in_with": ""})]);
    assert!(titled(&a, "Spotify Family").sign_in_with.is_none());
    // a new one, without a password
    tap.take();
    run.send(&mut a, Message::Key(KeyAct::New));
    run.settle(&mut a, STEP);
    for m in [
        e(E::Title("Notes".into())),
        e(E::Username("sam@example.org".into())),
        e(E::SignsIn("Google".into())),
        e(E::Save),
    ] {
        run.send(&mut a, m);
    }
    run.settle(&mut a, STEP);
    assert_eq!(
        tap.of("add"),
        [json!({
            "kind": "login", "title": "Notes", "username": "sam@example.org",
            "url": [], "app": [], "tag": [], "sign_in_with": "Google",
        })]
    );
    assert_eq!(titled(&a, "Notes").signs_in_with(), "Google");
}

#[test]
fn a_new_login_needs_a_title_and_sends_nothing_without_one() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    run.send(&mut a, Message::Key(KeyAct::New));
    run.settle(&mut a, STEP);
    run.send(&mut a, e(E::Password(Secret::new(NEW_PW.into()))));
    run.send(&mut a, e(E::Save));
    run.settle(&mut a, STEP);
    assert_eq!(a.screens.edit.error, "A title is needed.");
    assert!(tap.of("add").is_empty() && tap.holding(NEW_PW).is_empty());
    // what was typed stays to fix the title
    assert_eq!(a.screens.edit.password.expose(), NEW_PW);
    // Cancel: gone
    run.send(&mut a, e(E::Cancel));
    run.settle(&mut a, STEP);
    assert!(a.cx.ui.editing.is_none() && a.screens.edit.password.is_empty());
    assert_quiet(&a, &run, &[NEW_PW]);
}

#[test]
fn an_edit_loads_the_password_masked_and_sends_only_what_changed() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = editing(&tap, &mut run, GITHUB);
    // a login's notes always come with show; its password with one reveal
    // (both asked at once: in either order)
    let mut calls = tap.calls();
    calls.sort_by(|x, y| y.0.cmp(&x.0));
    assert_eq!(
        calls,
        [
            ("show".into(), json!({"id": GITHUB})),
            ("reveal".into(), json!({"id": GITHUB, "field": "password"})),
        ]
    );
    let st = &a.screens.edit;
    assert_eq!(st.password.expose(), GITHUB_PW);
    // masked: dots until the eye
    assert!(!st.show_pw);
    assert_eq!(st.urls, ["https://github.com", "https://github.com/login"]);
    assert_eq!(st.tags, ["work", "Passkey"]);
    assert_quiet(&a, &run, &[GITHUB_PW]);
    tap.take();
    run.send(&mut a, e(E::TogglePassword));
    assert!(a.screens.edit.show_pw);
    // a new password, a website removed, an app added, a tag removed
    run.send(&mut a, e(E::Password(Secret::new(NEW_PW.into()))));
    run.send(&mut a, e(E::RemoveUrl("https://github.com/login".into())));
    run.send(&mut a, e(E::AddApp("kitty".into())));
    run.send(&mut a, e(E::RemoveTag("Passkey".into())));
    run.send(&mut a, e(E::Save));
    run.settle(&mut a, STEP);
    assert_eq!(
        tap.of("edit"),
        [json!({
            "id": GITHUB, "password_value": NEW_PW, "clear_url": true, "url": ["https://github.com"],
            "app": ["kitty"], "remove_tag": ["Passkey"],
        })]
    );
    assert_eq!(tap.holding(NEW_PW).len(), 1);
    // the old password went nowhere
    assert!(tap.holding(GITHUB_PW).is_empty());
    assert_eq!(a.cx.said.as_deref(), Some("Saved."));
    assert!(a.cx.ui.editing.is_none());
    let st = &a.screens.edit;
    assert!(st.password.is_empty() && st.was_password.is_empty() && !st.show_pw);
    assert_quiet(&a, &run, &[GITHUB_PW, NEW_PW]);
}

#[test]
fn an_unchanged_edit_sends_nothing_and_says_saved() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = editing(&tap, &mut run, GITHUB);
    tap.take();
    run.send(&mut a, e(E::Save));
    run.settle(&mut a, STEP);
    assert!(tap.of("edit").is_empty());
    assert_eq!(a.cx.said.as_deref(), Some("Saved."));
    assert!(a.cx.ui.editing.is_none());
}

#[test]
fn a_card_edit_reveals_its_three_fields_masked_and_sends_only_the_changed_one() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    run.send(&mut a, Message::Pick(Filter::kind(Kind::Card)));
    run.send(&mut a, select(MOCK_CARD));
    run.settle(&mut a, STEP);
    tap.take();
    run.send(&mut a, detail(D::Edit));
    run.settle(&mut a, STEP);
    let mut names = tap.names();
    names.sort();
    assert_eq!(names, ["reveal", "reveal", "reveal", "show"]);
    assert_eq!(
        tap.of("show"),
        [json!({"id": MOCK_CARD, "reveal_notes": true})]
    );
    let st = &a.screens.edit;
    assert_eq!(st.number.expose(), "4242 4242 4242 4242");
    assert_eq!((st.code.expose(), st.pin.expose()), ("123", "4321"));
    assert!(!st.show_number && !st.show_code && !st.show_pin);
    assert_eq!(
        (st.holder.as_str(), st.expiry.as_str(), st.brand.as_str()),
        ("Sam Shepherd", "08/29", "")
    );
    assert_eq!(st.notes.secret().expose(), "Daily card. Bank: Ewe Bank.");
    assert_quiet(
        &a,
        &run,
        &[
            "4242424242424242",
            "4242 4242 4242 4242",
            "4321",
            "Daily card",
        ],
    );
    tap.take();
    run.send(&mut a, e(E::Code(Secret::new(" 987 ".into()))));
    run.send(&mut a, e(E::Save));
    run.settle(&mut a, STEP);
    assert_eq!(
        tap.of("edit"),
        [json!({"id": MOCK_CARD, "card": {"security_code": "987"}})]
    );
    assert!(tap.holding("4242424242424242").is_empty() && tap.holding("4321").is_empty());
    assert!(a.cx.ui.editing.is_none());
    let st = &a.screens.edit;
    assert!(st.number.is_empty() && st.code.is_empty() && st.pin.is_empty());
    assert!(st.was_card.number.is_empty() && st.was_card.pin.is_empty());
}

#[test]
fn a_new_card_sends_its_digits_once_and_checks_the_expiry() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    run.send(&mut a, Message::Pick(Filter::kind(Kind::Card)));
    run.send(&mut a, new_of(Kind::Card));
    run.settle(&mut a, STEP);
    assert_eq!(a.screens.edit.kind, Kind::Card);
    // number and code shown while typed, the PIN not (0.5.3)
    let st = &a.screens.edit;
    assert!(st.show_number && st.show_code && !st.show_pin && st.pwgen.is_none());
    tap.take();
    run.send(
        &mut a,
        e(E::Number(Secret::new("4242-4242-4242-4241".into()))),
    );
    assert_eq!(a.screens.edit.number.expose(), "4242 4242 4242 4241");
    let (brand, warning, title) = safe_window::screens::edit::card_facts(&a.screens.edit);
    assert_eq!(brand, "visa");
    assert_eq!(
        warning,
        "The card number doesn’t pass the card check. Check it for a typo."
    );
    assert_eq!(title, "Visa •• 4241");
    // a half expiry is refused before anything is sent
    run.send(&mut a, e(E::Expiry("1".into())));
    run.send(&mut a, e(E::Save));
    run.settle(&mut a, STEP);
    assert_eq!(
        a.screens.edit.error,
        "The expiry is a month and a year: MM/YY."
    );
    assert!(tap.of("add").is_empty());
    run.send(&mut a, e(E::Expiry("0829".into())));
    assert_eq!(a.screens.edit.expiry, "08/29");
    run.send(&mut a, e(E::Code(Secret::new("321".into()))));
    run.send(&mut a, e(E::Pin(Secret::new("9876".into()))));
    run.send(&mut a, e(E::Holder(" Sam Shepherd ".into())));
    run.send(&mut a, e(E::Save));
    run.settle(&mut a, STEP);
    assert_eq!(
        tap.of("add"),
        [json!({"kind": "card", "tag": [], "card": {
            "holder": "Sam Shepherd", "number": "4242424242424241", "expiry": "08/29",
            "security_code": "321", "pin": "9876",
        }})]
    );
    for s in ["4242424242424241", "9876"] {
        assert_eq!(tap.holding(s).len(), 1, "{s}");
    }
    // the title left empty is the card's own
    assert_eq!(a.cx.said.as_deref(), Some("Added “Visa •• 4241”."));
    assert_quiet(
        &a,
        &run,
        &["4242424242424241", "4242 4242 4242 4241", "9876"],
    );
}

#[test]
fn an_address_edit_sends_only_the_parts_that_changed() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    run.send(&mut a, Message::Pick(Filter::kind(Kind::Address)));
    run.send(&mut a, select(MOCK_ADDRESS));
    run.settle(&mut a, STEP);
    tap.take();
    run.send(&mut a, detail(D::Edit));
    run.settle(&mut a, STEP);
    assert_eq!(
        tap.calls(),
        [(
            "show".into(),
            json!({"id": MOCK_ADDRESS, "reveal_notes": true})
        )]
    );
    assert_eq!(a.screens.edit.addr[2], "12 Rustaveli Ave");
    assert_eq!(a.screens.edit.addr[3], "Flat 4");
    assert_eq!(a.screens.edit.addr[7], "GE");
    tap.take();
    run.send(&mut a, e(E::Part(3, "Flat 5 ".into())));
    run.send(&mut a, e(E::Part(7, "NZ".into())));
    run.send(&mut a, e(E::Save));
    run.settle(&mut a, STEP);
    assert_eq!(
        tap.of("edit"),
        [json!({"id": MOCK_ADDRESS, "address": {"line2": "Flat 5", "country": "NZ"}})]
    );
}

#[test]
fn a_new_note_sends_its_text_as_notes() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    run.send(&mut a, Message::Pick(Filter::kind(Kind::Note)));
    run.send(&mut a, new_of(Kind::Note));
    run.settle(&mut a, STEP);
    tap.take();
    run.send(&mut a, e(E::Title("Wi-Fi".into())));
    run.send(&mut a, paste(NOTES));
    run.send(&mut a, e(E::Save));
    run.settle(&mut a, STEP);
    assert_eq!(
        tap.of("add"),
        [json!({"kind": "note", "tag": [], "title": "Wi-Fi", "notes": NOTES})]
    );
    assert_eq!(tap.holding(NOTES).len(), 1);
    assert_quiet(&a, &run, &[NOTES]);
}

#[test]
fn the_generator_asks_the_daemon_and_use_moves_its_password_into_the_field() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = editing(&tap, &mut run, DISCORD);
    tap.take();
    run.send(&mut a, e(E::ToggleGen));
    run.settle(&mut a, STEP);
    use safe_window::screens::edit::generator::Msg as G;
    // one at a time: each roll is asked off the UI thread
    for g in [G::Symbols(false), G::Length(8.0), G::Way(Way::Words)] {
        run.send(&mut a, e(E::Gen(g)));
        run.settle(&mut a, STEP);
    }
    assert_eq!(
        tap.of("generate"),
        [
            json!({"length": 20}),
            json!({"length": 20, "no_symbols": true}),
            json!({"length": 8, "no_symbols": true}),
            json!({"words": 5}),
        ]
    );
    let g = a.screens.edit.pwgen.as_ref().unwrap();
    assert_eq!(g.value.expose(), "amble-crisp-lantern-oyster-velvet");
    assert_eq!(g.bits, 65);
    run.send(&mut a, e(E::Gen(G::Use)));
    let st = &a.screens.edit;
    assert!(st.pwgen.is_none() && st.show_pw);
    assert_eq!(st.password.expose(), "amble-crisp-lantern-oyster-velvet");
    run.send(&mut a, e(E::Save));
    run.settle(&mut a, STEP);
    // the generated password leaves only in the edit; never a copy (the
    // window has no clipboard): nothing but generate and edit was asked
    assert_eq!(tap.holding("amble-crisp-lantern-oyster-velvet").len(), 1);
    assert_eq!(
        tap.of("edit")[0]["password_value"],
        "amble-crisp-lantern-oyster-velvet"
    );
    let names = tap.names();
    let at = names.iter().position(|n| n == "edit").expect("an edit");
    assert!(names[..at].iter().all(|n| n == "generate"), "{names:?}");
    // then only the refresh `changed` asks for (the item's summary, its notes)
    assert!(
        names
            .iter()
            .all(|n| ["generate", "edit", "status", "list", "show"].contains(&n.as_str())),
        "{names:?}"
    );
    // no tool either (the start's `[safe]` read aside)
    assert!(
        tap.tools
            .lock()
            .unwrap()
            .iter()
            .all(|t| t == "settings_get")
    );
    assert_quiet(&a, &run, &["amble-crisp", "m2y$KhWu9F"]);
}

#[test]
fn a_late_generate_or_reveal_lands_nowhere() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    run.send(&mut a, select(GITHUB));
    run.settle(&mut a, STEP);
    // the editor opens and goes before its answers come
    run.send(&mut a, detail(D::Edit));
    run.send(&mut a, Message::Key(KeyAct::Escape));
    run.settle(&mut a, STEP);
    assert!(a.screens.edit.open.is_none() && a.screens.edit.password.is_empty());
    // another item's editor: GitHub's answers never land in it
    run.send(&mut a, detail(D::Edit));
    run.send(&mut a, select(DISCORD));
    run.send(&mut a, detail(D::Edit));
    run.settle(&mut a, STEP);
    let st = &a.screens.edit;
    assert_eq!(st.open, Some(Editing::edit(DISCORD, Kind::Login)));
    assert_eq!(st.title, "Discord");
    assert_ne!(st.password.expose(), GITHUB_PW);
    // an answer of an earlier opening, by hand
    let seq = st.seq;
    run.send(
        &mut a,
        e(E::Revealed(
            seq - 1,
            "password".into(),
            Err(Reply::fail("x", "x")),
        )),
    );
    let pw = a.screens.edit.password.expose().to_string();
    run.send(
        &mut a,
        e(E::Shown(seq - 1, Box::new(Err(Reply::fail("x", "x"))))),
    );
    assert_eq!(a.screens.edit.password.expose(), pw);
    // the generator closed: its late answer is dropped
    run.send(&mut a, e(E::ToggleGen));
    run.send(&mut a, e(E::ToggleGen));
    run.settle(&mut a, STEP);
    assert!(a.screens.edit.pwgen.is_none());
}

#[test]
fn a_late_reveal_never_writes_over_what_was_typed_and_save_waits_for_it() {
    use safe_window::back::Revealed;
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    run.send(&mut a, select(GITHUB));
    run.settle(&mut a, STEP);
    // the daemon is slow to reveal: the editor opens with its password out
    tap.hang("reveal");
    run.send(&mut a, detail(D::Edit));
    run.settle(&mut a, STEP);
    let seq = a.screens.edit.seq;
    assert!(a.screens.edit.loading > 0);
    // Save waits for what it compares with: nothing is sent
    tap.take();
    run.send(&mut a, e(E::Save));
    run.settle(&mut a, STEP);
    assert!(tap.of("edit").is_empty() && !a.screens.edit.saving);
    // the person types a new password (the generator's Use, a queued key)
    run.send(&mut a, e(E::Password(Secret::new(NEW_PW.into()))));
    // the old one comes late: it is what Save compares with, not the field
    run.send(
        &mut a,
        e(E::Revealed(
            seq,
            "password".into(),
            Ok(Revealed {
                value: Secret::new(GITHUB_PW.into()),
                expires_in: None,
            }),
        )),
    );
    assert_eq!(a.screens.edit.password.expose(), NEW_PW);
    assert_eq!(a.screens.edit.was_password.expose(), GITHUB_PW);
    // the last of the opening's answers in: Save sends what was typed
    tap.unhang("reveal");
    a.screens.edit.loading = 0;
    run.send(&mut a, e(E::Save));
    run.settle(&mut a, STEP);
    let edits = tap.of("edit");
    assert_eq!(edits.len(), 1, "{edits:?}");
    assert_eq!(edits[0]["password_value"], NEW_PW);
    assert_eq!(tap.holding(NEW_PW).len(), 1);
    assert!(tap.holding(GITHUB_PW).is_empty());
    assert_quiet(&a, &run, &[NEW_PW, GITHUB_PW]);
}

#[test]
fn while_an_edit_loads_its_secret_fields_take_no_typing() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    run.send(&mut a, select(GITHUB));
    run.settle(&mut a, STEP);
    tap.hang("reveal");
    run.send(&mut a, detail(D::Edit));
    run.settle(&mut a, STEP);
    assert!(a.screens.edit.loading > 0);
    // a click on the field and a key: nothing typed while it loads
    let typed = |a: safe_window::Safe| {
        let w = safe_window::Window(a);
        let core =
            ewe::test::core_sized::<safe_window::Window>(ewe::iced::Size::new(1040.0, 680.0));
        let mut ui = ewe::test::dark().app(&w, &core);
        let _ = ui.raw().click(safe_window::screens::edit::password_id());
        ui.type_text("x");
        let got = ui.messages();
        let typed = got
            .iter()
            .any(|m| matches!(m, Message::Screen(ScreenMsg::Edit(E::Password(_)))));
        (w.0, typed)
    };
    let (mut a, t) = typed(a);
    assert!(!t, "typed into a loading field");
    // once the reveal is in, the same click and key type
    tap.unhang("reveal");
    run.send(&mut a, Message::Key(KeyAct::Escape));
    run.send(&mut a, detail(D::Edit));
    run.settle(&mut a, STEP);
    assert_eq!(a.screens.edit.loading, 0);
    let (_, t) = typed(a);
    assert!(t, "the loaded field took no typing");
}

#[test]
fn the_editor_and_its_messages_print_no_personal_data() {
    // a title, a user name, a card's holder and expiry, an address: not
    // secrets, but nothing a log should hold
    const PERSONAL: &[&str] = &[
        "Ewe Bank savings",
        "sam.shepherd@example.org",
        "Samantha Q Shepherd",
        "09/31",
        "742 Evergreen Terrace",
        "Springfield",
        "zzqx-typed",
    ];
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    // a login edit
    run.send(&mut a, select(GITHUB));
    run.settle(&mut a, STEP);
    run.send(&mut a, detail(D::Edit));
    run.settle(&mut a, STEP);
    run.send(&mut a, e(E::Title(PERSONAL[0].into())));
    run.send(&mut a, e(E::Username(PERSONAL[1].into())));
    run.send(&mut a, e(E::UrlText("https://bank.example.org/sam".into())));
    run.send(&mut a, e(E::TagText("savings-sam".into())));
    let login = debug(&a.screens.edit);
    // a new card
    run.send(&mut a, new_of(Kind::Card));
    run.settle(&mut a, STEP);
    run.send(&mut a, e(E::Holder(PERSONAL[2].into())));
    run.send(&mut a, e(E::Expiry(PERSONAL[3].into())));
    let card = debug(&a.screens.edit);
    // a new address
    run.send(&mut a, new_of(Kind::Address));
    run.settle(&mut a, STEP);
    run.send(&mut a, e(E::Part(2, PERSONAL[4].into())));
    run.send(&mut a, e(E::Part(4, PERSONAL[5].into())));
    let address = debug(&a.screens.edit);
    // keys typed to search
    let typed = format!(
        "{:?}",
        Message::Typed(safe_window::secret::Words(PERSONAL[6].into()))
    );
    // the editor's own messages (the list's replies are the daemon's JSON)
    let edits: Vec<&Message> = run
        .log
        .iter()
        .filter(|m| matches!(m, Message::Screen(ScreenMsg::Edit(_))))
        .collect();
    assert!(!edits.is_empty());
    let sent = format!(
        "{:?}",
        [
            e(E::Title(PERSONAL[0].into())),
            e(E::Holder(PERSONAL[2].into())),
            e(E::Part(4, PERSONAL[5].into())),
            e(E::Saved(1, PERSONAL[0].into(), Reply(json!({"ok": true})))),
        ]
    );
    let dump = format!("{login} {card} {address} {typed} {edits:?} {sent}");
    for p in PERSONAL
        .iter()
        .chain(["GitHub", "sam-shepherd", "bank.example.org", "savings-sam"].iter())
    {
        assert!(!dump.contains(p), "{p} printed");
    }
    // what it does print: the shape, the lengths
    assert!(
        login.contains("title: ‹16›") && typed.contains("Words(10)"),
        "{login} {typed}"
    );
}

#[test]
fn a_lock_wipes_the_editor_and_its_secrets() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = editing(&tap, &mut run, GITHUB);
    run.send(&mut a, e(E::TogglePassword));
    run.send(&mut a, e(E::ToggleGen));
    run.settle(&mut a, STEP);
    assert!(!a.screens.edit.password.is_empty() && a.screens.edit.pwgen.is_some());
    // the daemon locked (it says so to every ask from now on)
    tap.demo.state.lock().unwrap().sw.locked = true;
    run.send(
        &mut a,
        Message::Event(Event::Safe(SafeEvent::Locked("user".into()))),
    );
    run.settle(&mut a, STEP);
    let st = &a.screens.edit;
    assert!(st.open.is_none() && st.password.is_empty() && st.was_password.is_empty());
    assert!(st.pwgen.is_none() && !st.show_pw && st.notes.secret().is_empty());
    assert_quiet(&a, &run, &[GITHUB_PW, "m2y$KhWu9F"]);
}

#[test]
fn esc_in_a_focused_field_closes_the_editor_as_0_5_3() {
    use ewe::iced::keyboard::{Key, Modifiers, key::Named};
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = editing(&tap, &mut run, GITHUB);
    assert!(a.cx.ui.editing.is_some());
    // a focused text field takes Esc (iced: captured); 0.5.3's window
    // `keydown` closed the editor all the same: Esc is the editor's then
    let esc = Key::Named(Named::Escape);
    let got = a
        .shortcuts()
        .dispatch(&esc, Modifiers::empty(), true)
        .cloned();
    assert!(matches!(got, Some(Message::Key(KeyAct::Escape))), "{got:?}");
    run.send(&mut a, Message::Key(KeyAct::Escape));
    run.settle(&mut a, STEP);
    assert!(a.cx.ui.editing.is_none() && a.screens.edit.password.is_empty());
    // with no editor up, a field keeps its Esc (it only blurs)
    let got = a
        .shortcuts()
        .dispatch(&esc, Modifiers::empty(), true)
        .cloned();
    assert!(got.is_none(), "{got:?}");
}

#[test]
fn ctrl_n_makes_a_login_whatever_the_list_as_0_5_3() {
    // Main.svelte's onkey: Ctrl+N is `newItem()` = a login (the New button
    // is the one that follows the list's kind)
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    run.send(&mut a, Message::Pick(Filter::kind(Kind::Card)));
    run.send(&mut a, Message::Key(KeyAct::New));
    run.settle(&mut a, STEP);
    let e = a.cx.ui.editing.clone().expect("an editor");
    assert!(e.new && e.kind == Kind::Login, "{e:?}");
}

#[test]
fn the_picker_lists_the_open_windows_but_the_logins_own() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = editing(&tap, &mut run, GITHUB);
    run.send(&mut a, e(E::AddApp("kitty".into())));
    run.send(&mut a, e(E::Pick));
    run.settle(&mut a, STEP);
    assert!(
        tap.tools
            .lock()
            .unwrap()
            .contains(&"window_classes".to_string())
    );
    assert_eq!(
        a.screens.edit.picker.as_deref(),
        Some(&["code", "discord", "firefox", "slack", "steam"].map(String::from)[..])
    );
    run.send(&mut a, e(E::AddApp("slack".into())));
    assert!(a.screens.edit.picker.is_none());
    assert_eq!(a.screens.edit.apps, ["github-desktop", "kitty", "slack"]);
}

#[test]
fn saving_holds_the_button_and_a_failure_says_the_daemons_sentence() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = editing(&tap, &mut run, GITHUB);
    tap.answer(
        "edit",
        json!({"ok": false, "error": "read-only", "message": "Safe can't save this file."}),
    );
    run.send(&mut a, e(E::Title("GitHub (work)".into())));
    run.send(&mut a, e(E::Password(Secret::new(NEW_PW.into()))));
    run.send(&mut a, e(E::Save));
    assert!(a.screens.edit.saving);
    run.settle(&mut a, STEP);
    let st = &a.screens.edit;
    assert!(!st.saving && a.cx.ui.editing.is_some());
    assert_eq!(st.error, "Safe can't save this file.");
    // the password went with the request; the title stays to try again
    assert!(st.password.is_empty() && st.title == "GitHub (work)");
    assert_eq!(tap.holding(NEW_PW).len(), 1);
}

// ── --confirm ───────────────────────────────────────────────────────────

fn cf(msg: confirm::Msg) -> Message {
    Message::Screen(ScreenMsg::Confirm(msg))
}

fn confirm_prompt(tap: &Arc<Tap>, run: &mut Runner) -> safe_window::Safe {
    started_with(
        tap,
        run,
        Launch::parse(
            &["--confirm", "--reason", "Fill Visa •• 4242 on shop.com"].map(String::from),
        ),
    )
}

#[test]
fn a_status_in_confirm_keeps_what_is_typed_and_esc_wipes_it() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = confirm_prompt(&tap, &mut run);
    run.send(&mut a, cf(confirm::Msg::Input(Secret::new(NEW_PW.into()))));
    // a status comes (another prompt's, the daemon back): the field stays
    let epoch = a.cx.epoch;
    run.send(
        &mut a,
        Message::Status(
            epoch,
            Reply(json!({"ok": true, "set_up": true, "locked": false})),
        ),
    );
    run.settle(&mut a, STEP);
    assert_eq!(a.screens.confirm.password.expose(), NEW_PW);
    // Esc closes it: the field goes with it
    run.send(&mut a, Message::Key(KeyAct::Escape));
    run.settle(&mut a, STEP);
    assert!(a.screens.confirm.password.is_empty());
    assert_eq!(
        prompt_outcome(&a.mode, a.answer.unwrap_or(NO_ANSWER), a.allowed),
        (1, None)
    );
    assert_quiet(&a, &run, &[NEW_PW]);
}

#[test]
fn confirm_exits_0_only_once_the_daemon_confirmed() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = confirm_prompt(&tap, &mut run);
    assert_eq!(tap.names(), ["status"]);
    run.send(&mut a, cf(confirm::Msg::Input(Secret::new("mock".into()))));
    run.send(&mut a, cf(confirm::Msg::Submit));
    // the field is empty while the daemon answers
    assert!(a.screens.confirm.password.is_empty() && a.screens.confirm.busy);
    assert_eq!(a.answer, None);
    run.run(&mut a, SOON, |a| a.answer.is_some());
    assert_eq!(a.answer, Some(0));
    assert_eq!(tap.of("confirm"), [json!({"password": "mock"})]);
    assert_eq!(tap.holding("mock").len(), 1);
    assert_eq!(prompt_outcome(&a.mode, 0, a.allowed), (0, None));
    assert_quiet(&a, &run, &["\"mock\""]);
}

#[test]
fn confirm_with_login_unlock_sends_the_login_password() {
    let tap = Tap::new(Demo::for_scene("prompt-confirm-login", true));
    let mut run = Runner::new();
    let mut a = confirm_prompt(&tap, &mut run);
    run.send(&mut a, cf(confirm::Msg::Input(Secret::new("login".into()))));
    run.send(&mut a, cf(confirm::Msg::Submit));
    run.run(&mut a, SOON, |a| a.answer.is_some());
    assert_eq!(tap.of("confirm"), [json!({"login_password": "login"})]);
    assert_eq!(a.answer, Some(0));
}

#[test]
fn a_wrong_password_an_error_or_an_old_answer_is_no_answer() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = confirm_prompt(&tap, &mut run);
    run.send(&mut a, cf(confirm::Msg::Input(Secret::new("nope".into()))));
    run.send(&mut a, cf(confirm::Msg::Submit));
    run.settle(&mut a, STEP);
    assert!(a.screens.confirm.wrong && a.screens.confirm.password.is_empty());
    assert_eq!(a.answer, None);
    assert_eq!(prompt_outcome(&a.mode, NO_ANSWER, false), (1, None));
    // the daemon's own error: said, no answer
    tap.answer(
        "confirm",
        json!({"ok": false, "error": "locked", "message": "Safe is locked."}),
    );
    run.send(&mut a, cf(confirm::Msg::Input(Secret::new("mock".into()))));
    run.send(&mut a, cf(confirm::Msg::Submit));
    run.settle(&mut a, STEP);
    assert_eq!(a.screens.confirm.error, "Safe is locked.");
    assert_eq!(a.answer, None);
    // a yes for an earlier submit counts for nothing
    let seq = a.screens.confirm.seq;
    run.send(
        &mut a,
        cf(confirm::Msg::Answered(seq - 1, Reply(json!({"ok": true})))),
    );
    run.settle(&mut a, STEP);
    assert_eq!(a.answer, None);
    // a reply without ok: true is no yes
    tap.answer("confirm", json!({"confirmed": true}));
    run.send(&mut a, cf(confirm::Msg::Input(Secret::new("mock".into()))));
    run.send(&mut a, cf(confirm::Msg::Submit));
    run.settle(&mut a, STEP);
    assert_eq!(a.answer, None);
}

#[test]
fn esc_and_a_compositor_close_answer_1_and_wipe_the_field() {
    use ewe::app::App;
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = confirm_prompt(&tap, &mut run);
    run.send(
        &mut a,
        cf(confirm::Msg::Input(Secret::new("half-typed".into()))),
    );
    run.send(&mut a, Message::Key(KeyAct::Escape));
    assert!(a.screens.confirm.password.is_empty());
    run.run(&mut a, SOON, |a| a.answer.is_some());
    assert_eq!(a.answer, Some(1));
    assert_eq!(prompt_outcome(&a.mode, 1, false), (1, None));
    assert!(tap.of("confirm").is_empty());
    // closed by the compositor while typing: no answer, the field wiped
    let mut run = Runner::new();
    let mut a = confirm_prompt(&tap, &mut run);
    run.send(
        &mut a,
        cf(confirm::Msg::Input(Secret::new("half-typed".into()))),
    );
    let mut p = safe_window::Prompt(a);
    let core = ewe::test::core_sized::<safe_window::Prompt>(ewe::iced::Size::new(560.0, 200.0));
    let w = core.windows[0].clone();
    let _ = p.window_closed(&core, w);
    assert_eq!(p.0.answer, None);
    assert!(p.0.screens.confirm.password.is_empty());
    assert_eq!(prompt_outcome(&p.0.mode, NO_ANSWER, false), (1, None));
    // a busy prompt closed: the daemon's yes, if it comes, is too late —
    // the process exits with what it had (no answer)
    let tap = Tap::unlocked();
    tap.hang("confirm");
    let mut run = Runner::new();
    let mut a = confirm_prompt(&tap, &mut run);
    run.send(&mut a, cf(confirm::Msg::Input(Secret::new("mock".into()))));
    run.send(&mut a, cf(confirm::Msg::Submit));
    run.settle(&mut a, STEP);
    assert!(a.screens.confirm.busy && a.answer.is_none());
}

#[test]
fn the_confirm_view_draws_no_typed_password() {
    use ewe::app::App;
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = confirm_prompt(&tap, &mut run);
    run.send(
        &mut a,
        cf(confirm::Msg::Input(Secret::new("drawn-never-77".into()))),
    );
    let p = safe_window::Prompt(a);
    let core = ewe::test::core_sized::<safe_window::Prompt>(ewe::iced::Size::new(560.0, 200.0));
    let mut ui = ewe::test::app(&p, &core);
    assert!(ui.has_text("Fill Visa •• 4242 on shop.com"));
    assert!(ui.has_text("Esc cancels."));
    assert!(!ui.has_text("drawn-never-77"));
    let _ = p.title();
}

#[test]
fn the_editor_view_draws_no_masked_secret() {
    use ewe::app::App;
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let a = editing(&tap, &mut run, GITHUB);
    let w = safe_window::Window(a);
    let core = ewe::test::core_sized::<safe_window::Window>(ewe::iced::Size::new(1040.0, 680.0));
    let mut ui = ewe::test::app(&w, &core);
    assert!(ui.has_text("Edit login"));
    assert!(!ui.has_text(GITHUB_PW));
    let _ = w.title();
}

// ── a real sandboxed ewe-safed ──────────────────────────────────────────

/// Test values only, never a real secret.
const MASTER: &str = "correct horse battery";
const PW1: &str = "first-pw-Zq9-2211";
const PW2: &str = "second-pw-Rk4-8803";

static N: AtomicUsize = AtomicUsize::new(0);

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn daemon_exe() -> PathBuf {
    let p = repo().join("target/debug/ewe-safed");
    if !p.exists() {
        let ok = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
            .args(["build", "-q", "-p", "ewe-safed"])
            .current_dir(repo())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(
            ok && p.exists(),
            "no {}: run `cargo build -p ewe-safed`",
            p.display()
        );
    }
    p
}

fn write_exec(path: &Path, body: &str) {
    std::fs::write(path, body).expect("script");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
}

/// tests/daemon.rs' sandbox: its own XDG dirs and HOME, a short runtime dir,
/// no logind, a cheap KDF, a fake ewe-conf, wl-copy and `op`.
struct Sandbox {
    root: PathBuf,
    run: PathBuf,
    daemon: Option<Child>,
}

impl Sandbox {
    fn new() -> Sandbox {
        let n = N.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!("safe-items-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let run = PathBuf::from(format!("/tmp/si-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&run);
        for d in ["state", "config", "data", "home", "bin"] {
            std::fs::create_dir_all(root.join(d)).expect("mkdir");
        }
        std::fs::create_dir_all(&run).expect("mkdir");
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        let bin = root.join("bin");
        let r = root.display();
        write_exec(
            &bin.join("ewe-conf"),
            "#!/bin/sh\nif [ \"$1\" = get ]; then echo '{\"error\": \"no-key\"}'; exit 1; fi\necho '{\"ok\": true}'\n",
        );
        write_exec(
            &bin.join("wl-copy"),
            &format!(
                "#!/bin/sh\nif [ \"$1\" = --clear ]; then rm -f {r}/clip; else cat > {r}/clip; fi\n"
            ),
        );
        write_exec(&bin.join("op"), "#!/bin/sh\necho 'fake op' >&2\nexit 1\n");
        Sandbox {
            root,
            run,
            daemon: None,
        }
    }

    fn socket(&self) -> PathBuf {
        self.run.join("ewe-safe.sock")
    }

    fn start(&mut self) {
        let p = |d: &str| self.root.join(d).display().to_string();
        let log = std::fs::File::create(self.root.join("daemon.log")).expect("log");
        let child = Command::new(daemon_exe())
            .env_clear()
            .env("HOME", p("home"))
            .env("PATH", format!("{}:/usr/bin:/bin", p("bin")))
            .env("XDG_RUNTIME_DIR", self.run.display().to_string())
            .env("XDG_STATE_HOME", p("state"))
            .env("XDG_CONFIG_HOME", p("config"))
            .env("XDG_DATA_HOME", p("data"))
            .env("EWE_SAFE_NO_LOGIND", "1")
            .env("EWE_SAFE_KDF_ITERATIONS", "2")
            .env("EWE_SAFE_OP", format!("{}/op", p("bin")))
            .env("WAYLAND_DISPLAY", "wayland-test")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .expect("ewe-safed");
        self.daemon = Some(child);
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(15) {
            if self.call("ping", json!({}))["ok"] == true {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!(
            "the daemon didn't answer: {}",
            std::fs::read_to_string(self.root.join("daemon.log")).unwrap_or_default()
        );
    }

    fn call(&self, verb: &str, args: Value) -> Value {
        match safe_client::Connection::open_at(&self.socket()) {
            Ok(mut c) => c.call(verb, args, safe_client::SLOW),
            Err(v) => v,
        }
    }

    fn api(&self) -> Api {
        Api::sandboxed(self.socket(), Some("wayland-test".into()))
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        if let Some(mut c) = self.daemon.take() {
            let _ = Command::new("kill")
                .arg("-TERM")
                .arg(c.id().to_string())
                .status();
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                if let Ok(Some(_)) = c.try_wait() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = std::fs::remove_dir_all(&self.run);
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// A sandbox with an empty, open safe on "this computer".
fn an_open_safe() -> Sandbox {
    let mut s = Sandbox::new();
    s.start();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let made = rt.block_on(s.api().init(
        PlaceArgs {
            place: "local".into(),
            ..PlaceArgs::default()
        },
        Secret::new(MASTER.into()),
    ));
    assert!(made.ok(), "init: {made:?}");
    let st = s.call("status", json!({}));
    if st["locked"] == true {
        assert_eq!(s.call("unlock", json!({"password": MASTER}))["ok"], true);
    }
    s
}

#[test]
fn the_editor_adds_a_login_edits_its_password_and_reads_it_back_from_a_real_daemon() {
    let s = an_open_safe();
    let mut run = Runner::new();
    let mut a = safe_window::Safe::new(s.api(), false, Launch::default());
    let t = a.start();
    run.push(t);
    run.run(&mut a, SOON, |a| a.cx.status.is_some() && !a.cx.locked());
    assert!(a.cx.set_up());

    // a new login: the daemon's generator answers, then the form is saved
    run.send(&mut a, Message::Key(KeyAct::New));
    run.run(&mut a, SOON, |a| {
        a.screens
            .edit
            .pwgen
            .as_ref()
            .is_some_and(|g| !g.value.is_empty())
    });
    let generated = a
        .screens
        .edit
        .pwgen
        .as_ref()
        .unwrap()
        .value
        .expose()
        .to_string();
    assert_eq!(generated.chars().count(), 20);
    run.send(&mut a, e(E::Title("Bank".into())));
    run.send(&mut a, e(E::Username("sam".into())));
    run.send(&mut a, e(E::Password(Secret::new(PW1.into()))));
    run.send(&mut a, e(E::Save));
    run.run(&mut a, SOON, |a| a.cx.ui.editing.is_none());
    assert!(a.screens.edit.error.is_empty(), "{}", a.screens.edit.error);
    let id = a.cx.ui.selected.clone().expect("the new item selected");
    // the daemon's `changed` (the runner has no subscriptions)
    run.send(&mut a, Message::Event(Event::Safe(SafeEvent::Changed)));
    run.run(&mut a, SOON, |a| a.cx.items.iter().any(|i| i.id == id));
    let pw = s.call("reveal", json!({"id": id, "field": "password"}));
    assert_eq!(pw["value"], PW1);

    // edit it: the password loaded masked, a new one saved
    run.send(&mut a, select(&id));
    run.send(&mut a, detail(D::Edit));
    // the reveal AND `show` answered (they race): Save waits for both, so
    // one still loading would drop the Save below
    run.run(&mut a, SOON, |a| {
        !a.screens.edit.password.is_empty() && a.screens.edit.loading == 0
    });
    assert_eq!(a.screens.edit.password.expose(), PW1);
    assert!(!a.screens.edit.show_pw);
    run.send(&mut a, e(E::Password(Secret::new(PW2.into()))));
    run.send(&mut a, e(E::Save));
    run.run(&mut a, SOON, |a| a.cx.ui.editing.is_none());
    assert!(a.screens.edit.error.is_empty(), "{}", a.screens.edit.error);
    assert_eq!(a.cx.said.as_deref(), Some("Saved."));
    run.send(&mut a, Message::Event(Event::Safe(SafeEvent::Changed)));
    run.settle(&mut a, STEP);

    // read back: the daemon, and the window's own reveal
    let pw = s.call("reveal", json!({"id": id, "field": "password"}));
    assert_eq!(pw["value"], PW2);
    run.send(&mut a, detail(D::Reveal("password".into())));
    run.run(&mut a, SOON, |a| !a.screens.items.detail.shown.is_empty());
    assert_eq!(a.screens.items.detail.shown.expose(), PW2);
    let dump = format!("{:?} {:?}", a.screens, run.log);
    for secret in [PW1, PW2, MASTER, generated.as_str()] {
        assert!(!dump.contains(secret), "a secret printed");
    }

    // and the card fill's confirm: the master password, then yes
    let mut run = Runner::new();
    let mut p = safe_window::Safe::new(
        s.api(),
        false,
        Launch::parse(&["--confirm", "--reason", "Fill a card"].map(String::from)),
    );
    let t = p.start();
    run.push(t);
    run.run(&mut p, SOON, |p| p.cx.status.is_some());
    run.send(
        &mut p,
        cf(confirm::Msg::Input(Secret::new("not-it".into()))),
    );
    run.send(&mut p, cf(confirm::Msg::Submit));
    run.run(&mut p, SOON, |p| p.screens.confirm.wrong);
    assert_eq!(p.answer, None);
    run.send(&mut p, cf(confirm::Msg::Input(Secret::new(MASTER.into()))));
    run.send(&mut p, cf(confirm::Msg::Submit));
    run.run(&mut p, SOON, |p| p.answer.is_some());
    assert_eq!(p.answer, Some(0));
}

#[test]
fn an_ssh_key_edits_its_title_tags_and_notes_and_reveals_nothing() {
    const KEY: &str = safe_window::demo::MOCK_SSH;
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    run.send(&mut a, Message::Pick(Filter::kind(Kind::SshKey)));
    run.send(&mut a, select(KEY));
    run.settle(&mut a, STEP);
    tap.take();
    run.send(&mut a, detail(D::Edit));
    run.settle(&mut a, STEP);
    // its notes with show; no key, no passphrase revealed
    assert_eq!(
        tap.calls(),
        [("show".into(), json!({"id": KEY, "reveal_notes": true}))]
    );
    assert_eq!(a.screens.edit.kind, Kind::SshKey);
    tap.take();
    run.send(&mut a, e(E::Title("GitHub key (laptop)".into())));
    run.send(&mut a, e(E::TagText("git".into())));
    run.send(&mut a, e(E::Save));
    run.settle(&mut a, STEP);
    assert_eq!(
        tap.of("edit"),
        [json!({"id": KEY, "title": "GitHub key (laptop)", "tag": ["git"]})]
    );
}

#[test]
fn the_generator_opens_by_itself_only_where_asked_and_a_late_save_frees_the_busy_verb() {
    let tap = Tap::unlocked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    // a scene's `gen=1` is for the next editor only
    a.cx.ui.gen_open = true;
    run.send(&mut a, Message::Key(KeyAct::New));
    run.settle(&mut a, STEP);
    assert!(a.screens.edit.pwgen.is_some() && !a.cx.ui.gen_open);
    run.send(&mut a, e(E::Cancel));
    run.send(&mut a, select(DISCORD));
    run.send(&mut a, detail(D::Edit));
    run.settle(&mut a, STEP);
    assert!(a.screens.edit.pwgen.is_none());
    // Save, then the editor goes before the answer: nothing stays busy
    run.send(&mut a, e(E::Title("Discord 2".into())));
    run.send(&mut a, e(E::Save));
    assert_eq!(a.cx.busy, "edit");
    run.send(&mut a, Message::Key(KeyAct::Escape));
    run.settle(&mut a, STEP);
    assert_eq!(a.cx.busy, "");
    assert_eq!(tap.of("edit").len(), 1);
}
