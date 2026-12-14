//! A secret never prints: every message and state that carries one says
//! `Secret(…)` under `{:?}`, through whole flows; and once hidden, locked or
//! left behind it is gone from the window's state.

mod common;

use common::*;
use safe_window::Message;
use safe_window::back::{Api, Item, ItemArgs, Revealed, Shown};
use safe_window::parts::detail::{Detail, Msg as D, Otp};
use safe_window::screens::{ScreenMsg, items, unlock};
use safe_window::secret::Secret;
use std::sync::Arc;

/// The dev mock's master password; quoted in the checks, since "mock" is
/// also part of the demo's fake key names.
const MASTER: &str = "mock";
const MASTER_Q: &str = "\"mock\"";
const TYPED: &str = "typed-pass-9931";
const GITHUB: &str = "0b6d2a1c-3333-4c3d-8e9f-0a1b2c3d4e03";
const GITHUB_PW: &str = "Tq7!vR2#mZp9wL4@xK8s";
const GITHUB_NOTES: &str = "Recovery codes are in the note";
const CARD_NUMBER: &str = "4242424242424242";
const CARD_GROUPED: &str = "4242 4242 4242 4242";
const CARD_PIN: &str = "4321";

fn never_shows(text: &str, secrets: &[&str]) {
    for s in secrets {
        assert!(!text.contains(s), "{s:?} printed in: {text}");
    }
}

#[test]
fn every_message_that_carries_a_secret_prints_without_it() {
    let s = || Secret::new(TYPED.into());
    let item = Item {
        id: "x".into(),
        title: "Bank".into(),
        ..Item::default()
    };
    let msgs: Vec<Message> = vec![
        Message::Screen(ScreenMsg::Unlock(unlock::Msg::Input(s()))),
        Message::Screen(ScreenMsg::Items(items::Msg::Detail(D::Shown(
            1,
            Box::new(Ok(Shown { item, notes: s() })),
        )))),
        Message::Screen(ScreenMsg::Items(items::Msg::Detail(D::Otp(
            1,
            Ok(Revealed {
                value: s(),
                expires_in: Some(21),
            }),
        )))),
        Message::Screen(ScreenMsg::Items(items::Msg::Detail(D::Revealed(
            1,
            1,
            "password".into(),
            Ok(Revealed {
                value: s(),
                expires_in: None,
            }),
        )))),
    ];
    for m in &msgs {
        never_shows(&debug(m), &[TYPED]);
    }
    let args = ItemArgs::new()
        .set("title", "Bank")
        .secret("password_value", s())
        .secret("notes", s())
        .card("number", s())
        .card("pin", s());
    never_shows(&debug(&args), &[TYPED]);
    let g = safe_window::back::Generated {
        value: s(),
        bits: 99,
    };
    never_shows(&debug(&g), &[TYPED]);
}

#[test]
fn every_state_that_holds_a_secret_prints_without_it() {
    let s = || Secret::new(TYPED.into());
    let d = Detail {
        id: Some("x".into()),
        notes: s(),
        shown: s(),
        revealed: Some(("number".into(), s())),
        otp: Some(Otp { code: s(), left: 3 }),
        ..Detail::default()
    };
    never_shows(&debug(&d), &[TYPED]);
    let u = unlock::State {
        password: s(),
        ..unlock::State::default()
    };
    never_shows(&debug(&u), &[TYPED]);
}

#[test]
fn whole_flows_never_print_a_secret_in_any_message_or_state() {
    let tap = Tap::locked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    // unlock with the master password
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Unlock(unlock::Msg::Input(Secret::new(
            MASTER.into(),
        )))),
    );
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Unlock(unlock::Msg::Submit)),
    );
    run.settle(&mut a, STEP);
    // a login: its notes, its code, its password shown
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Items(items::Msg::Select(GITHUB.into()))),
    );
    run.settle(&mut a, STEP);
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Items(items::Msg::Detail(D::Reveal(
            "password".into(),
        )))),
    );
    run.settle(&mut a, STEP);
    assert_eq!(a.screens.items.detail.shown.expose(), GITHUB_PW);
    never_shows(
        &debug(&a.screens),
        &[GITHUB_PW, GITHUB_NOTES, "284 957", MASTER_Q],
    );
    // a card: its number and PIN shown
    let card = safe_window::demo::MOCK_CARD;
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Items(items::Msg::Select(card.into()))),
    );
    run.settle(&mut a, STEP);
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Items(items::Msg::Detail(D::Reveal(
            "number".into(),
        )))),
    );
    run.settle(&mut a, STEP);
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Items(items::Msg::Detail(D::Reveal(
            "pin".into(),
        )))),
    );
    run.settle(&mut a, STEP);
    never_shows(&debug(&a.screens), &[CARD_NUMBER, CARD_GROUPED, CARD_PIN]);
    // every message the window handled, printed: no secret in any of them
    let log = format!("{:?}", run.log);
    never_shows(
        &log,
        &[
            MASTER_Q,
            GITHUB_PW,
            GITHUB_NOTES,
            "284957",
            CARD_NUMBER,
            CARD_GROUPED,
            "Daily card. Bank",
        ],
    );
    // the toasts and the last error say nothing secret either
    never_shows(
        &format!("{:?} {:?}", a.cx.said, a.cx.error),
        &[GITHUB_PW, CARD_NUMBER, MASTER_Q],
    );
}

#[test]
fn a_secret_is_only_in_the_request_it_belongs_to() {
    let tap = Tap::locked();
    let mut run = Runner::new();
    let mut a = started(&tap, &mut run);
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Unlock(unlock::Msg::Input(Secret::new(
            MASTER.into(),
        )))),
    );
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Unlock(unlock::Msg::Submit)),
    );
    run.settle(&mut a, STEP);
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Items(items::Msg::Select(GITHUB.into()))),
    );
    run.send(
        &mut a,
        Message::Screen(ScreenMsg::Items(items::Msg::Detail(D::Copy(
            "password".into(),
        )))),
    );
    run.settle(&mut a, STEP);
    // the master password: one request, `unlock`, under `password`
    let with = tap.holding(&format!("\"{MASTER}\""));
    assert_eq!(with.len(), 1, "{with:?}");
    assert_eq!(with[0].0, "unlock");
    assert_eq!(with[0].1["password"], MASTER);
    // a copy names the field: the value never leaves the daemon
    assert!(tap.holding(GITHUB_PW).is_empty());
}

#[test]
fn the_transport_wipes_what_it_sent() {
    // a stand-in that keeps the arguments it was given, after it handled them
    struct Keep(std::sync::Mutex<Vec<serde_json::Value>>);
    impl safe_window::back::Transport for Keep {
        fn call(
            &self,
            _verb: &str,
            args: serde_json::Value,
            _w: std::time::Duration,
        ) -> serde_json::Value {
            let mut args = args;
            safe_client::scrub(&mut args);
            self.0.lock().unwrap().push(args);
            serde_json::json!({"ok": true})
        }
        fn tool(&self, _n: &str, _a: &serde_json::Value) -> serde_json::Value {
            serde_json::json!({"ok": true})
        }
        fn check_login(&self, _p: &Secret) -> serde_json::Value {
            serde_json::json!({"ok": true})
        }
    }
    let keep = Arc::new(Keep(Default::default()));
    let api = Api::stand_in(keep.clone());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        api.unlock(Secret::new(TYPED.into())).await;
        api.passwd(Some(Secret::new(TYPED.into())), Secret::new(TYPED.into()))
            .await;
        api.add(
            ItemArgs::new()
                .set("title", "T")
                .secret("password_value", Secret::new(TYPED.into()))
                .card("pin", Secret::new(TYPED.into())),
        )
        .await;
        api.ssh_takeover(false, vec![("/k".into(), Secret::new(TYPED.into()))])
            .await;
    });
    let kept = format!("{:?}", keep.0.lock().unwrap());
    never_shows(&kept, &[TYPED]);
    assert!(kept.contains("\"T\""), "{kept}");
}

#[test]
fn a_reveal_reply_keeps_no_copy_of_its_value() {
    let tap = Tap::unlocked();
    let api = Api::stand_in(tap.clone());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let r = rt
        .block_on(api.reveal(GITHUB.into(), "password".into()))
        .expect("a value");
    assert_eq!(r.value.expose(), GITHUB_PW);
    never_shows(&debug(&r), &[GITHUB_PW]);
    let shown = rt
        .block_on(api.show(GITHUB.into(), false))
        .expect("the item");
    assert!(shown.notes.expose().starts_with(GITHUB_NOTES));
    never_shows(&debug(&shown), &[GITHUB_NOTES]);
}
