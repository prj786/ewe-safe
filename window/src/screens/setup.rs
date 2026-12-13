//! Setup.svelte (and the Emergency Kit) — **the setup slice**. Shown while
//! no safe is set up, or while `cx.ui.setup` keeps it until the kit is done
//! (the daemon already says `set_up` once the safe is made). Welcome, Place,
//! Master password, Emergency Kit — or Open: the safe ewe.conf names (a
//! machine restored from the ewe account) or any `.kdbx` file.
//!
//! **The secrets**: the new master password, typed twice ([`State::pw`],
//! [`State::pw2`]), and the master password that opens an existing safe
//! (`pw` on the Open step) — each a [`Secret`] (never printed, wiped on
//! drop). "Type it again" is checked against the first in place
//! ([`crate::secret::same`]: no copy). Create moves the first into `init` (the
//! second is wiped there and then), Open moves it into `open`: the fields
//! are empty while the daemon answers. A suggested passphrase arrives as a
//! secret and fills both. Leaving the screen, locking or closing wipes
//! what is typed.

pub mod emergency;

use std::time::Duration;

use ewe::iced::widget::{Id, column, container, row};
use ewe::prelude::*;
use ewe::theme::Text as TextClass;
use ewe::widget::{StepState, Variant, button, icon_button, step, step_indicator, text_field};
use serde_json::{Value, json};

use crate::app::Message;
use crate::back::{Generated, PlaceArgs, Reply};
use crate::cx::Cx;
use crate::demo::Demo;
use crate::format;
use crate::parts::kit::{self, Choice, md};
use crate::parts::pick;
use crate::screens::{Layers, ScreenMsg, Showing};
use crate::secret::Secret;
use crate::secret::same;

/// Where the setup screens are (Setup.svelte's `step`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Step {
    #[default]
    Welcome,
    Place,
    Password,
    Open,
    Kit,
}

impl Step {
    /// A scene's `step=` (`ui.setupStep`).
    pub fn parse(s: &str) -> Step {
        match s {
            "place" => Step::Place,
            "password" => Step::Password,
            "open" => Step::Open,
            "kit" => Step::Kit,
            _ => Step::Welcome,
        }
    }
}

#[derive(Debug)]
pub struct State {
    pub step: Step,
    /// The chosen place: "nextcloud" or "local".
    pub choice: &'static str,
    /// More places open.
    pub more: bool,
    /// `ewe-cloud status` (Null until it answers).
    pub cloud: Value,
    /// The safe to open (`{place, location}`).
    pub open_place: Option<PlaceArgs>,
    /// The master password: the new one, or the one that opens a safe.
    pub pw: Secret,
    /// "Type it again".
    pub pw2: Secret,
    pub show: bool,
    pub error: String,
    pub wrong: bool,
    /// On screen (the component mounted).
    pub mounted: bool,
    /// Numbers each request: an answer to an older one lands nowhere.
    pub seq: u64,
}

impl Default for State {
    fn default() -> State {
        State {
            step: Step::Welcome,
            choice: "nextcloud",
            more: false,
            cloud: Value::Null,
            open_place: None,
            pw: Secret::default(),
            pw2: Secret::default(),
            show: false,
            error: String::new(),
            wrong: false,
            mounted: false,
            seq: 0,
        }
    }
}

#[derive(Debug, Clone)]
pub enum Msg {
    /// `ewe-cloud status` answered.
    Cloud(Reply),
    CheckAgain,
    OpenEweSync,
    Go(Step),
    Choose(&'static str),
    More,
    OpenKnown,
    OpenFile,
    Picked(Option<String>),
    Pw(Secret),
    Pw2(Secret),
    /// The Open step's field (typing clears "Wrong password").
    OpenPw(Secret),
    ToggleShow,
    Suggest,
    Suggested(u64, Result<Generated, Reply>),
    Create,
    Created(u64, Reply),
    Open,
    Opened(u64, Reply),
    Print,
    Printed(bool),
    /// "I’ve kept it safe".
    Kept,
    /// A scene: the stage scrolled to its end.
    ScrollEnd,
    Nothing,
}

fn m(msg: Msg) -> Message {
    Message::Screen(ScreenMsg::Setup(msg))
}

pub fn stage_id() -> Id {
    Id::new("setup-stage")
}

pub fn pw_id() -> Id {
    Id::new("setup-pw")
}

pub fn pw2_id() -> Id {
    Id::new("setup-pw2")
}

const WRONG: &str = "Wrong password. Check Caps Lock and try again.";
const MISMATCH: &str = "The two passwords are not the same.";

fn signed_in(st: &State) -> bool {
    st.cloud.get("signed_in").and_then(Value::as_bool) == Some(true)
}

fn host(st: &State) -> String {
    let s = st.cloud.get("server").and_then(Value::as_str).unwrap_or("");
    s.trim_start_matches("https://")
        .trim_start_matches("http://")
        .to_string()
}

/// The safe ewe.conf names (`[safe] place`, `location`).
fn known(cx: &Cx) -> Option<(String, String)> {
    let p = cx.setting("place").as_str().filter(|p| !p.is_empty())?;
    let l = cx.setting("location").as_str().unwrap_or("");
    Some((p.to_string(), l.to_string()))
}

pub fn update(st: &mut State, cx: &mut Cx, msg: Msg) -> Task<Message> {
    match msg {
        Msg::Cloud(r) => {
            st.cloud = r.0;
            if !signed_in(st) {
                st.choice = "local";
            }
            Task::none()
        }
        Msg::CheckAgain => {
            let api = cx.api.clone();
            Task::perform(async move { api.cloud_status().await }, |r| m(Msg::Cloud(r)))
        }
        Msg::OpenEweSync => {
            let api = cx.api.clone();
            Task::perform(async move { api.open_ewe_sync().await }, |_| m(Msg::Nothing))
        }
        Msg::Go(step) => {
            if step == Step::Welcome {
                st.error.clear();
            }
            st.step = step;
            Task::none()
        }
        Msg::Choose(kind) => {
            st.choice = kind;
            Task::none()
        }
        Msg::More => {
            st.more = true;
            Task::none()
        }
        Msg::OpenKnown => {
            if let Some((place, location)) = known(cx) {
                st.open_place = Some(PlaceArgs {
                    place,
                    location: (!location.is_empty()).then_some(location),
                    ..PlaceArgs::default()
                });
                st.step = Step::Open;
            }
            Task::none()
        }
        Msg::OpenFile => pick::pick(cx, pick::Pick::Kdbx, |p| m(Msg::Picked(p))),
        Msg::Picked(Some(path)) => {
            st.open_place = Some(PlaceArgs {
                place: "local".into(),
                location: Some(path),
                ..PlaceArgs::default()
            });
            st.step = Step::Open;
            Task::none()
        }
        Msg::Picked(None) => Task::none(),
        Msg::Pw(s) => {
            st.pw = s;
            Task::none()
        }
        Msg::Pw2(s) => {
            st.pw2 = s;
            Task::none()
        }
        Msg::OpenPw(s) => {
            st.pw = s;
            st.wrong = false;
            Task::none()
        }
        Msg::ToggleShow => {
            st.show = !st.show;
            Task::none()
        }
        Msg::Suggest => {
            let words = cx
                .setting("generator_words")
                .as_u64()
                .or_else(|| cx.setting("generator_words").as_str().and_then(|s| s.parse().ok()))
                .unwrap_or(5);
            st.seq += 1;
            let seq = st.seq;
            let api = cx.api.clone();
            Task::perform(
                async move { api.generate(None, Some(words), false, false).await },
                move |r| m(Msg::Suggested(seq, r)),
            )
        }
        Msg::Suggested(seq, r) => {
            if seq != st.seq || !st.mounted || st.step != Step::Password {
                return Task::none();
            }
            if let Ok(g) = r {
                st.pw2 = g.value.clone();
                st.pw = g.value;
                st.show = true;
            }
            Task::none()
        }
        Msg::Create => {
            if cx.busy == "init" {
                return Task::none();
            }
            if st.pw.is_empty() || !same(&st.pw, &st.pw2) {
                st.error = MISMATCH.into();
                return Task::none();
            }
            st.error.clear();
            cx.ui.setup = true;
            // moved out of the fields at once: they are empty while the daemon answers
            let pw = std::mem::take(&mut st.pw);
            st.pw2.clear();
            st.seq += 1;
            let seq = st.seq;
            cx.busy = "init";
            let place = PlaceArgs {
                place: st.choice.to_string(),
                ..PlaceArgs::default()
            };
            let api = cx.api.clone();
            Task::perform(async move { api.init(place, pw).await }, move |r| {
                m(Msg::Created(seq, r))
            })
        }
        Msg::Created(seq, r) => {
            if cx.busy == "init" {
                cx.busy = "";
            }
            cx.take(&r);
            let refresh = if r.ok() {
                Task::done(Message::Refresh)
            } else {
                Task::none()
            };
            if seq != st.seq || !st.mounted {
                return refresh;
            }
            if !r.ok() {
                cx.ui.setup = false;
                st.error = r.message().unwrap_or("Couldn’t create the safe.").to_string();
                return Task::none();
            }
            st.step = Step::Kit;
            refresh
        }
        Msg::Open => {
            if cx.busy == "open" || st.pw.is_empty() {
                return Task::none();
            }
            st.error.clear();
            st.wrong = false;
            let pw = std::mem::take(&mut st.pw);
            st.seq += 1;
            let seq = st.seq;
            cx.busy = "open";
            let place = st.open_place.clone().unwrap_or_default();
            let api = cx.api.clone();
            Task::perform(async move { api.open(place, pw).await }, move |r| {
                m(Msg::Opened(seq, r))
            })
        }
        Msg::Opened(seq, r) => {
            if cx.busy == "open" {
                cx.busy = "";
            }
            cx.take(&r);
            if r.ok() {
                return Task::done(Message::Refresh);
            }
            if seq != st.seq || !st.mounted {
                return Task::none();
            }
            if r.error() == "wrong-key" {
                st.wrong = true;
                ewe::focus::to(pw_id())
            } else {
                st.error = r.message().unwrap_or("Couldn’t open the safe.").to_string();
                Task::none()
            }
        }
        Msg::Print => emergency::print(cx, emergency::facts(cx, &st.cloud), |ok| m(Msg::Printed(ok))),
        Msg::Printed(ok) => {
            if !ok {
                cx.say("ewe Safe couldn’t open the print dialog.", "circle-alert", None);
            }
            Task::none()
        }
        Msg::Kept => {
            cx.ui.setup = false;
            Task::none()
        }
        Msg::ScrollEnd => ewe::iced::widget::operation::snap_to_end(stage_id()),
        Msg::Nothing => Task::none(),
    }
}

/// The safe locked (or the window closes): drop every secret this screen
/// holds.
pub fn forget(st: &mut State) {
    st.pw.clear();
    st.pw2.clear();
    st.show = false;
}

/// Mount (Setup.svelte's `$effect`): `[safe]` and the ewe account, the step
/// a scene starts on. Unmount: everything goes, what is typed first.
pub fn follow(st: &mut State, cx: &mut Cx, on: Showing) -> Task<Message> {
    let here = on == Showing::Setup;
    if here && !st.mounted {
        st.mounted = true;
        st.step = cx
            .ui
            .setup_step
            .as_deref()
            .map(Step::parse)
            .unwrap_or_default();
        let api = cx.api.clone();
        let settings = Task::perform(async move { api.settings_get().await }, Message::Settings);
        let api = cx.api.clone();
        let cloud = Task::perform(async move { api.cloud_status().await }, |r| m(Msg::Cloud(r)));
        return Task::batch([settings, cloud]);
    }
    if !here && st.mounted {
        let seq = st.seq;
        forget(st);
        *st = State {
            seq,
            ..State::default()
        };
    }
    Task::none()
}

pub fn subscription(_st: &State, _cx: &Cx) -> Subscription<Message> {
    Subscription::none()
}

pub fn layers<'a>(_st: &'a State, _cx: &'a Cx) -> Layers<'a> {
    Layers::default()
}

// ── the view ────────────────────────────────────────────────────────────

fn steps<'a>(at: Step) -> Element<'a, Message> {
    let order = [
        (Step::Place, "Place"),
        (Step::Password, "Master password"),
        (Step::Kit, "Emergency Kit"),
    ];
    let i = order.iter().position(|(s, _)| *s == at).unwrap_or(0);
    step_indicator(order.iter().enumerate().map(|(n, (_, name))| {
        step(
            *name,
            if n < i {
                StepState::Done
            } else if n == i {
                StepState::Current
            } else {
                StepState::Upcoming
            },
        )
    }))
    .into()
}

fn h<'a>(t: Type, words: &'a str) -> Element<'a, Message> {
    kit::ty(t, words).class(TextClass::Primary).into()
}

fn line<'a>(t: Type, words: impl Into<String>) -> Element<'a, Message> {
    kit::ty(t, words).class(TextClass::Secondary).into()
}

/// A master password field (`pwField`): large, mono, the check when it
/// matches, the eye.
fn pw_field<'a>(
    value: &'a Secret,
    label: &'a str,
    ok: bool,
    st: &'a State,
    id: Id,
    input: fn(Secret) -> Message,
    submit: Message,
) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let mut trail = row![].spacing(s.space_xs).align_y(Alignment::Center);
    if ok {
        trail = trail.push(icon("check").class(TextClass::Muted));
    }
    trail = trail.push(
        icon_button(
            if st.show { "eye-off" } else { "eye" },
            if st.show { "Hide password" } else { "Show password" },
        )
        .size(ControlSize::Sm)
        .on_press(m(Msg::ToggleShow)),
    );
    text_field("", value.expose())
        .id(id)
        .label(label)
        .size(ControlSize::Lg)
        .secure(!st.show)
        .mono(true)
        .invalid(st.wrong)
        .on_input(move |v| input(Secret::new(v)))
        .on_submit(submit)
        .trailing(trail)
        .into()
}

fn place_choice<'a>(st: &State, kind: &'static str, desc: String, disabled: bool, badge: Option<(&str, Tone)>) -> Element<'a, Message> {
    let mut c = Choice::new(
        format::place_icon(kind),
        format::place_label(kind),
        desc,
    );
    c.selected = st.choice == kind;
    c.disabled = disabled;
    c.badge = badge.map(|(l, t)| (l.to_string(), t));
    c.view(Some(m(Msg::Choose(kind))))
}

fn welcome<'a>(st: &'a State, cx: &'a Cx) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let mut parts: Vec<Element<'a, Message>> = vec![
        kit::tile("vault", s.icon_4xl),
        kit::head(
            h(Type::H1, "ewe Safe"),
            Some(line(Type::BodyLg, "Your passwords in one file that only you can open.")),
        ),
    ];
    let known = known(cx);
    if known.as_ref().is_some_and(|(k, _)| k == "local") {
        parts.push(kit::alert(
            Tone::Info,
            "info",
            "Your other computer keeps its safe on that computer only",
            vec![kit::alert_desc(
                "Move it to your ewe account there to use it here, or make a new safe.",
            )],
            vec![],
        ));
    }
    match known.filter(|(k, _)| k != "local") {
        Some((kind, location)) => {
            let desc = [host(st), location]
                .into_iter()
                .filter(|x| !x.is_empty())
                .collect::<Vec<_>>()
                .join(" · ");
            let mut c = Choice::new(
                format::place_icon(&kind),
                format!("Open your safe from {}", format::place_name(&kind)),
                desc,
            );
            c.selected = true;
            c.radio = false;
            c.trailing = Some(button("Open").primary().on_press(m(Msg::OpenKnown)).into());
            parts.push(
                column![
                    c.view(None),
                    kit::actions(
                        vec![
                            button("Create a new safe")
                                .icon("plus")
                                .variant(Variant::Ghost)
                                .on_press(m(Msg::Go(Step::Place)))
                                .into(),
                            button("Open a safe file…")
                                .icon("folder")
                                .variant(Variant::Ghost)
                                .on_press(m(Msg::OpenFile))
                                .into(),
                        ],
                        false,
                        false,
                    )
                ]
                .spacing(s.space_s)
                .into(),
            );
        }
        None => {
            let point = |glyph: &'a str, words: &'a str| -> Element<'a, Message> {
                row![
                    container(icon(glyph).class(TextClass::Accent)).padding(Padding {
                        top: s.space_xxs,
                        ..Padding::ZERO
                    }),
                    md(words).class(TextClass::Secondary).width(Length::Fill)
                ]
                .spacing(s.space_s + s.space_xs)
                .align_y(Alignment::Start)
                .into()
            };
            parts.push(
                column![
                    point("lock-keyhole", "Encrypted on this computer, before it goes anywhere."),
                    point("cloud", "Keep it in your own Nextcloud, or only on this computer."),
                    point("key-round", "A standard KeePass file. KeePassXC and phone apps open it too."),
                ]
                .spacing(s.space_s + s.space_xs)
                .into(),
            );
            parts.push(kit::actions(
                vec![
                    button("Create a new safe")
                        .icon("plus")
                        .primary()
                        .size(ControlSize::Lg)
                        .on_press(m(Msg::Go(Step::Place)))
                        .into(),
                    button("Open a safe file…")
                        .icon("folder")
                        .size(ControlSize::Lg)
                        .on_press(m(Msg::OpenFile))
                        .into(),
                ],
                false,
                false,
            ));
        }
    }
    kit::stage(parts, false, true, false, stage_id())
}

fn place<'a>(st: &'a State) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let signed = signed_in(st);
    let host = host(st);
    let mut stack = column![
        place_choice(
            st,
            "nextcloud",
            if signed {
                format!("Your Nextcloud, {host}. Your other computers get it too.")
            } else {
                "Sign in to your Nextcloud in ewe Sync first.".into()
            },
            !signed,
            signed.then_some(("Recommended", Tone::Accent)),
        ),
        place_choice(st, "local", "No sync. Back up the file yourself.".into(), false, None),
        place_choice(
            st,
            "webdav",
            "ownCloud, Seafile, Synology, Apache or any WebDAV server.".into(),
            true,
            Some(("Coming soon", Tone::Neutral)),
        ),
        place_choice(
            st,
            "folder",
            "Syncthing, or a folder another app keeps in sync.".into(),
            true,
            Some(("Coming soon", Tone::Neutral)),
        ),
        place_choice(
            st,
            "sftp",
            "A file on your own server, reached with your SSH key.".into(),
            true,
            Some(("Coming soon", Tone::Neutral)),
        ),
    ]
    .spacing(s.space_s)
    .width(Length::Fill);
    if !st.more {
        stack = stack.push(
            button("More places: Dropbox, Google Drive")
                .icon("chevron-right")
                .variant(Variant::Ghost)
                .size(ControlSize::Sm)
                .on_press(m(Msg::More)),
        );
    } else {
        stack = stack.push(
            container(
                row![
                    icon("chevron-down").px(s.icon_sm).class(TextClass::Secondary),
                    kit::ty(Type::Label, "More places").class(TextClass::Secondary)
                ]
                .spacing(s.space_xs)
                .align_y(Alignment::Center),
            )
            .padding(Padding::from([s.space_xs, 0.0])),
        );
        stack = stack.push(place_choice(
            st,
            "dropbox",
            "Needs your own Dropbox app key. You add it in ewe Sync.".into(),
            true,
            Some(("Coming soon", Tone::Neutral)),
        ));
        stack = stack.push(place_choice(
            st,
            "gdrive",
            "Needs your own Google client file. You add it in ewe Sync.".into(),
            true,
            Some(("Coming soon", Tone::Neutral)),
        ));
    }
    let mut parts: Vec<Element<'a, Message>> = vec![
        steps(Step::Place),
        kit::head(
            h(Type::H2, "Where should ewe Safe keep the file?"),
            Some(line(
                Type::Body,
                "The file is encrypted on this computer first. Wherever it lives, only your master password opens it.",
            )),
        ),
        stack.into(),
    ];
    if !signed {
        parts.push(kit::actions(
            vec![
                button("Open ewe Sync")
                    .icon("user")
                    .size(ControlSize::Sm)
                    .on_press(m(Msg::OpenEweSync))
                    .into(),
                button("Check again")
                    .icon("refresh-cw")
                    .variant(Variant::Ghost)
                    .size(ControlSize::Sm)
                    .on_press(m(Msg::CheckAgain))
                    .into(),
            ],
            false,
            false,
        ));
    }
    parts.push(kit::actions(
        vec![
            button("Back")
                .variant(Variant::Ghost)
                .on_press(m(Msg::Go(Step::Welcome)))
                .into(),
            button("Continue")
                .primary()
                .on_press(m(Msg::Go(Step::Password)))
                .into(),
        ],
        true,
        false,
    ));
    kit::stage(parts, false, false, false, stage_id())
}

fn password<'a>(st: &'a State, cx: &'a Cx) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let matched = !st.pw.is_empty() && same(&st.pw, &st.pw2);
    let busy = cx.busy == "init";
    let mut form = column![pw_field(
        &st.pw,
        "Master password",
        false,
        st,
        pw_id(),
        |v| m(Msg::Pw(v)),
        m(Msg::Create)
    )]
    .spacing(s.space_s + s.space_xs)
    .width(Length::Fill);
    if !st.pw.is_empty() {
        form = form.push(kit::strength(&st.pw));
    }
    form = form.push(pw_field(
        &st.pw2,
        "Type it again",
        matched,
        st,
        pw2_id(),
        |v| m(Msg::Pw2(v)),
        m(Msg::Create),
    ));
    form = form.push(
        button("Suggest a passphrase")
            .icon("dices")
            .variant(Variant::Ghost)
            .size(ControlSize::Sm)
            .on_press(m(Msg::Suggest)),
    );
    let mut parts: Vec<Element<'a, Message>> = vec![
        steps(Step::Password),
        kit::head(
            h(Type::H2, "Choose a master password"),
            Some(line(
                Type::Body,
                "It opens your safe on every computer and phone. Four or more random words work well.",
            )),
        ),
        form.into(),
        kit::alert(
            Tone::Warning,
            "triangle-alert",
            "If you forget this password, nobody can open your safe. There is no reset.",
            vec![],
            vec![],
        ),
        kit::caption(
            "Later, Settings can let your login password unlock ewe Safe on this computer. The master password always works.",
        ),
    ];
    if !st.error.is_empty() {
        parts.push(kit::error_line(st.error.clone()));
    }
    parts.push(kit::actions(
        vec![
            button("Back")
                .variant(Variant::Ghost)
                .on_press(m(Msg::Go(Step::Place)))
                .into(),
            button(if busy { "Creating…" } else { "Create safe" })
                .primary()
                .on_press_maybe((matched && !busy).then(|| m(Msg::Create)))
                .into(),
        ],
        true,
        false,
    ));
    kit::stage(parts, false, false, false, stage_id())
}

fn open<'a>(st: &'a State, cx: &'a Cx) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let busy = cx.busy == "open";
    let where_ = match &st.open_place {
        Some(p) if p.place == "local" => p.location.clone().unwrap_or_default(),
        Some(p) => [
            format::place_label(&p.place).to_string(),
            p.location.clone().unwrap_or_default(),
        ]
        .into_iter()
        .filter(|x| !x.is_empty())
        .collect::<Vec<_>>()
        .join(" · "),
        None => String::new(),
    };
    let mut parts: Vec<Element<'a, Message>> = vec![
        kit::tile("lock", s.icon_4xl),
        column![
            kit::ty(Type::H2, "Open your safe")
                .class(TextClass::Primary)
                .align_x(Alignment::Center),
            kit::xs(where_)
                .class(TextClass::Muted)
                .align_x(Alignment::Center)
        ]
        .spacing(s.space_xs)
        .align_x(Alignment::Center)
        .width(Length::Fill)
        .into(),
        container(pw_field(
            &st.pw,
            "Master password",
            false,
            st,
            pw_id(),
            |v| m(Msg::OpenPw(v)),
            m(Msg::Open),
        ))
        .width(Length::Fill)
        .into(),
    ];
    if st.wrong {
        parts.push(kit::error_line(WRONG));
    } else if !st.error.is_empty() {
        parts.push(kit::error_line(st.error.clone()));
    }
    parts.push(
        button(if busy { "Opening…" } else { "Open safe" })
            .primary()
            .size(ControlSize::Lg)
            .block()
            .on_press_maybe((!st.pw.is_empty() && !busy).then(|| m(Msg::Open)))
            .into(),
    );
    parts.push(
        button("Back")
            .variant(Variant::Ghost)
            .on_press(m(Msg::Go(Step::Welcome)))
            .into(),
    );
    kit::stage(parts, true, true, true, stage_id())
}

fn kit_step<'a>(st: &'a State, cx: &'a Cx) -> Element<'a, Message> {
    let parts: Vec<Element<'a, Message>> = vec![
        steps(Step::Kit),
        kit::head(
            h(Type::H2, "Print your Emergency Kit"),
            Some(line(
                Type::Body,
                "Write your master password on it and keep it somewhere safe, away from this computer.",
            )),
        ),
        emergency::paper(emergency::facts(cx, &st.cloud)),
        kit::actions(
            vec![
                button("Print…")
                    .icon("printer")
                    .on_press(m(Msg::Print))
                    .into(),
                button("I’ve kept it safe")
                    .primary()
                    .on_press(m(Msg::Kept))
                    .into(),
            ],
            true,
            false,
        ),
    ];
    kit::stage(parts, false, false, false, stage_id())
}

/// The setup screens in the pane (the rail stays, bare).
pub fn view<'a>(st: &'a State, cx: &'a Cx) -> Element<'a, Message> {
    match st.step {
        Step::Welcome => welcome(st, cx),
        Step::Place => place(st),
        Step::Password => password(st, cx),
        Step::Open => open(st, cx),
        Step::Kit => kit_step(st, cx),
    }
}

// ── scenes and the dev mock ─────────────────────────────────────────────

const TYPED: &str = "amble-crisp-lantern-oyster-velvet";

/// The step a setup scene starts on (`demo::scene_start` sets it before the
/// screen mounts).
pub fn scene_step(b: &str) -> Option<&'static str> {
    if !b.starts_with("setup") {
        return None;
    }
    Some(match b {
        "setup-place" | "setup-place-signedout" | "setup-place-more" => "place",
        b if b.starts_with("setup-password") || b.starts_with("setup-kit") => "password",
        _ => "welcome",
    })
}

/// A setup scene's steps (mock-shots.sh's): what it typed and pressed.
pub fn scene(_st: &mut State, _cx: &mut Cx, scene: &str) -> Task<Message> {
    let b = crate::demo::scene_base(scene);
    if !b.starts_with("setup") {
        return Task::none();
    }
    let pw = |v: &str| m(Msg::Pw(Secret::new(v.into())));
    let pw2 = |v: &str| m(Msg::Pw2(Secret::new(v.into())));
    let both = || vec![pw(TYPED), pw2(TYPED)];
    let mut msgs: Vec<Message> = Vec::new();
    match b {
        "setup-place-more" => msgs.extend([m(Msg::More), m(Msg::ScrollEnd)]),
        "setup-password-typed" => msgs.extend(both()),
        "setup-password-weak" => msgs.push(pw("sam1984")),
        "setup-password-suggested" => msgs.push(m(Msg::Suggest)),
        "setup-password-busy" | "setup-password-error" | "setup-kit" => {
            msgs.extend(both());
            msgs.push(m(Msg::Create));
        }
        "setup-kit-end" => {
            msgs.extend(both());
            msgs.push(m(Msg::Create));
            msgs.push(m(Msg::ScrollEnd));
        }
        "setup-open" => msgs.push(m(Msg::OpenKnown)),
        "setup-open-file" => msgs.push(m(Msg::OpenFile)),
        "setup-open-wrong" => msgs.extend([
            m(Msg::OpenKnown),
            m(Msg::OpenPw(Secret::new("nope".into()))),
            m(Msg::Open),
        ]),
        "setup-open-busy" => msgs.extend([
            m(Msg::OpenKnown),
            m(Msg::OpenPw(Secret::new("mock".into()))),
            m(Msg::Open),
        ]),
        _ => {}
    }
    let ends = matches!(b, "setup-place-more" | "setup-kit-end");
    Task::batch([
        crate::demo::steps(Duration::from_millis(400), Duration::from_millis(200), msgs), // ewe-lint: allow(raw-duration)
        if ends {
            crate::demo::again(m(Msg::ScrollEnd))
        } else {
            Task::none()
        },
    ])
}

fn fail(error: &str, message: &str) -> Value {
    json!({"ok": false, "error": error, "message": message})
}

/// The dev mock's answers to `init` and `open` (devmock.js).
pub fn demo(d: &Demo, verb: &str, a: &Value) -> Option<Value> {
    if !matches!(verb, "init" | "open") {
        return None;
    }
    let mut st = d.state.lock().expect("the demo's state");
    if st.sw.daemon_down {
        return None;
    }
    let pw = a.get("password").and_then(Value::as_str).unwrap_or("");
    Some(match verb {
        "init" => {
            if pw.is_empty() {
                return Some(fail("bad-request", "A master password is needed."));
            }
            st.sw.not_set_up = false;
            st.sw.locked = false;
            st.items.clear();
            st.deleted.clear();
            if a.get("place").and_then(Value::as_str) == Some("local") {
                st.sw.sync = "local".into();
            }
            json!({"ok": true})
        }
        _ => {
            if pw != "mock" {
                return Some(fail("wrong-key", "That password doesn't open the safe."));
            }
            st.sw.not_set_up = false;
            st.sw.locked = false;
            json!({"ok": true, "items": st.items.len()})
        }
    })
}

/// A setup scene's data: no safe on this computer (`setup=0`), the one
/// ewe.conf names (`known=`), a daemon that never answers or says no.
pub fn demo_scene(d: &mut Demo, scene: &str) {
    let b = crate::demo::scene_base(scene);
    if !b.starts_with("setup") {
        return;
    }
    {
        let mut st = d.state.lock().expect("the demo's state");
        st.sw.not_set_up = true;
        let known = match b {
            "setup-known" | "setup-open" | "setup-open-wrong" | "setup-open-busy" => Some("nextcloud"),
            "setup-known-local" => Some("local"),
            _ => None,
        };
        if let Some(k) = known {
            st.sw.known = Some(k.into());
            st.settings["place"] = json!(k);
            st.settings["location"] = json!("ewe/safe/passwords.kdbx");
        }
    }
    match b {
        // the dev mock's `signedin=0`: what the mount's `ewe-cloud status` says
        "setup-place-signedout" => {
            d.extra
                .insert("tool:cloud_status".into(), json!({"ok": true, "signed_in": false}));
        }
        "setup-password-busy" => d.hung.push("init".into()),
        "setup-open-busy" => d.hung.push("open".into()),
        "setup-password-error" => {
            d.extra.insert(
                "cmd:init".into(),
                fail("place-error", "This computer already has a safe."),
            );
        }
        _ => {}
    }
}
