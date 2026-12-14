//! SshTakeover.svelte: Move SSH to ewe Safe (GATE.md S23, `ssh-takeover`).
//! A dry run first — the key files ewe Safe brings in, a field for each one
//! with a passphrase, the ewe hosts that stop naming another agent, the keys
//! only that agent has (Import from 1Password) — then Move, then what
//! happened. Files are never changed.
//!
//! **Secrets**: the passphrases (file → [`Secret`]) are kept only until Move
//! sends them: they are moved into that one request (an empty one is left
//! out) and the fields are empty while the daemon answers; closing the sheet,
//! Import and the lock wipe them. Never shown again.

use std::collections::{BTreeMap, BTreeSet};

use ewe::iced::widget::{Column, Id, column};
use ewe::prelude::*;
use ewe::theme::Text as TextClass;
use ewe::widget::{Variant, button, text_field};
use serde_json::Value;

use crate::app::Message;
use crate::parts::{kit, layer};
use crate::back::Reply;
use crate::cx::{Cx, View};
use crate::format::{and_list, count};
use crate::secret::Secret;

use super::look;
use super::words::{self, base, tilde};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Phase {
    #[default]
    Check,
    Plan,
    Moving,
    Done,
}

#[derive(Debug, Default)]
pub struct State {
    pub id: u64,
    pub phase: Phase,
    /// The dry run's reply (no secret).
    pub plan: Option<Value>,
    /// The move's reply (no secret).
    pub done: Option<Value>,
    pub error: String,
    /// A key file → its passphrase, typed.
    pub pass: BTreeMap<String, Secret>,
    pub show: BTreeSet<String>,
}

#[derive(Debug, Clone)]
pub enum Msg {
    Checked(u64, Reply),
    Pass(String, Secret),
    Show(String),
    Move,
    Moved(u64, Reply),
    Retry,
    Import,
    Close,
    /// A scene: Move pressed, the answer held (mock-shots.sh's
    /// `ssh-takeover-moving`).
    SceneMoving,
}

fn m(msg: Msg) -> Message {
    super::m(super::Msg::Takeover(msg))
}

pub fn pass_id(n: usize) -> Id {
    Id::from(format!("safe-takeover-pass-{n}"))
}

pub fn move_id() -> Id {
    Id::new("safe-takeover-move")
}

impl State {
    pub fn forget(&mut self) {
        self.pass.clear();
        self.show.clear();
    }
}

/// Open: the dry run.
pub fn open(id: u64, cx: &mut Cx) -> (State, Task<Message>) {
    let t = State {
        id,
        ..State::default()
    };
    (t, check(id, cx))
}

fn check(id: u64, cx: &mut Cx) -> Task<Message> {
    cx.busy = "ssh-takeover-check";
    let api = cx.api.clone();
    Task::perform(
        async move { api.ssh_takeover(true, Vec::new()).await },
        move |r| m(Msg::Checked(id, r)),
    )
}

fn arr(v: &Value, k: &str) -> Vec<Value> {
    v.get(k).and_then(Value::as_array).cloned().unwrap_or_default()
}

fn strs(v: &Value, k: &str) -> Vec<String> {
    arr(v, k)
        .iter()
        .filter_map(|x| x.as_str().map(String::from))
        .collect()
}

/// Nothing to move: ssh asks ewe Safe already and the dry run found nothing.
pub fn nothing(plan: &Value, gate_on: bool) -> bool {
    gate_on
        && arr(plan, "imported").is_empty()
        && arr(plan, "needs_passphrase").is_empty()
        && arr(plan, "hosts_fixed").is_empty()
        && arr(plan, "missing_from_safe").is_empty()
        && arr(plan, "skipped").is_empty()
}

fn gate_on(cx: &Cx) -> bool {
    words::gate_of(&cx.ssh.status, &cx.ssh.hosts).is_some_and(|g| g.on)
}

fn agent_of(plan: &Value, cx: &Cx) -> String {
    arr(plan, "missing_from_safe")
        .first()
        .and_then(|k| k.get("agent").and_then(Value::as_str))
        .map(String::from)
        .or_else(|| words::gate_of(&cx.ssh.status, &cx.ssh.hosts).map(|g| g.agent).filter(|a| !a.is_empty()))
        .unwrap_or_else(|| "1Password".into())
}

/// The update; the bool: the sheet closes.
pub fn update(t: &mut State, cx: &mut Cx, msg: Msg) -> (Task<Message>, bool) {
    let none = (Task::none(), false);
    match msg {
        Msg::Checked(id, r) => {
            if cx.busy == "ssh-takeover-check" {
                cx.busy = "";
            }
            if id != t.id {
                return none;
            }
            t.phase = Phase::Plan;
            if !r.ok() {
                t.error = r
                    .message()
                    .unwrap_or("ewe Safe couldn’t check your SSH setup.")
                    .to_string();
                return none;
            }
            let plan = r.0;
            // keyboard first: the first passphrase field, else Move
            let focus = if arr(&plan, "needs_passphrase").is_empty() {
                layer::focus_in_sheet(move_id())
            } else {
                layer::focus_in_sheet(pass_id(0))
            };
            t.plan = Some(plan);
            (focus, false)
        }
        Msg::Pass(file, p) => {
            t.pass.insert(file, p);
            none
        }
        Msg::Show(file) => {
            if !t.show.remove(&file) {
                t.show.insert(file);
            }
            none
        }
        Msg::Move => {
            // one move at a time, and only from the plan
            let Some(plan) = &t.plan else {
                return none;
            };
            if t.phase != Phase::Plan || nothing(plan, gate_on(cx)) {
                return none;
            }
            t.phase = Phase::Moving;
            t.error.clear();
            // every passphrase leaves the window in this one request
            let pass: Vec<(String, Secret)> = std::mem::take(&mut t.pass)
                .into_iter()
                .filter(|(_, p)| !p.is_empty())
                .collect();
            t.show.clear();
            cx.busy = "ssh-takeover";
            let id = t.id;
            let api = cx.api.clone();
            (
                Task::perform(
                    async move { api.ssh_takeover(false, pass).await },
                    move |r| m(Msg::Moved(id, r)),
                ),
                false,
            )
        }
        Msg::SceneMoving => {
            if t.phase == Phase::Plan {
                t.forget();
                t.phase = Phase::Moving;
            }
            none
        }
        Msg::Moved(id, r) => {
            if cx.busy == "ssh-takeover" {
                cx.busy = "";
            }
            if id != t.id {
                return none;
            }
            cx.take(&r);
            if !r.ok() {
                t.error = r.message().unwrap_or("ewe Safe couldn’t move SSH.").to_string();
                t.phase = Phase::Plan;
                return none;
            }
            t.done = Some(r.0);
            t.phase = Phase::Done;
            // the keys (new ones) and the page
            (
                Task::batch([
                    crate::demo::echo_changed(cx, true),
                    Task::done(super::m(super::Msg::Reload)),
                ]),
                false,
            )
        }
        Msg::Retry => {
            t.error.clear();
            t.phase = Phase::Check;
            (check(t.id, cx), false)
        }
        Msg::Import => {
            t.forget();
            cx.ui.go(View::Import);
            (Task::none(), true)
        }
        Msg::Close => {
            t.forget();
            cx.ui.takeover = false;
            (Task::none(), true)
        }
    }
}

/// "1 key is only in 1Password" with Import.
fn missing<'a>(keys: &[Value], agent: &str) -> Element<'a, Message> {
    let n = keys.len();
    let names: Vec<String> = keys
        .iter()
        .map(|k| {
            let c = k.get("comment").and_then(Value::as_str).unwrap_or("");
            let ty = k.get("key_type").and_then(Value::as_str).unwrap_or("");
            format!("{} ({ty})", if c.is_empty() { "a key" } else { c })
        })
        .collect();
    let desc = format!(
        "{}. ewe Safe can’t take a key out of {agent}. Import {} first, then move again.",
        and_list(&names),
        if n == 1 { "it" } else { "them" }
    );
    kit::alert(
        Tone::Warning,
        "triangle-alert",
        format!(
            "{} {} only in {agent}",
            count(n, "key", "keys"),
            if n == 1 { "is" } else { "are" }
        ),
        vec![kit::alert_desc(desc)],
        vec![
            button(format!("Import from {agent}"))
                .icon("file-down")
                .size(ControlSize::Sm)
                .on_press(m(Msg::Import))
                .into(),
        ],
    )
}

/// The sheet.
pub fn view<'a>(t: &'a State, cx: &'a Cx) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    let on = gate_on(cx);
    let mut body: Vec<Element<'a, Message>> = Vec::new();
    let plan = t.plan.as_ref();
    let none = plan.is_some_and(|p| nothing(p, on));
    match (t.phase, &t.done) {
        (Phase::Check, _) => {
            body.push(look::result(None, "", "ewe Safe is looking at your SSH setup…"));
        }
        (Phase::Done, Some(done)) => {
            body.push(kit::alert(
                Tone::Success,
                "circle-check",
                "ssh asks ewe Safe now",
                vec![kit::alert_desc(
                    "Every ssh and git on this computer asks ewe Safe for keys.",
                )],
                Vec::new(),
            ));
            let mut lines: Vec<(&str, String)> = Vec::new();
            let imported = arr(done, "imported");
            if !imported.is_empty() {
                let titles: Vec<String> = imported
                    .iter()
                    .map(|k| k.get("title").and_then(Value::as_str).unwrap_or("").to_string())
                    .collect();
                lines.push((
                    "circle-check",
                    format!(
                        "ewe Safe has {}: {}.",
                        count(imported.len(), "new key", "new keys"),
                        and_list(&titles)
                    ),
                ));
            }
            let fixed = strs(done, "hosts_fixed");
            if !fixed.is_empty() {
                lines.push((
                    "circle-check",
                    format!(
                        "{} {} ewe Safe now, on all your computers.",
                        and_list(&fixed),
                        if fixed.len() == 1 { "asks" } else { "ask" }
                    ),
                ));
            }
            for x in arr(done, "skipped") {
                let f = x.get("file").and_then(Value::as_str).unwrap_or("");
                let why = x.get("reason").and_then(Value::as_str).unwrap_or("");
                lines.push(("circle-alert", format!("{} stayed out: {why}", base(f))));
            }
            let needs = strs(done, "needs_passphrase");
            if !needs.is_empty() {
                let names: Vec<String> = needs.iter().map(|f| base(f).to_string()).collect();
                lines.push((
                    "circle-alert",
                    format!("{} stayed out: no passphrase.", and_list(&names)),
                ));
            }
            if !lines.is_empty() {
                body.push(look::points(
                    lines.into_iter().map(|(g, w)| (Some(g), w)).collect(),
                    false,
                    TextClass::Secondary,
                ));
            }
            let miss = arr(done, "missing_from_safe");
            if !miss.is_empty() {
                body.push(missing(&miss, &agent_of(done, cx)));
            }
            let left = strs(done, "files_left");
            if !left.is_empty() {
                let chips: Vec<Element<'a, Message>> = left
                    .iter()
                    .map(|f| {
                        ewe::widget::tag(tilde(f))
                            .into()
                    })
                    .collect();
                body.push(
                    column![
                        kit::label("Key files you can delete"),
                        kit::caption(
                            "These keys are in ewe Safe now, and ewe Safe signs for them. The files are still in ~/.ssh. Delete them when you are ready."
                        ),
                        ewe::iced::widget::Row::with_children(chips)
                            .spacing(s.space_xs)
                            .wrap()
                    ]
                    .spacing(s.space_s)
                    .into(),
                );
            }
        }
        _ => {
            if !t.error.is_empty() {
                body.push(kit::alert(
                    Tone::Danger,
                    "circle-x",
                    t.error.clone(),
                    Vec::new(),
                    Vec::new(),
                ));
            }
            if let Some(plan) = plan {
                if none {
                    body.push(look::gate_line(
                        "shield-check",
                        Some(Tone::Success),
                        "Nothing to move. ewe Safe already answers ssh here.",
                    ));
                } else {
                    body.push(kit::secondary(
                        "ewe Safe checked your SSH setup. Nothing changes until you press Move. ewe Safe never deletes or changes your key files.",
                    ));
                    let agent = agent_of(plan, cx);
                    let mut lines: Vec<(&str, String)> = Vec::new();
                    if !on {
                        lines.push((
                            "shield-check",
                            "Every ssh on this computer asks ewe Safe first.".into(),
                        ));
                    }
                    let imported = arr(plan, "imported");
                    if !imported.is_empty() {
                        let files: Vec<String> = imported
                            .iter()
                            .map(|k| tilde(k.get("file").and_then(Value::as_str).unwrap_or("")))
                            .collect();
                        lines.push((
                            "key-round",
                            format!(
                                "ewe Safe brings in {}: {}.",
                                count(imported.len(), "key file", "key files"),
                                and_list(&files)
                            ),
                        ));
                    }
                    let fixed = strs(plan, "hosts_fixed");
                    if !fixed.is_empty() {
                        lines.push((
                            "server",
                            format!(
                                "{} stop{} asking {agent}, on all your computers.",
                                and_list(&fixed),
                                if fixed.len() == 1 { "s" } else { "" }
                            ),
                        ));
                    }
                    let already = arr(plan, "already");
                    if !already.is_empty() {
                        let files: Vec<String> = already
                            .iter()
                            .map(|k| tilde(k.get("file").and_then(Value::as_str).unwrap_or("")))
                            .collect();
                        lines.push((
                            "circle-check",
                            format!("Already in ewe Safe: {}.", and_list(&files)),
                        ));
                    }
                    for x in arr(plan, "skipped") {
                        let f = x.get("file").and_then(Value::as_str).unwrap_or("");
                        let why = x.get("reason").and_then(Value::as_str).unwrap_or("");
                        lines.push(("circle-alert", format!("{} stays out: {why}", tilde(f))));
                    }
                    if !lines.is_empty() {
                        body.push(look::points(
                            lines.into_iter().map(|(g, w)| (Some(g), w)).collect(),
                            false,
                            TextClass::Secondary,
                        ));
                    }
                }
                let needs = strs(plan, "needs_passphrase");
                if !needs.is_empty() {
                    let mut col = Column::new().spacing(s.space_s).width(Length::Fill);
                    col = col.push(kit::label("Key files with a passphrase"));
                    col = col.push(kit::caption(
                        "Type the passphrase to bring the key in. ewe Safe keeps it with the key, so ssh never asks again. Leave it empty to skip the file.",
                    ));
                    for (n, f) in needs.iter().enumerate() {
                        let shown = t.show.contains(f);
                        let value = t.pass.get(f).map(|p| p.expose()).unwrap_or("");
                        let file = f.clone();
                        let file2 = f.clone();
                        col = col.push(
                            column![
                                ewe::iced::widget::row![
                                    crate::parts::kit::sm(tilde(f))
                                        .font(ewe::font::MONO)
                                        .class(TextClass::Primary)
                                        .width(Length::Fill),
                                    crate::parts::kit::sm("Passphrase")
                                        .font(ewe::iced::Font { style: ewe::iced::font::Style::Italic, ..ewe::font::SANS })
                                        .class(TextClass::Muted)
                                ]
                                .align_y(Alignment::Center),
                                text_field("", value)
                                    .id(pass_id(n))
                                    .secure(!shown)
                                    .mono(true)
                                    .on_input(move |p| m(Msg::Pass(file.clone(), Secret::new(p))))
                                    .on_submit(m(Msg::Move))
                                    .trailing_action(
                                        if shown { "eye-off" } else { "eye" },
                                        if shown { "Hide passphrase" } else { "Show passphrase" },
                                        m(Msg::Show(file2)),
                                    )
                            ]
                            .spacing(s.space_xs),
                        );
                    }
                    body.push(col.into());
                }
                let miss = arr(plan, "missing_from_safe");
                if !miss.is_empty() {
                    body.push(missing(&miss, &agent_of(plan, cx)));
                }
                let fixed = strs(plan, "hosts_fixed");
                let own: Vec<String> = arr(plan, "overridden")
                    .iter()
                    .filter_map(|o| o.get("host").and_then(Value::as_str))
                    .filter(|h| !fixed.iter().any(|f| f == h))
                    .map(String::from)
                    .collect();
                if !own.is_empty() {
                    body.push(kit::caption(format!(
                        "Your own lines in ~/.ssh/config name another agent for {}. ewe Safe never changes your lines, and answers for them anyway.",
                        and_list(&own)
                    )));
                }
            }
        }
    }
    let mut foot: Vec<Element<'a, Message>> = Vec::new();
    if t.phase == Phase::Done || none {
        foot.push(
            button(if none { "Close" } else { "Done" })
                .primary()
                .autofocus(true)
                .on_press(m(Msg::Close))
                .into(),
        );
    } else {
        foot.push(
            button("Cancel")
                .variant(Variant::Ghost)
                .on_press(m(Msg::Close))
                .into(),
        );
        if !t.error.is_empty() && plan.is_none() {
            foot.push(button("Try again").on_press(m(Msg::Retry)).into());
        } else {
            let can = t.phase == Phase::Plan && plan.is_some() && !none;
            foot.push(
                button(if t.phase == Phase::Moving { "Moving…" } else { "Move" })
                    .id(move_id())
                    .primary()
                    .on_press_maybe(can.then(|| m(Msg::Move)))
                    .into(),
            );
        }
    }
    layer::sheet(
        "arrow-right",
        "Move SSH to ewe Safe".into(),
        body,
        foot,
        m(Msg::Close),
    )
}
