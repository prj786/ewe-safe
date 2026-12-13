//! Import.svelte — **the setup slice** (docs/IMPORT.md, PROTOCOL.md
//! `import`): from 1Password — its export file (`.1pux`), its CSV, or
//! straight from the app through `op`. Check first (a dry run with the
//! report: counts, duplicates, what is skipped and why), then import in one
//! save. The export file holds every password in plain text, so the end
//! says to delete it; after an import, Super+P can be switched to ewe Safe.
//!
//! No secret passes through this screen: the daemon reads the file itself
//! (the window sends its path) or asks `op` (whose own approval prompt is
//! 1Password's); the report holds counts, folder names and titles only.
//! `--import` (or a second launch with it) opens this view.

use std::time::Duration;

use ewe::iced::widget::text::Span;
use ewe::iced::widget::{Id, column, rich_text, row, span};
use ewe::prelude::*;
use ewe::theme::Text as TextClass;
use ewe::widget::{Variant, button, checkbox, icon_button, list, list_row, text_field};
use serde_json::{Value, json};

use crate::app::Message;
use crate::back::Reply;
use crate::cx::{Cx, Filter, View};
use crate::demo::Demo;
use crate::parts::kit as pkit;
use crate::screens::setup::look::{self, Choice, Pick};
use crate::screens::{Layers, ScreenMsg, Showing};

/// The three ways in: `format`, glyph, title, line.
const SOURCES: [(&str, &str, &str, &str); 3] = [
    (
        "1pux",
        "file-down",
        "1Password export file (.1pux)",
        "In 1Password: File → Export → your account, as 1PUX. Keeps one-time codes and attachments.",
    ),
    (
        "op",
        "app-window",
        "Straight from the 1Password app",
        "Reads your vaults through the 1Password CLI. In 1Password, turn on Settings → Developer → Integrate with 1Password CLI.",
    ),
    (
        "1password-csv",
        "list",
        "1Password CSV",
        "A plainer export: logins and notes, without attachments.",
    ),
];

#[derive(Debug)]
pub struct State {
    /// `1pux` | `op` | `1password-csv`.
    pub format: &'static str,
    /// The export file's full path ("" none chosen).
    pub file: String,
    pub vault: String,
    pub folder: String,
    pub skip_duplicates: bool,
    /// The dry run's report.
    pub report: Option<Value>,
    /// The import's reply (counts, the hint: never a value).
    pub done: Option<Value>,
    pub error: String,
    /// Super+P's provider when it isn't ewe Safe (after an import).
    pub super_p: Option<String>,
    /// "" | "busy" | "done" | an error sentence.
    pub super_p_state: String,
    /// The page is scrolled (the line under its head).
    pub scrolled: bool,
    pub mounted: bool,
    /// Numbers each request: an answer to an older one lands nowhere.
    pub seq: u64,
}

impl Default for State {
    fn default() -> State {
        State {
            format: "1pux",
            file: String::new(),
            vault: String::new(),
            folder: String::new(),
            skip_duplicates: false,
            report: None,
            done: None,
            error: String::new(),
            super_p: None,
            super_p_state: String::new(),
            scrolled: false,
            mounted: false,
            seq: 0,
        }
    }
}

#[derive(Debug, Clone)]
pub enum Msg {
    Format(&'static str),
    Choose,
    Picked(Option<String>),
    Vault(String),
    Folder(String),
    Skip(bool),
    /// Check first (`dry`) or Import.
    Run(bool),
    /// The daemon answered run `seq` (a dry run or not).
    Answered(u64, bool, Reply),
    /// The Passwords plugin's provider, after an import.
    Provider(u64, Reply),
    /// The report is drawn: its Import button takes the focus.
    FocusImport,
    /// Back from the report.
    Unreport,
    ShowItems,
    ImportMore,
    UseSafe,
    Used(Reply),
    Scrolled(f32),
    /// A scene: the page scrolled to its end.
    ScrollEnd,
    /// A scene: Import pressed, the daemon still working (the dry run
    /// answered, the import never does).
    SceneBusy,
}

fn m(msg: Msg) -> Message {
    Message::Screen(ScreenMsg::Import(msg))
}

pub fn page_id() -> Id {
    Id::new("import-page")
}

pub fn import_id() -> Id {
    Id::new("import-go")
}

fn needs_file(st: &State) -> bool {
    st.format != "op"
}

fn ready(st: &State) -> bool {
    !needs_file(st) || !st.file.is_empty()
}

fn n(v: &Value, k: &str) -> u64 {
    v.get(k).and_then(Value::as_u64).unwrap_or(0)
}

fn total(r: &Value) -> u64 {
    n(r, "logins") + n(r, "notes")
}

fn reset(st: &mut State) {
    st.report = None;
    st.done = None;
    st.error.clear();
}

/// The daemon's failure in the screen's words.
pub fn explain(r: &Reply, format: &str) -> String {
    let msg = r.message().unwrap_or("");
    if r.error() == "bad-request" && msg.to_lowercase().contains("no verb") {
        return "This version of ewe Safe’s service can’t import yet. Update ewe Safe and try again.".into();
    }
    if r.error() == "source-error" {
        return if format == "op" {
            format!("The 1Password app didn’t answer: {msg}")
        } else {
            format!("ewe Safe can’t read that file: {msg}")
        };
    }
    r.message().unwrap_or("The import didn’t work.").to_string()
}

const PROVIDERS: [(&str, &str); 3] = [("1password", "1Password"), ("bitwarden", "Bitwarden"), ("pass", "pass")];

fn provider_name(p: &str) -> String {
    PROVIDERS
        .iter()
        .find(|(k, _)| *k == p)
        .map_or_else(|| p.to_string(), |(_, v)| v.to_string())
}

pub fn update(st: &mut State, cx: &mut Cx, msg: Msg) -> Task<Message> {
    match msg {
        Msg::Format(f) => {
            st.format = f;
            st.file.clear();
            reset(st);
            Task::none()
        }
        Msg::Choose => look::pick(
            cx,
            if st.format == "1pux" { Pick::Onepux } else { Pick::Csv },
            |p| m(Msg::Picked(p)),
        ),
        Msg::Picked(Some(path)) => {
            st.file = path;
            reset(st);
            Task::none()
        }
        Msg::Picked(None) => Task::none(),
        Msg::Vault(v) => {
            st.vault = v;
            reset(st);
            Task::none()
        }
        Msg::Folder(v) => {
            st.folder = v;
            reset(st);
            Task::none()
        }
        Msg::Skip(on) => {
            st.skip_duplicates = on;
            reset(st);
            Task::none()
        }
        Msg::Run(dry) => {
            if cx.busy.starts_with("import") || !ready(st) {
                return Task::none();
            }
            st.error.clear();
            st.seq += 1;
            let seq = st.seq;
            cx.busy = if dry { "import-check" } else { "import" };
            let format = st.format.to_string();
            let file = needs_file(st).then(|| st.file.clone());
            let folder = Some(st.folder.trim().to_string()).filter(|f| !f.is_empty());
            let vault = (st.format == "op")
                .then(|| st.vault.trim().to_string())
                .filter(|v| !v.is_empty());
            let skip = st.skip_duplicates;
            let api = cx.api.clone();
            Task::perform(
                async move { api.import(format, file, dry, folder, skip, vault).await },
                move |r| m(Msg::Answered(seq, dry, r)),
            )
        }
        Msg::Answered(seq, dry, r) => {
            if cx.busy == (if dry { "import-check" } else { "import" }) {
                cx.busy = "";
            }
            cx.take(&r);
            // safe.importItems: the items read again after an import
            let refresh = if !dry && r.ok() {
                Task::batch([
                    Task::done(Message::Refresh),
                    crate::demo::echo_changed(cx, true),
                ])
            } else {
                Task::none()
            };
            if seq != st.seq || !st.mounted {
                return refresh;
            }
            if !r.ok() {
                st.error = explain(&r, st.format);
                return refresh;
            }
            if dry {
                let rep = r.get("report");
                st.report = Some(if rep.is_object() { rep.clone() } else { json!({}) });
                // keyboard first: "Check first" is gone, Enter imports — once
                // the button is drawn (0.5.3: `await tick()`, then focus)
                return Task::done(m(Msg::FocusImport));
            }
            st.done = Some(r.0);
            let api = cx.api.clone();
            let provider = Task::perform(async move { api.passwords_provider().await }, move |p| {
                m(Msg::Provider(seq, p))
            });
            Task::batch([refresh, provider])
        }
        Msg::Provider(seq, p) => {
            if seq == st.seq && st.mounted {
                st.super_p = p
                    .get("provider")
                    .as_str()
                    .filter(|x| p.ok() && !x.is_empty() && !matches!(*x, "ewe" | "auto"))
                    .map(String::from);
            }
            Task::none()
        }
        // the button is the page's last part: WebKit scrolled it into view
        // with the focus; the end is the same place, and it holds while the
        // report lays out
        Msg::FocusImport => Task::batch([
            ewe::focus::to(import_id()),
            ewe::iced::widget::operation::snap_to_end(page_id()),
        ]),
        Msg::Unreport => {
            st.report = None;
            Task::none()
        }
        Msg::ShowItems => Task::done(Message::Pick(Filter::default())),
        Msg::ImportMore => {
            st.file.clear();
            reset(st);
            Task::none()
        }
        Msg::UseSafe => {
            if st.super_p_state == "busy" {
                return Task::none();
            }
            st.super_p_state = "busy".into();
            let api = cx.api.clone();
            Task::perform(async move { api.use_safe_for_passwords().await }, |r| m(Msg::Used(r)))
        }
        Msg::Used(r) => {
            st.super_p_state = if r.ok() {
                "done".into()
            } else {
                r.message()
                    .filter(|x| !x.is_empty())
                    .unwrap_or("Couldn’t change what Super+P fills from.")
                    .to_string()
            };
            Task::none()
        }
        Msg::Scrolled(y) => {
            st.scrolled = y > 0.0;
            Task::none()
        }
        Msg::ScrollEnd => ewe::iced::widget::operation::snap_to_end(page_id()),
        Msg::SceneBusy => {
            cx.busy = "import";
            Task::none()
        }
    }
}

/// Nothing secret here; leaving the page starts it afresh (the component
/// unmounts).
pub fn forget(_st: &mut State) {}

pub fn follow(st: &mut State, _cx: &mut Cx, on: Showing) -> Task<Message> {
    let here = on == Showing::Open(View::Import);
    if here && !st.mounted {
        st.mounted = true;
    } else if !here && st.mounted {
        *st = State {
            seq: st.seq,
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

/// A field with its label and a muted note at the label's end
/// ("Optional", "Empty = every vault").
pub fn labelled<'a>(label: &'a str, note: &'a str, field: Element<'a, Message>) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    column![
        row![
            pkit::ty(Type::Label, label).class(TextClass::Primary),
            ewe::iced::widget::space().width(Length::Fill),
            pkit::ty(Type::LabelItalic, note).class(TextClass::Muted)
        ]
        .align_y(Alignment::End),
        field
    ]
    .spacing(s.space_xs)
    .width(Length::Fill)
    .into()
}

fn done_view<'a>(st: &'a State, d: &'a Value) -> Vec<Element<'a, Message>> {
    let s = ewe::theme::tokens().size;
    let c = ewe::theme::tokens().color;
    let rep = d.get("report").cloned().unwrap_or(Value::Null);
    let folders: Vec<String> = rep
        .get("folders")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect())
        .unwrap_or_default();
    let mut parts: Vec<Element<'a, Message>> = vec![look::alert(
        Tone::Success,
        "circle-check",
        format!("Imported {} items", total(&rep)),
        vec![look::alert_line(format!(
            "{} logins and {} notes are in your safe{}.",
            n(&rep, "logins"),
            n(&rep, "notes"),
            if folders.is_empty() {
                String::new()
            } else {
                format!(", in {}", folders.join(", "))
            }
        ))],
        vec![],
    )];
    if needs_file(st) {
        let hint = d
            .get("hint")
            .and_then(Value::as_str)
            .unwrap_or("Anyone who gets it can read every password.");
        let secondary = ewe::theme::color(c.text_secondary);
        let words: Span<'a, ()> = span(format!("{hint} ")).font(ewe::font::SANS).color(secondary);
        let line: Element<'a, Message> = rich_text![
            words,
            span(st.file.clone()).font(ewe::font::MONO).color(secondary),
        ]
        .size(s.font_md)
        .line_height(ewe::iced::Pixels(s.line_md))
        .width(Length::Fill)
        .into();
        parts.push(look::alert(
            Tone::Warning,
            "triangle-alert",
            "Delete the export file now",
            vec![line],
            vec![],
        ));
    }
    match &st.super_p {
        Some(_) if st.super_p_state == "done" => parts.push(look::alert(
            Tone::Success,
            "circle-check",
            "Super+P now fills from ewe Safe",
            vec![],
            vec![],
        )),
        Some(p) => {
            let mut lines = vec![look::alert_line("Fill logins into any window from ewe Safe instead.")];
            if !st.super_p_state.is_empty() && st.super_p_state != "busy" {
                lines.push(look::alert_line(st.super_p_state.clone()));
            }
            parts.push(look::alert(
                Tone::Info,
                "key-round",
                format!("Super+P still uses {}", provider_name(p)),
                lines,
                vec![
                    button("Use ewe Safe for Super+P")
                        .size(ControlSize::Sm)
                        .on_press_maybe((st.super_p_state != "busy").then(|| m(Msg::UseSafe)))
                        .into(),
                ],
            ));
        }
        None => {}
    }
    parts.push(look::actions(
        vec![
            button("Show my items").primary().on_press(m(Msg::ShowItems)).into(),
            button("Import more")
                .variant(Variant::Ghost)
                .on_press(m(Msg::ImportMore))
                .into(),
        ],
        false,
        false,
    ));
    parts
}

fn report_view<'a>(st: &'a State, rep: &'a Value) -> Vec<Element<'a, Message>> {
    let s = ewe::theme::tokens().size;
    let skipped = rep.get("skipped").and_then(Value::as_array);
    let nskip = skipped.map_or(0, Vec::len) as u64;
    let grid = column![
        row![
            look::stat(n(rep, "logins"), "Logins"),
            look::stat(n(rep, "notes"), "Notes"),
            look::stat(n(rep, "otps"), "One-time codes"),
        ]
        .spacing(s.space_s),
        row![
            look::stat(n(rep, "attachments"), "Attachments"),
            look::stat(
                n(rep, "duplicates"),
                if st.skip_duplicates {
                    "Duplicates, skipped"
                } else {
                    "Duplicates, kept"
                }
            ),
            look::stat(nskip, "Skipped"),
        ]
        .spacing(s.space_s),
    ]
    .spacing(s.space_s);
    let mut parts: Vec<Element<'a, Message>> = vec![
        look::section("What will come in", "", false, None),
        grid.into(),
    ];
    if let Some(sk) = skipped.filter(|a| !a.is_empty()) {
        let rows = sk.iter().take(20).map(|x| {
            list_row(x.get("title").and_then(Value::as_str).unwrap_or("").to_string())
                .description(x.get("reason").and_then(Value::as_str).unwrap_or("").to_string())
                .wrap(true)
                .into()
        });
        parts.push(list(rows));
    }
    parts
}

/// The import page.
pub fn view<'a>(st: &'a State, cx: &'a Cx) -> Element<'a, Message> {
    let s = ewe::theme::tokens().size;
    // `.safe-back`: only in a narrow window (≤ 640 px), where the rail is gone
    let back = cx.tier().narrow.then(|| {
        icon_button("arrow-left", "Back to Settings")
            .on_press(Message::Go(View::Settings))
            .into()
    });
    let head = look::page_head(
        "Import",
        "Bring your passwords from 1Password. Bitwarden, browsers, KeePass and pass come later.",
        back,
        st.scrolled,
    );
    let mut parts: Vec<Element<'a, Message>> = Vec::new();
    if let Some(d) = &st.done {
        parts.extend(done_view(st, d));
    } else {
        parts.push(look::section("From", "", true, None));
        let mut choices = column![].spacing(s.space_s).width(Length::Fill);
        for (format, glyph, title, desc) in SOURCES {
            let mut c = Choice::new(glyph, title, desc);
            c.selected = st.format == format;
            choices = choices.push(c.view(Some(m(Msg::Format(format)))));
        }
        parts.push(choices.into());
        if needs_file(st) {
            let name = st.file.rsplit('/').next().filter(|x| !x.is_empty());
            let desc = if !st.file.is_empty() {
                st.file.clone()
            } else if st.format == "1pux" {
                "A .1pux file from 1Password".into()
            } else {
                "A .csv file from 1Password".into()
            };
            // a path has no space to break at: it ends in "…" (as 0.5.3's)
            parts.push(list([list_row(name.unwrap_or("No file chosen").to_string())
                .description(desc)
                .tile("file-down")
                .trailing(
                    button("Choose file…")
                        .icon("folder-open")
                        .size(ControlSize::Sm)
                        .on_press(m(Msg::Choose)),
                )
                .into()]));
        } else {
            parts.push(labelled(
                "Vault",
                "Empty = every vault",
                text_field("Personal", st.vault.as_str())
                    .on_input(|v| m(Msg::Vault(v)))
                    .into(),
            ));
        }
        parts.push(look::muted(
            "1Password’s export leaves passkeys out. Sign in to each site once with the password, then add a ewe Safe passkey there.",
        ));
        parts.push(labelled(
            "Put them in a folder",
            "Optional",
            text_field("From 1Password", st.folder.as_str())
                .on_input(|v| m(Msg::Folder(v)))
                .into(),
        ));
        parts.push(
            checkbox("Skip logins ewe Safe already has", st.skip_duplicates)
                .description("Same website and username as an item in your safe.")
                .on_toggle(|on| m(Msg::Skip(on)))
                .into(),
        );
        if !st.error.is_empty() {
            parts.push(look::alert(Tone::Danger, "circle-x", st.error.clone(), vec![], vec![]));
        }
        if let Some(rep) = &st.report {
            parts.extend(report_view(st, rep));
        }
        let busy = cx.busy;
        let acts: Vec<Element<'a, Message>> = match &st.report {
            Some(rep) => {
                let t = total(rep);
                vec![
                    button("Back")
                        .variant(Variant::Ghost)
                        .on_press(m(Msg::Unreport))
                        .into(),
                    button(if busy == "import" {
                        "Importing…".to_string()
                    } else {
                        format!("Import {t} items")
                    })
                    .id(import_id())
                    .primary()
                    .on_press_maybe((ready(st) && busy != "import" && t > 0).then(|| m(Msg::Run(false))))
                    .into(),
                ]
            }
            None => vec![
                button(if busy == "import-check" { "Checking…" } else { "Check first" })
                    .primary()
                    .on_press_maybe((ready(st) && busy != "import-check").then(|| m(Msg::Run(true))))
                    .into(),
            ],
        };
        parts.push(look::actions(acts, false, true));
        if st.format == "op" && busy.starts_with("import") {
            parts.push(look::muted(
                "If 1Password asks, approve ewe Safe there. Reading many items takes a while.",
            ));
        }
    }
    column![head, look::page_body(parts, page_id(), |y| m(Msg::Scrolled(y)))]
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

// ── scenes and the dev mock ─────────────────────────────────────────────

/// An import scene's steps (mock-shots.sh's): the view, what it pressed.
pub fn scene(_st: &mut State, cx: &mut Cx, scene: &str) -> Task<Message> {
    let b = crate::demo::scene_base(scene);
    if !b.starts_with("import") {
        return Task::none();
    }
    cx.ui.go(View::Import);
    let check = || m(Msg::Run(true));
    let choose = || m(Msg::Choose);
    let op = || m(Msg::Format("op"));
    let csv = || m(Msg::Format("1password-csv"));
    let msgs: Vec<Message> = match b {
        "import-file" => vec![choose()],
        "import-op" => vec![op()],
        "import-csv" => vec![csv()],
        "import-checking" | "import-report" | "import-old" => vec![choose(), check()],
        "import-report-end" => vec![choose(), check(), m(Msg::ScrollEnd)],
        "import-report-skip" => vec![choose(), m(Msg::Skip(true)), check()],
        "import-importing" => vec![choose(), check(), m(Msg::SceneBusy)],
        "import-done" => vec![choose(), check(), m(Msg::Run(false))],
        "import-done-superp" => vec![choose(), check(), m(Msg::Run(false)), m(Msg::UseSafe)],
        "import-done-op" => vec![op(), check(), m(Msg::Run(false))],
        "import-error" => vec![csv(), choose(), check()],
        "import-error-op" | "import-op-busy" => vec![op(), check()],
        _ => vec![],
    };
    // the report's end (where the focused Import button is) once more
    let ends = matches!(
        b,
        "import-report" | "import-report-end" | "import-report-skip" | "import-importing"
    );
    Task::batch([
        look::steps(Duration::from_millis(500), Duration::from_millis(250), msgs), // ewe-lint: allow(raw-duration)
        if ends {
            look::again(m(Msg::ScrollEnd))
        } else {
            Task::none()
        },
    ])
}

fn fail(error: &str, message: &str) -> Value {
    json!({"ok": false, "error": error, "message": message})
}

/// The dev mock's `import` (devmock.js's `import_items`).
pub fn demo(d: &Demo, verb: &str, a: &Value) -> Option<Value> {
    if verb != "import" {
        return None;
    }
    let st = d.state.lock().expect("the demo's state");
    if st.sw.daemon_down {
        return None;
    }
    if st.sw.not_set_up {
        return Some(fail("not-set-up", "There's no safe on this computer yet."));
    }
    if st.sw.locked {
        return Some(fail("locked", "Safe is locked."));
    }
    let format = a.get("format").and_then(Value::as_str).unwrap_or("");
    let file = a.get("file").and_then(Value::as_str).unwrap_or("");
    if format != "op" && file.is_empty() {
        return Some(fail("bad-request", "Choose the export file first."));
    }
    let report = json!({
        "logins": 142, "notes": 9, "attachments": 3, "otps": 18, "duplicates": 4,
        "skipped": [
            {"title": "Old laptop (archived)", "reason": "In 1Password's trash"},
            {"title": "Passport scan", "reason": "A document with no fields: its file is kept as an attachment of a note"},
        ],
        "folders": ["From 1Password"],
    });
    if a.get("dry_run").and_then(Value::as_bool) == Some(true) {
        return Some(json!({"ok": true, "report": report, "dry_run": true}));
    }
    let mut v = json!({"ok": true, "report": report});
    if format != "op" {
        v["hint"] = json!("This export holds every password in plain text. Delete it now.");
    }
    Some(v)
}

/// An import scene's data: the safe open, a daemon that can't import, that
/// fails or never answers.
pub fn demo_scene(d: &mut Demo, scene: &str) {
    let b = crate::demo::scene_base(scene);
    if !b.starts_with("import") {
        return;
    }
    d.state.lock().expect("the demo's state").sw.locked = false;
    match b {
        "import-checking" | "import-op-busy" => d.hung.push("import".into()),
        "import-old" => {
            d.extra.insert(
                "cmd:import".into(),
                fail("bad-request", "There is no verb \"import\"."),
            );
        }
        "import-error" => {
            d.extra.insert(
                "cmd:import".into(),
                fail("source-error", "The CSV file isn't UTF-8 text."),
            );
        }
        "import-error-op" => {
            d.extra.insert(
                "cmd:import".into(),
                fail("source-error", "1Password's command-line tool (op) isn't installed."),
            );
        }
        _ => {}
    }
}
