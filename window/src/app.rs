//! The window's core (App.svelte + safe.svelte.js): the state the daemon
//! tells it, kept in step by its events; the frame (the rail and the pane);
//! the screen on show; the keys; `--show`/`--new`/`--import`/`--ssh` (also
//! from a second launch); the compact prompts; the `--shot=` scenes.
//!
//! One [`Safe`] runs either process: [`Window`] (the main window, one
//! instance) and [`Prompt`] (`--unlock`, `--confirm`, `--approve`: app id
//! `ewe-safe-unlock`, a process per prompt, the exit code is the answer)
//! are two libewe apps around it — one binary, two app ids.

use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::Duration;

use ewe::app::{App, Args, Core, Settings as AppSettings};
use ewe::iced::widget::{Stack as stack_of, container, space};
use ewe::iced::{Size, window};
use ewe::prelude::*;
use ewe::shortcuts::{Shortcut, Shortcuts};
use ewe::widget::{ToastEvent, modal, with_sheet};
use serde_json::Value;

use crate::back::events::{self, DaemonState, Event, SafeEvent};
use crate::back::{Api, Kind, Reply, items_of};
use crate::cx::{Cx, Editing, Filter, View};
use crate::launch::{Launch, Mode};
use crate::screens::{ScreenMsg, Screens};
use crate::trace;

/// The main window's first size: the Tauri window's 1040 × 680.
pub const WINDOW: Size = Size::new(1040.0, 680.0); // ewe-lint: allow — 0.5.3's window size
/// The compact prompts' size: ewe's hyprland.lua floats them at 560 × 200.
pub const PROMPT: Size = Size::new(560.0, 200.0); // ewe-lint: allow — hyprland.lua's float size

/// A prompt's answer, read by `main` once the window is gone: `NO_ANSWER`
/// until the prompt gives one ([`Message::Quit`]); no answer is 1.
pub static EXIT_CODE: AtomicI32 = AtomicI32::new(NO_ANSWER);
/// `--approve`'s Allow ([`Message::Allow`]): the only way that prompt exits 0.
pub static ALLOWED: AtomicBool = AtomicBool::new(false);
/// No answer yet (a close request, a crash, an error: the answer is no).
pub const NO_ANSWER: i32 = -1;

/// How a prompt's process ends (main prints the line and exits with the
/// code). **Fail closed**: 0 only for an explicit positive answer —
/// `--unlock` once the safe is open, `--confirm` once the daemon confirmed
/// (`Message::Quit(0)`), `--approve` only through `Message::Allow`, which
/// also prints `allow` on stdout (the daemon requires both). Anything else —
/// the window closed by the compositor, Esc, Deny, the 60 s, an error —
/// exits 1 and prints nothing.
pub fn prompt_outcome(mode: &Mode, answer: i32, allowed: bool) -> (i32, Option<&'static str>) {
    match mode {
        Mode::Approve(_) if answer == 0 && allowed => (0, Some("allow")),
        Mode::Approve(_) => (1, None),
        _ if answer == 0 => (0, None),
        _ => (1, None),
    }
}

#[derive(Debug, Clone)]
pub enum Message {
    /// The daemon came or went, or told of a change.
    Event(Event),
    /// `safe.refresh()`: "Try again", an event, after a change.
    Refresh,
    /// The service-down state's Details.
    ToggleDetails,
    /// `status` answered (asked in this epoch).
    Status(u64, Reply),
    /// `list` and `list --deleted` answered (asked in this epoch).
    Listed(u64, Reply, Reply),
    /// `[safe]` from ewe.conf.
    Settings(Reply),
    /// Lock (the header's lock, Ctrl+L).
    Lock,
    Locked(Reply),
    /// The rail: a filter, or a view.
    Pick(Filter),
    Go(View),
    Screen(ScreenMsg),
    /// A second launch handed its arguments over.
    Activated(Box<Launch>),
    Toast(ToastEvent),
    /// A key nobody took: Ctrl+F, Ctrl+N, Esc, …
    Key(KeyAct),
    /// A printable key nobody took: type to search (`Debug` prints no key).
    Typed(crate::secret::Words),
    /// The prompt is done: its answer (0 yes, 1 no). In `--approve` only
    /// [`Message::Allow`] is a yes.
    Quit(i32),
    /// `--approve`: Allow (prints `allow` and exits 0).
    Allow,
    /// The scene is set up (`--shot=`).
    Shot,
    /// A frame was drawn (the start-up mark).
    Painted,
    Nothing,
}

/// The window's keys (Main.svelte's `onkey`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAct {
    Find,
    New,
    Lock,
    Escape,
    CopyPassword,
    CopyUsername,
}

/// `m` after `d`. The timer is made when the task runs (on the runtime),
/// never when `update` builds it.
pub fn after(d: Duration, m: Message) -> Task<Message> {
    Task::perform(async move { tokio::time::sleep(d).await }, move |_| {
        m.clone()
    })
}

/// The window, either process.
pub struct Safe {
    pub cx: Cx,
    pub screens: Screens,
    pub launch: Launch,
    pub mode: Mode,
    /// A prompt's answer, once given (`Message::Quit`).
    pub answer: Option<i32>,
    /// `--approve` was allowed (`Message::Allow`).
    pub allowed: bool,
    paint_pending: bool,
    /// A shot's toasts: when their clock first ticked.
    toast_clock: Option<std::time::Instant>,
}

/// How long a shot lets a toast's clock run (its entrance) before it holds.
const TOAST_HOLD: Duration = Duration::from_millis(1200); // ewe-lint: allow(raw-duration)

impl Safe {
    /// The window over `api`, no task run yet (tests build it this way).
    pub fn new(api: Api, demo: bool, launch: Launch) -> Safe {
        let mode = launch.mode();
        let mut cx = Cx::new(api, demo);
        cx.compact = mode != Mode::Main;
        Safe {
            cx,
            screens: Screens::default(),
            launch,
            mode,
            answer: None,
            allowed: false,
            paint_pending: true,
            toast_clock: None,
        }
    }

    /// App.svelte's onMount: what it was asked to show, then `safe.start()`.
    /// A prompt asks only for what it shows (its field's focus is on the
    /// path of every fill and every `git push`): `status` (`--approve` not
    /// even that), never the items, never `[safe]`.
    pub fn start(&mut self) -> Task<Message> {
        match self.mode {
            Mode::Main => {
                let l = self.launch.clone();
                let follow = self.follow(&l);
                Task::batch([follow, self.refresh(), self.load_settings()])
            }
            Mode::Approve(_) => Task::none(),
            Mode::Unlock | Mode::Confirm(_) => self.refresh(),
        }
    }

    pub fn compact(&self) -> bool {
        self.mode != Mode::Main
    }

    /// Which compact prompt this process is, if any.
    pub fn prompt(&self) -> Option<crate::screens::Prompt> {
        use crate::screens::Prompt;
        match self.mode {
            Mode::Main => None,
            Mode::Unlock => Some(Prompt::Unlock),
            Mode::Confirm(_) => Some(Prompt::Confirm),
            Mode::Approve(_) => Some(Prompt::Approve),
        }
    }

    /// App.svelte's `follow(a)`: `--show`, `--new`, `--import`, `--ssh`.
    fn follow(&mut self, l: &Launch) -> Task<Message> {
        let ui = &mut self.cx.ui;
        if let Some(id) = &l.show {
            ui.pick(Filter::default());
            ui.selected = Some(id.clone());
            ui.detail = true;
        }
        if l.new {
            ui.go(View::Items);
            ui.editing = Some(Editing::new_of(Kind::Login));
        }
        if l.import {
            ui.go(View::Import);
        }
        if l.ssh && ui.view != View::Ssh {
            ui.go(View::Ssh);
        }
        Task::none()
    }

    /// `safe.refresh()`: `status`, then the items while the safe is open.
    pub fn refresh(&self) -> Task<Message> {
        let api = self.cx.api.clone();
        let epoch = self.cx.epoch;
        Task::perform(async move { api.status().await }, move |r| {
            Message::Status(epoch, r)
        })
    }

    /// `safe.loadItems()`: every item, and the trash.
    fn load_items(&self) -> Task<Message> {
        let api = self.cx.api.clone();
        let epoch = self.cx.epoch;
        Task::perform(
            async move {
                let r = api.list(None, None, false).await;
                let d = api.list(None, None, true).await;
                (r, d)
            },
            move |(r, d)| Message::Listed(epoch, r, d),
        )
    }

    /// `safe.loadSettings()`.
    pub fn load_settings(&self) -> Task<Message> {
        let api = self.cx.api.clone();
        Task::perform(async move { api.settings_get().await }, Message::Settings)
    }

    /// The safe locked (an event, our own lock, a status that says so):
    /// every secret a screen holds goes, the summaries too.
    fn forget(&mut self) {
        self.cx.items.clear();
        self.cx.deleted.clear();
        // the fields a password is typed into to *open* the safe (the lock
        // screen, `--unlock`) or to confirm it's you (`--confirm`) are not
        // the open safe's secrets: a status that comes while someone types
        // (a daemon back, the prompt's own first status) keeps them
        let unlocking = std::mem::take(&mut self.screens.unlock.password);
        let confirming = std::mem::take(&mut self.screens.confirm.password);
        self.screens.forget();
        self.screens.unlock.password = unlocking;
        self.screens.confirm.password = confirming;
    }

    fn on_event(&mut self, e: Event) -> Task<Message> {
        match e {
            Event::Daemon(d) => {
                let up = d.available;
                self.cx.daemon = d;
                if up { self.refresh() } else { Task::none() }
            }
            Event::Safe(SafeEvent::Unlocked) => {
                self.cx.epoch += 1;
                self.cx.key_changed = false;
                self.refresh()
            }
            Event::Safe(SafeEvent::Changed) => {
                self.cx.changes += 1;
                self.refresh()
            }
            Event::Safe(SafeEvent::Locked(_)) => {
                self.cx.epoch += 1;
                self.forget();
                self.refresh()
            }
            Event::Safe(SafeEvent::Sync(s)) => {
                if let Some(Reply(Value::Object(m))) = self.cx.status.as_mut() {
                    m.insert("sync".into(), s);
                }
                Task::none()
            }
            Event::Safe(SafeEvent::Other(_)) => Task::none(),
        }
    }

    pub fn update(&mut self, message: Message) -> Task<Message> {
        let t = match message {
            Message::Event(e) => self.on_event(e),
            Message::Refresh => self.refresh(),
            Message::ToggleDetails => {
                self.cx.ui.details = !self.cx.ui.details;
                Task::none()
            }
            Message::Status(epoch, r) => {
                if epoch != self.cx.epoch {
                    return Task::none();
                }
                self.cx.take(&r);
                if !r.ok() {
                    return self.after_update(Task::none());
                }
                self.cx.daemon = DaemonState::up();
                self.cx.status = Some(r);
                if self.cx.set_up() && !self.cx.locked() && !self.compact() {
                    self.load_items()
                } else {
                    self.forget();
                    Task::none()
                }
            }
            Message::Listed(epoch, r, d) => {
                if epoch == self.cx.epoch && self.cx.set_up() && !self.cx.locked() {
                    self.cx.take(&r);
                    if r.ok() {
                        self.cx.items = items_of(&r);
                    }
                    if d.ok() {
                        self.cx.deleted = items_of(&d);
                    }
                }
                Task::none()
            }
            Message::Settings(r) => {
                if r.ok() {
                    self.cx.settings = r.get("settings").clone();
                    if !self.cx.settings.is_object() {
                        self.cx.settings = Value::Object(Default::default());
                    }
                }
                Task::none()
            }
            Message::Lock => {
                self.cx.busy = "lock";
                let api = self.cx.api.clone();
                Task::perform(async move { api.lock().await }, Message::Locked)
            }
            Message::Locked(r) => {
                self.cx.busy = "";
                self.cx.take(&r);
                if r.ok() {
                    self.cx.epoch += 1;
                    self.forget();
                    self.refresh()
                } else {
                    Task::none()
                }
            }
            Message::Pick(f) => {
                self.cx.ui.pick(f);
                Task::none()
            }
            Message::Go(v) => {
                self.cx.ui.go(v);
                Task::none()
            }
            Message::Screen(m) => self.screens.update(&mut self.cx, m),
            Message::Activated(l) => self.follow(&l),
            Message::Toast(e) => {
                // a shot holds a toast once it has come in (the reference
                // shooter froze the toasts' timers; libewe's toasts have no
                // hold): their clock stops TOAST_HOLD after its first tick
                let e = match e {
                    ToastEvent::Tick(at) if self.cx.still => {
                        let from = *self.toast_clock.get_or_insert(at);
                        ToastEvent::Tick(at.min(from + TOAST_HOLD))
                    }
                    e => e,
                };
                match self.cx.toasts.update(e) {
                    Some(m) => Task::done(m),
                    None => Task::none(),
                }
            }
            Message::Key(k) => crate::screens::key(self, k),
            Message::Typed(s) => crate::screens::typed(self, s.0),
            Message::Quit(_) if self.answer.is_some() => Task::none(),
            Message::Quit(code) => {
                self.answer = Some(code);
                EXIT_CODE.store(code, Ordering::SeqCst);
                // the password field's copy goes before the window does
                self.screens.forget();
                ewe::iced::exit()
            }
            Message::Allow => {
                // `--approve` only, and only once Allow takes a press
                if !matches!(self.mode, Mode::Approve(_)) || !self.screens.approve.armed {
                    return Task::none();
                }
                self.allowed = true;
                ALLOWED.store(true, Ordering::SeqCst);
                self.update(Message::Quit(0))
            }
            Message::Shot => {
                let scene = self.launch.shot.clone().unwrap_or_default();
                self.cx.compact = self.mode != Mode::Main;
                crate::demo::scene(self, &scene)
            }
            Message::Painted => {
                if std::mem::take(&mut self.paint_pending) {
                    trace::mark("painted");
                }
                Task::none()
            }
            Message::Nothing => Task::none(),
        };
        self.after_update(t)
    }

    /// What follows any change (the Svelte page's `$effect`s): the shown
    /// item's details are read again, the `--unlock` prompt is done once the
    /// safe is open however it opened.
    fn after_update(&mut self, t: Task<Message>) -> Task<Message> {
        let on = crate::screens::showing(self);
        let follow = self.screens.follow(&mut self.cx, on);
        let done = if self.mode == Mode::Unlock
            && self.answer.is_none()
            && self.cx.status.is_some()
            && self.cx.set_up()
            && !self.cx.locked()
        {
            Task::done(Message::Quit(0))
        } else {
            Task::none()
        };
        crate::screens::batch([t, follow, done])
    }

    /// The window's content at `size` (the frame, or a prompt).
    pub fn view(&self, size: Size) -> Element<'_, Message> {
        let w = self.launch.shot_width.unwrap_or(size.width);
        let h = self.launch.shot_height.unwrap_or(size.height);
        let root = if self.compact() {
            crate::screens::prompt_view(self)
        } else {
            self.frame(w, h)
        };
        match (self.launch.shot_width, self.launch.shot_height) {
            (None, None) => root,
            (w, h) => {
                let base = if self.compact() { PROMPT } else { WINDOW };
                container(
                    container(root)
                        .width(w.unwrap_or(base.width))
                        .height(h.unwrap_or(base.height)),
                )
                .width(Length::Fill)
                .height(Length::Fill)
                .into()
            }
        }
    }

    /// App.svelte's main window: the rail and the inset pane, the same from
    /// the first paint through setup and the lock to the items.
    fn frame(&self, width: f32, height: f32) -> Element<'_, Message> {
        let tier = crate::cx::tier_of(width);
        self.cx.tier.set(tier);
        self.cx.window_width.set(width);
        let cx = &self.cx;
        let rail_mode =
            if !cx.daemon.available || cx.status.is_none() || cx.ui.setup || !cx.set_up() {
                crate::parts::rail::Mode::Bare
            } else if cx.locked() {
                crate::parts::rail::Mode::Locked
            } else {
                crate::parts::rail::Mode::Full
            };
        let rail = crate::parts::rail::view(cx, rail_mode, tier.rail_icons, height);
        let pane = crate::screens::pane(self);
        let shell = crate::parts::kit::app_shell(rail, pane);
        let layers = self.screens.layers(cx);
        let shell = with_sheet(shell, layers.sheet);
        let shell = modal(shell, layers.dialog);
        // the toasts over everything, the sheets' and dialogs' scrim too
        // (0.5.3's z-index 50 over their 40): "Copied" from a sheet shows
        match (layers.over, crate::parts::kit::toasts(cx)) {
            (None, None) => shell,
            (over, toasts) => {
                stack_of::with_children(std::iter::once(shell).chain(over).chain(toasts)).into()
            }
        }
    }

    pub fn subscription(&self) -> Subscription<Message> {
        let mut subs = vec![
            self.cx.toasts.subscription().map(Message::Toast),
            self.screens.subscription(&self.cx),
        ];
        // the daemon's events: the window, and the unlock prompt (it is done
        // once the safe opens, however it opened); `--confirm` and
        // `--approve` need none
        let wants_events = matches!(self.mode, Mode::Main | Mode::Unlock);
        if let Some(source) = self.cx.api.events().filter(|_| wants_events) {
            subs.push(events::subscription(source).map(Message::Event));
        }
        if self.paint_pending {
            subs.push(window::frames().map(|_| Message::Painted));
        }
        if !self.compact() {
            subs.push(crate::screens::typing());
            // the rail's "Up to date · 2 min ago" moves on (Sidenav.svelte's 30 s)
            if !self.cx.still && !self.cx.locked() {
                subs.push(
                    ewe::iced::time::every(Duration::from_secs(30)).map(|_| Message::Nothing),
                );
            }
        }
        Subscription::batch(subs)
    }

    pub fn shortcuts(&self) -> Shortcuts<Message> {
        if self.compact() {
            return Shortcuts::new([Shortcut::new("Esc", Message::Key(KeyAct::Escape)).global()]);
        }
        // Esc closes the editor even from inside one of its fields (0.5.3's
        // window `keydown`: the field never kept it), so it fires over a
        // focused field while the editor is up; an overlay that took it (the
        // generator, a menu, a dialog, a sheet) spends it first
        let esc = Shortcut::new("Esc", Message::Key(KeyAct::Escape));
        let editing = self.cx.ui.editing.is_some()
            && crate::screens::showing(self) == crate::screens::Showing::Open(View::Items);
        Shortcuts::new([
            Shortcut::new("Ctrl+F", Message::Key(KeyAct::Find)).global(),
            Shortcut::new("Ctrl+N", Message::Key(KeyAct::New)).global(),
            Shortcut::new("Ctrl+L", Message::Key(KeyAct::Lock)).global(),
            Shortcut::new("Ctrl+C", Message::Key(KeyAct::CopyPassword)),
            Shortcut::new("Ctrl+Shift+C", Message::Key(KeyAct::CopyUsername)),
            if editing { esc.global() } else { esc },
        ])
    }

    /// The window's title (Hyprland and the window switcher show it).
    pub fn title(&self) -> String {
        match &self.mode {
            Mode::Main => "ewe Safe".into(),
            Mode::Unlock => "Unlock ewe Safe".into(),
            Mode::Confirm(_) => "Confirm it’s you — ewe Safe".into(),
            Mode::Approve(_) => "Allow the SSH key? — ewe Safe".into(),
        }
    }

    /// The answers a launch runs on: the demo's for a scene, else the
    /// session's daemon.
    fn boot(core: &Core) -> (Safe, Task<Message>) {
        trace::mark("window");
        let launch = Launch::parse(&core.args.raw);
        let (api, demo) = match &launch.shot {
            Some(scene) => {
                let dark = ewe::theme::tokens().mode == ewe::theme::Mode::Dark;
                (crate::demo::Demo::for_scene(scene, dark).api(), true)
            }
            None => (Api::session(), false),
        };
        let mut s = Safe::new(api, demo, launch);
        if let Some(scene) = s.launch.shot.clone() {
            s.cx.clock = Some(crate::demo::clock());
            s.cx.still = true;
            let set = crate::demo::scene_start(&mut s, &scene);
            let start = s.start();
            return (s, Task::batch([start, set]));
        }
        let t = s.start();
        (s, t)
    }
}

/// The main window: the binary `ewe-safe-app`, the app id `ewe-safe`, one
/// instance.
pub struct Window(pub Safe);

impl App for Window {
    type Message = Message;
    /// The Wayland app id (0.5.3's window class, the desktop entry's
    /// `StartupWMClass`), the bus name (org.ewe.ewe_safe), the state folder
    /// and a panic's journal tag (`journalctl -t ewe-safe -p crit`). Not the
    /// binary's name: that is `ewe-safe-app`, the one every caller runs.
    const ID: &'static str = "ewe-safe";
    const NAME: &'static str = "ewe Safe";
    const VERSION: &'static str = env!("CARGO_PKG_VERSION");

    fn settings() -> AppSettings {
        // no minimum size: Hyprland gives a tiled window the size of its tile
        // whatever the window asks for (0.5.3's lesson, lib.rs); not
        // remembered: the Tauri window opened at 1040 × 680 every time
        AppSettings {
            size: WINDOW,
            min_size: None,
            remember_windows: false,
            ..AppSettings::default()
        }
    }

    fn init(core: &Core) -> (Self, Task<Message>) {
        let (s, t) = Safe::boot(core);
        (Window(s), t)
    }

    fn update(&mut self, _core: &Core, message: Message) -> Task<Message> {
        self.0.update(message)
    }

    fn view<'a>(&'a self, core: &'a Core) -> Element<'a, Message> {
        self.0.view(core.window_size)
    }

    fn title(&self) -> String {
        self.0.title()
    }

    fn activate(&mut self, _core: &Core, args: Args) -> Task<Message> {
        // the runtime has raised the window; open what was asked
        Task::done(Message::Activated(Box::new(Launch::parse(&args.raw))))
    }

    fn shortcuts(&self) -> Shortcuts<Message> {
        self.0.shortcuts()
    }

    fn subscription(&self) -> Subscription<Message> {
        self.0.subscription()
    }

    fn window_closed(&mut self, _core: &Core, _w: ewe::app::Window) -> Task<Message> {
        self.0.screens.forget();
        Task::none()
    }
}

/// The compact prompts: `ewe-safe-unlock` (hyprland.lua floats it at
/// 560 × 200), a process per prompt, never single-instance; the exit code
/// is the answer, fail closed ([`prompt_outcome`]).
pub struct Prompt(pub Safe);

impl App for Prompt {
    type Message = Message;
    const ID: &'static str = "ewe-safe-unlock";
    const NAME: &'static str = "ewe Safe";
    const VERSION: &'static str = env!("CARGO_PKG_VERSION");

    fn settings() -> AppSettings {
        AppSettings {
            size: PROMPT,
            min_size: None,
            resizable: false,
            single_instance: false,
            remember_windows: false,
            ..AppSettings::default()
        }
    }

    fn init(core: &Core) -> (Self, Task<Message>) {
        let (s, t) = Safe::boot(core);
        (Prompt(s), t)
    }

    fn update(&mut self, _core: &Core, message: Message) -> Task<Message> {
        self.0.update(message)
    }

    fn view<'a>(&'a self, core: &'a Core) -> Element<'a, Message> {
        self.0.view(core.window_size)
    }

    fn title(&self) -> String {
        self.0.title()
    }

    fn shortcuts(&self) -> Shortcuts<Message> {
        self.0.shortcuts()
    }

    fn subscription(&self) -> Subscription<Message> {
        self.0.subscription()
    }

    fn window_closed(&mut self, _core: &Core, _w: ewe::app::Window) -> Task<Message> {
        // closed (the compositor's close, Super+Q) gives no answer: the
        // process exits 1 (`prompt_outcome`); the field's copy goes first
        self.0.screens.forget();
        Task::none()
    }
}

/// A blank of the window's ground (the prompt before `status` answers).
pub fn blank<'a>() -> Element<'a, Message> {
    container(space().width(Length::Fill).height(Length::Fill))
        .class(ewe::theme::Container::Window)
        .into()
}
