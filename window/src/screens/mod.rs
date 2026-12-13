//! The screens, registered once. Each is a module with the same shape
//! (docs/SAFE-LIBEWE.md, "How to add a screen"):
//!
//! ```ignore
//! #[derive(Default, Debug)] pub struct State { … }        // the Svelte component's own variables
//! #[derive(Debug, Clone)] pub enum Msg { … }
//! pub fn update(st: &mut State, cx: &mut Cx, msg: Msg) -> Task<Message>
//! pub fn forget(st: &mut State)                            // the safe locked: drop every secret
//! pub fn follow(st: &mut State, cx: &Cx, on: Showing) -> Task<Message>   // after every update ($effect)
//! pub fn subscription(st: &State, cx: &Cx) -> Subscription<Message>
//! pub fn layers<'a>(st: &'a State, cx: &'a Cx) -> Layers<'a>             // its sheet, dialog, overlay
//! pub fn scene(st: &mut State, cx: &mut Cx, scene: &str) -> Task<Message> // --shot=<scene>
//! pub fn demo(d: &Demo, verb: &str, args: &Value) -> Option<Value>       // the dev mock's answers it owns
//! pub fn demo_scene(d: &mut Demo, scene: &str)                           // a scene's data
//! ```
//!
//! plus its views (`view`, and for a prompt `compact`), which [`pane`] and
//! [`prompt_view`] call. A phase-2 slice replaces its placeholder file and
//! touches no shared file: every screen is registered below already.

use ewe::prelude::*;
use ewe::widget::{Dialog, Sheet};
use serde_json::Value;

use crate::app::{KeyAct, Message, Safe};
use crate::cx::{Cx, View};
use crate::demo::Demo;
use crate::launch::Mode;

/// What the pane shows right now (App.svelte's `{#if}` chain), for a
/// screen's `follow` to know whether it is on screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Showing {
    /// Safe's service doesn't answer.
    Down,
    /// No `status` yet.
    Loading,
    Setup,
    Unlock,
    /// The safe is open: one of its views.
    Open(View),
    /// A compact prompt: which one (a screen acts only in its own).
    Prompt(Prompt),
}

/// The compact prompts (their processes: `--unlock`, `--confirm`,
/// `--approve`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prompt {
    Unlock,
    Confirm,
    Approve,
}

/// Tasks run together. Nothing to run is `Task::none()`: an empty batch is
/// still a stream, and the window's other answers would come in another
/// order behind it.
pub fn batch(tasks: impl IntoIterator<Item = Task<Message>>) -> Task<Message> {
    let mut v: Vec<Task<Message>> = tasks.into_iter().filter(|t| t.units() > 0).collect();
    match v.len() {
        0 => Task::none(),
        1 => v.pop().unwrap_or_else(Task::none),
        _ => Task::batch(v),
    }
}

/// A screen's layers over the window: a side sheet, a dialog (libewe's,
/// modal), or an overlay of its own (drawn over everything, taking every
/// click: the Emergency Kit, a centred sheet).
#[derive(Default)]
pub struct Layers<'a> {
    pub sheet: Option<Sheet<'a, Message>>,
    pub dialog: Option<Dialog<'a, Message>>,
    pub over: Option<Element<'a, Message>>,
}

impl<'a> Layers<'a> {
    fn or(self, other: Layers<'a>) -> Layers<'a> {
        Layers {
            sheet: self.sheet.or(other.sheet),
            dialog: self.dialog.or(other.dialog),
            over: self.over.or(other.over),
        }
    }
}

macro_rules! screens {
    ($( $field:ident : $variant:ident ),* $(,)?) => {
        $( pub mod $field; )*

        /// Every screen's own state.
        #[derive(Default, Debug)]
        pub struct Screens { $( pub $field: $field::State, )* }

        /// A screen's message.
        #[derive(Debug, Clone)]
        pub enum ScreenMsg { $( $variant($field::Msg), )* }

        impl Screens {
            pub fn update(&mut self, cx: &mut Cx, m: ScreenMsg) -> Task<Message> {
                match m { $( ScreenMsg::$variant(m) => $field::update(&mut self.$field, cx, m), )* }
            }

            /// Drop every secret any screen holds: the safe locked, the
            /// window or the prompt closes.
            pub fn forget(&mut self) {
                $( $field::forget(&mut self.$field); )*
            }

            /// After every update: what each screen's `$effect`s did
            /// (nothing to do is no task).
            pub fn follow(&mut self, cx: &mut Cx, on: Showing) -> Task<Message> {
                batch([ $( $field::follow(&mut self.$field, cx, on), )* ])
            }

            pub fn subscription(&self, cx: &Cx) -> Subscription<Message> {
                Subscription::batch([ $( $field::subscription(&self.$field, cx), )* ])
            }

            /// The first sheet, dialog and overlay any screen has up.
            pub fn layers<'a>(&'a self, cx: &'a Cx) -> Layers<'a> {
                let mut l = Layers::default();
                $( l = l.or($field::layers(&self.$field, cx)); )*
                l
            }

            /// A `--shot=` scene: every screen sets up its part.
            pub fn scene(&mut self, cx: &mut Cx, scene: &str) -> Task<Message> {
                batch([ $( $field::scene(&mut self.$field, cx, scene), )* ])
            }
        }

        /// The dev mock's answer a screen owns for `verb`, if any.
        pub fn demo(d: &Demo, verb: &str, args: &Value) -> Option<Value> {
            $( if let Some(v) = $field::demo(d, verb, args) { return Some(v); } )*
            None
        }

        /// A scene's data, by every screen.
        pub fn demo_scene(d: &mut Demo, scene: &str) {
            $( $field::demo_scene(d, scene); )*
        }
    };
}

screens! {
    // phase 1: Main.svelte (the header, the list, ItemDetail)
    items: Items,
    // phase 1: Unlock.svelte, in the window and as `--unlock`
    unlock: Unlock,
    // items slice: ItemEdit.svelte + Generator.svelte (+ cards.js' forms)
    edit: Edit,
    // items slice: Confirm.svelte (`--confirm --reason`)
    confirm: Confirm,
    // ssh slice: Ssh.svelte + SshConnect, SshKeyNew, SshTakeover, SshHostEdit
    ssh: Ssh,
    // ssh slice: Approve.svelte (`--approve`)
    approve: Approve,
    // setup slice: Setup.svelte (+ the Emergency Kit)
    setup: Setup,
    // setup slice: Import.svelte
    import: Import,
    // setup slice: Settings.svelte
    settings: Settings,
}

/// A screen's message, as the window's.
pub fn msg<M>(wrap: fn(M) -> ScreenMsg) -> impl Fn(M) -> Message {
    move |m| Message::Screen(wrap(m))
}

/// What the pane shows (App.svelte).
pub fn showing(s: &Safe) -> Showing {
    let cx = &s.cx;
    if let Some(p) = s.prompt() {
        Showing::Prompt(p)
    } else if !cx.daemon.available {
        Showing::Down
    } else if cx.status.is_none() {
        Showing::Loading
    } else if cx.ui.setup || !cx.set_up() {
        Showing::Setup
    } else if cx.locked() {
        Showing::Unlock
    } else {
        Showing::Open(cx.ui.view)
    }
}

/// The pane's content.
pub fn pane(s: &Safe) -> Element<'_, Message> {
    let cx = &s.cx;
    let sc = &s.screens;
    match showing(s) {
        Showing::Down => crate::parts::kit::daemon_down(cx),
        Showing::Loading => crate::parts::kit::loading(),
        Showing::Setup => setup::view(&sc.setup, cx),
        Showing::Unlock => unlock::view(&sc.unlock, cx),
        Showing::Open(View::Items) => items::view(&sc.items, &sc.edit, &sc.ssh, cx),
        Showing::Open(View::Settings) => settings::view(&sc.settings, cx),
        Showing::Open(View::Import) => import::view(&sc.import, cx),
        Showing::Open(View::Ssh) => ssh::view(&sc.ssh, cx),
        Showing::Prompt(_) => crate::app::blank(),
    }
}

/// A compact prompt's window.
pub fn prompt_view(s: &Safe) -> Element<'_, Message> {
    let cx = &s.cx;
    let sc = &s.screens;
    match &s.mode {
        Mode::Unlock => unlock::compact(&sc.unlock, cx),
        Mode::Confirm(reason) => confirm::view(&sc.confirm, cx, reason),
        Mode::Approve(a) => approve::view(&sc.approve, cx, a),
        Mode::Main => crate::app::blank(),
    }
}

/// A key nobody took (Main.svelte's `onkey`; the prompts' Esc).
pub fn key(s: &mut Safe, k: KeyAct) -> Task<Message> {
    if s.compact() {
        return match (&s.mode, k) {
            (Mode::Unlock, KeyAct::Escape) => unlock::escape(&mut s.screens.unlock, &mut s.cx),
            (Mode::Confirm(_), KeyAct::Escape) => {
                confirm::escape(&mut s.screens.confirm, &mut s.cx)
            }
            (Mode::Approve(_), KeyAct::Escape) => {
                approve::escape(&mut s.screens.approve, &mut s.cx)
            }
            _ => Task::none(),
        };
    }
    match showing(s) {
        Showing::Open(_) => items::key(s, k),
        Showing::Unlock => unlock::key(&mut s.screens.unlock, &mut s.cx, k),
        _ => Task::none(),
    }
}

/// A printable key nobody took: type to search (the items view).
pub fn typed(s: &mut Safe, text: String) -> Task<Message> {
    match showing(s) {
        Showing::Open(View::Items) => items::typed(&mut s.screens.items, &mut s.cx, text),
        _ => Task::none(),
    }
}

/// Printable keys no widget took, with no Ctrl/Alt/Super: type to search.
pub fn typing() -> Subscription<Message> {
    use ewe::iced::event::{self, Status};
    use ewe::iced::keyboard;
    event::listen_with(|e, status, _window| match (e, status) {
        (
            ewe::iced::Event::Keyboard(keyboard::Event::KeyPressed {
                text: Some(text),
                modifiers,
                ..
            }),
            Status::Ignored,
        ) if !modifiers.control() && !modifiers.alt() && !modifiers.logo() => {
            let t = text.to_string();
            let printable =
                t.chars().count() == 1 && t.chars().all(|c| !c.is_control() && c != ' ');
            printable.then_some(Message::Typed(crate::secret::Words(t)))
        }
        _ => None,
    })
}
