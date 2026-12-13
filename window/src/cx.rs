//! What every screen shares: Safe's state as the daemon tells it
//! (safe.svelte.js: the daemon, `status`, the item summaries, the last
//! error, the verb in flight, the `[safe]` settings, a changed master key,
//! the SSH facts), what the window shows (ui.svelte.js: the view, the
//! filter, the selection, the search, an open editor, the sheets), the
//! toasts and the clock.
//!
//! Nothing here is ever a secret: summaries never carry one (PROTOCOL.md),
//! and a screen that holds one keeps it in its own state as a
//! [`crate::secret::Secret`], dropped on lock ([`crate::screens::Screens::forget`]).

use std::cell::Cell;

use ewe::widget::{Toasts, toast};
use jiff::ZonedDateTime as Zoned;
use serde_json::Value;

use crate::app::Message;
use crate::back::events::DaemonState;
use crate::back::{Api, Item, Kind, Reply};

/// The pane's views while the safe is open (ui.svelte.js `view`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum View {
    #[default]
    Items,
    Settings,
    Import,
    /// The SSH page (docs/GATE.md S28).
    Ssh,
}

/// The side navigation's filter: one kind, a tag, a folder, or the trash.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Filter {
    pub kind: Option<Kind>,
    pub tag: String,
    pub folder: String,
    pub trash: bool,
}

impl Filter {
    pub fn kind(k: Kind) -> Filter {
        Filter {
            kind: Some(k),
            ..Filter::default()
        }
    }

    pub fn trash() -> Filter {
        Filter {
            trash: true,
            ..Filter::default()
        }
    }

    /// Anything but every item.
    pub fn narrowed(&self) -> bool {
        self.kind.is_some() || !self.tag.is_empty() || !self.folder.is_empty() || self.trash
    }
}

/// An open editor in the detail column: a new item of a kind, or an item
/// being changed. A new SSH key is SshKeyNew (`way`: "new" or "file").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Editing {
    pub new: bool,
    pub id: Option<String>,
    pub kind: Kind,
    pub way: Option<String>,
}

impl Editing {
    pub fn new_of(kind: Kind) -> Editing {
        Editing {
            new: true,
            id: None,
            kind,
            way: None,
        }
    }

    pub fn edit(id: &str, kind: Kind) -> Editing {
        Editing {
            new: false,
            id: Some(id.to_string()),
            kind,
            way: None,
        }
    }
}

/// The connect sheet (docs/GATE.md S24): a service to start on, a key.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Connect {
    pub service: Option<String>,
    pub key: Option<String>,
}

/// What the window shows (ui.svelte.js): never a secret.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Ui {
    pub view: View,
    pub filter: Filter,
    pub selected: Option<String>,
    /// A narrow window shows the list or the item, never both: true once an
    /// item was opened from the list (an open editor counts as well).
    pub detail: bool,
    pub query: String,
    pub editing: Option<Editing>,
    pub connect: Option<Connect>,
    pub takeover: bool,
    /// The Emergency Kit over the window (from Settings).
    pub kit: bool,
    /// A safe is being created: stay on the setup screens until the
    /// Emergency Kit is done, though the daemon already says `set_up`.
    pub setup: bool,
    /// Where the setup screens start (a scene's `step`).
    pub setup_step: Option<String>,
    /// The generator starts open in the next editor (a scene's `gen`).
    pub gen_open: bool,
    /// The service-down state's Details are open.
    pub details: bool,
}

impl Ui {
    pub fn go(&mut self, view: View) {
        self.view = view;
        self.editing = None;
        self.connect = None;
        self.takeover = false;
    }

    pub fn pick(&mut self, filter: Filter) {
        self.filter = filter;
        self.view = View::Items;
        self.editing = None;
        self.selected = None;
        self.detail = false;
        self.connect = None;
        self.takeover = false;
    }

    pub fn is_filter(&self, f: &Filter) -> bool {
        self.view == View::Items && *f == self.filter
    }
}

/// The window's width, as the CSS breakpoints read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Tier {
    /// ≤ 900px: the rail keeps only its icons (Safe has three columns, so it
    /// folds before the other apps do).
    pub rail_icons: bool,
    /// ≤ 640px: the header wraps; the list and the item take turns.
    pub narrow: bool,
}

/// The SSH page's facts (safe.svelte.js `ssh`): never a secret.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SshFacts {
    /// `ssh-status`.
    pub status: Value,
    pub services: Value,
    /// `ssh-hosts`' `hosts`.
    pub hosts: Value,
    /// `ewe-remote status --offline`, `Null` when it isn't there.
    pub remote: Value,
}

/// What every screen shares.
pub struct Cx {
    pub api: Api,
    /// The demo's answers (`--shot`, tests): nothing reaches the system.
    pub demo: bool,
    /// A compact prompt's process (`--unlock`, `--confirm`, `--approve`).
    pub compact: bool,
    /// The demo's pinned clock (None: the real one).
    pub clock: Option<Zoned>,
    /// A screenshot: timers that would change what shows are held (the
    /// one-time code's countdown, a reveal's 30 s), as the reference shots
    /// froze them.
    pub still: bool,

    // ── safe.svelte.js ──────────────────────────────────────────────────
    pub daemon: DaemonState,
    /// The last `status` reply, or None.
    pub status: Option<Reply>,
    pub items: Vec<Item>,
    pub deleted: Vec<Item>,
    /// The last failed reply, cleared by the next success.
    pub error: Option<Reply>,
    /// The verb in flight, or "".
    pub busy: &'static str,
    /// `[safe]` from ewe.conf.
    pub settings: Value,
    /// The copy in the place has a new master key (changed elsewhere).
    pub key_changed: bool,
    /// Counts `changed` events: a screen that shows an item reads it again.
    pub changes: u64,
    pub ssh: SshFacts,
    /// Bumped whenever the safe locks or unlocks: an answer asked before
    /// (a `list`, a `status`) never lands after it.
    pub epoch: u64,

    // ── ui.svelte.js ────────────────────────────────────────────────────
    pub ui: Ui,

    pub toasts: Toasts<Message>,
    /// The last toast's words (tests read them).
    pub said: Option<String>,
    /// The window's tier, set by the view each frame.
    pub tier: Cell<Tier>,
    /// The window's width, set by the view each frame.
    pub window_width: Cell<f32>,
}

impl Cx {
    pub fn new(api: Api, demo: bool) -> Cx {
        Cx {
            api,
            demo,
            compact: false,
            clock: None,
            still: false,
            daemon: DaemonState::up(),
            status: None,
            items: Vec::new(),
            deleted: Vec::new(),
            error: None,
            busy: "",
            settings: Value::Object(Default::default()),
            key_changed: false,
            changes: 0,
            ssh: SshFacts::default(),
            epoch: 0,
            ui: Ui::default(),
            toasts: Toasts::new().with_limit(4),
            said: None,
            tier: Cell::new(Tier::default()),
            window_width: Cell::new(1040.0),
        }
    }

    /// Now, on the demo's clock in a scene.
    pub fn now(&self) -> Zoned {
        self.clock.clone().unwrap_or_else(Zoned::now)
    }

    fn st(&self, key: &str) -> &Value {
        self.status.as_ref().map_or(&Value::Null, |s| s.get(key))
    }

    pub fn locked(&self) -> bool {
        self.st("locked").as_bool().unwrap_or(true)
    }

    pub fn set_up(&self) -> bool {
        self.st("set_up").as_bool().unwrap_or(false)
    }

    pub fn read_only(&self) -> bool {
        self.st("read_only").as_bool().unwrap_or(false)
    }

    /// `status.place` (`{kind, location}`), or Null.
    pub fn place(&self) -> &Value {
        self.st("place")
    }

    pub fn place_kind(&self) -> &str {
        self.place()
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("")
    }

    /// `status.sync`, or Null.
    pub fn sync(&self) -> &Value {
        self.st("sync")
    }

    /// `status.offer` (`{place, location}`) on a machine not set up yet.
    pub fn offer(&self) -> &Value {
        self.st("offer")
    }

    pub fn version(&self) -> &str {
        self.st("version").as_str().unwrap_or("")
    }

    /// `status.unlock_methods`, `["password"]` when it says none.
    pub fn unlock_methods(&self) -> Vec<String> {
        self.st("unlock_methods")
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_else(|| vec!["password".into()])
    }

    /// `status.reasons` (why the safe is read-only).
    pub fn reasons(&self) -> Vec<String> {
        self.st("reasons")
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn upgrade_from(&self) -> Option<&str> {
        self.st("upgrade_from").as_str()
    }

    /// A `[safe]` setting.
    pub fn setting(&self, key: &str) -> &Value {
        self.settings.get(key).unwrap_or(&Value::Null)
    }

    /// One reply: note an error, note the daemon's absence (`#take`).
    pub fn take(&mut self, r: &Reply) {
        if r.ok() {
            self.error = None;
        } else {
            self.error = Some(r.clone());
            if r.error() == "key-changed" {
                self.key_changed = true;
            }
            if r.error() == "daemon-unavailable" {
                self.daemon = DaemonState::down(&r.0);
            }
        }
    }

    /// A toast (toast.svelte.js `show`): one line, a glyph, `ms` long.
    pub fn say(&mut self, words: impl Into<String>, icon: &'static str, ms: Option<u64>) {
        let words = words.into();
        self.said = Some(words.clone());
        let mut t = toast(words).icon(icon);
        let ms = ms.unwrap_or(4000);
        t = t.timeout(std::time::Duration::from_millis(ms));
        self.toasts.push(t);
    }

    pub fn tier(&self) -> Tier {
        self.tier.get()
    }
}

/// The tier of a window `width` wide (app.css: `max-width: 900px`, `640px`).
pub fn tier_of(width: f32) -> Tier {
    Tier {
        rail_icons: width <= 900.0,
        narrow: width <= 640.0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ui_steps_as_ui_svelte_js_does() {
        let mut u = Ui {
            selected: Some("x".into()),
            detail: true,
            editing: Some(Editing::new_of(Kind::Login)),
            ..Ui::default()
        };
        u.pick(Filter::kind(Kind::Card));
        assert_eq!(u.selected, None);
        assert!(!u.detail && u.editing.is_none());
        assert!(u.is_filter(&Filter::kind(Kind::Card)));
        u.go(View::Ssh);
        assert!(!u.is_filter(&Filter::kind(Kind::Card)));
    }
}
