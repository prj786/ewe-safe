//! The daemon's events (PROTOCOL.md "Events": `unlocked`, `locked`,
//! `changed`, `sync` — never a title, a username or a value) and whether
//! the daemon can be reached at all, as one iced subscription.
//!
//! [`pump`] is the Tauri window's `forward_events`: subscribe, forward, and
//! when the daemon goes away say so and try again — 1 s, then doubling up to
//! 30 s. Subscribing also starts a socket-activated daemon. It runs on a
//! thread of its own (`safe_client` blocks) and ends once nobody listens.

use std::hash::Hash;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ewe::iced::Subscription;
use ewe::iced::futures::SinkExt;
use serde_json::Value;

/// Whether the daemon answers (App.svelte's `safe.daemon`).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct DaemonState {
    pub available: bool,
    pub error: Option<String>,
    pub message: Option<String>,
    pub hint: Option<String>,
}

impl DaemonState {
    pub fn up() -> DaemonState {
        DaemonState {
            available: true,
            ..DaemonState::default()
        }
    }

    /// A `daemon-unavailable` reply (or an event stream's refusal) as the
    /// window shows it.
    pub fn down(reply: &Value) -> DaemonState {
        let s = |k: &str| reply.get(k).and_then(Value::as_str).map(String::from);
        DaemonState {
            available: false,
            error: s("error"),
            message: s("message"),
            hint: s("hint"),
        }
    }
}

/// One of the daemon's events.
#[derive(Debug, Clone, PartialEq)]
pub enum SafeEvent {
    Unlocked,
    /// `reason`: `screen` | `sleep` | `idle` | `user` | `logout`.
    Locked(String),
    /// Items changed, here or merged in from another machine.
    Changed,
    /// The sync object.
    Sync(Value),
    /// An event this window doesn't know (fields may be added).
    Other(String),
}

impl SafeEvent {
    pub fn parse(v: &Value) -> Option<SafeEvent> {
        let name = v.get("event")?.as_str()?;
        Some(match name {
            "unlocked" => SafeEvent::Unlocked,
            "locked" => SafeEvent::Locked(
                v.get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            ),
            "changed" => SafeEvent::Changed,
            "sync" => SafeEvent::Sync(v.get("sync").cloned().unwrap_or(Value::Null)),
            other => SafeEvent::Other(other.to_string()),
        })
    }
}

/// What the subscription brings.
#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    /// The daemon became reachable or went away (sent on every change only).
    Daemon(DaemonState),
    Safe(SafeEvent),
}

/// The first wait between tries, and the longest.
const FIRST: Duration = Duration::from_secs(1);
const LONGEST: Duration = Duration::from_secs(30);

/// Subscribe to the daemon at `socket` (`None`: the session's) and send
/// what happens; `send` answers false and `alive` false once nobody
/// listens, and the pump ends.
pub fn pump(socket: Option<&Path>, mut send: impl FnMut(Event) -> bool, alive: impl Fn() -> bool) {
    let mut last: Option<DaemonState> = None;
    let mut say = |d: DaemonState, send: &mut dyn FnMut(Event) -> bool| -> bool {
        if last.as_ref() == Some(&d) {
            return true;
        }
        last = Some(d.clone());
        send(Event::Daemon(d))
    };
    let mut backoff = FIRST;
    loop {
        let sub = match socket {
            Some(p) => safe_client::subscribe_at(p),
            None => safe_client::subscribe(),
        };
        match sub {
            Ok(mut ev) => {
                if !say(DaemonState::up(), &mut send) {
                    return;
                }
                backoff = FIRST;
                loop {
                    match ev.next(LONGEST) {
                        safe_client::Next::Event(v) => {
                            if let Some(e) = SafeEvent::parse(&v)
                                && !send(Event::Safe(e))
                            {
                                return;
                            }
                        }
                        safe_client::Next::Quiet if alive() => continue,
                        safe_client::Next::Quiet => return,
                        safe_client::Next::Closed => break,
                    }
                }
                let gone = serde_json::json!({
                    "error": "daemon-unavailable",
                    "message": "ewe Safe’s service stopped. Trying again…",
                });
                if !say(DaemonState::down(&gone), &mut send) {
                    return;
                }
            }
            Err(v) => {
                if !say(DaemonState::down(&v), &mut send) {
                    return;
                }
            }
        }
        // wait, a second at a time, so a pump nobody listens to ends soon
        let mut waited = Duration::ZERO;
        while waited < backoff {
            if !alive() {
                return;
            }
            std::thread::sleep(FIRST);
            waited += FIRST;
        }
        backoff = (backoff * 2).min(LONGEST);
    }
}

/// Where the events come from, for the subscription's identity.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Source(Option<PathBuf>);

/// The daemon's events from `socket` (`None`: the session's), as long as
/// the subscription lives.
pub fn subscription(socket: Option<PathBuf>) -> Subscription<Event> {
    Subscription::run_with(Source(socket), stream)
}

fn stream(source: &Source) -> impl ewe::iced::futures::Stream<Item = Event> + use<> {
    let socket = source.0.clone();
    ewe::iced::stream::channel(16, async move |mut out| {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Event>();
        let watch = tx.clone();
        let started = std::thread::Builder::new()
            .name("safe-events".into())
            .spawn(move || {
                pump(
                    socket.as_deref(),
                    |e| tx.send(e).is_ok(),
                    || !watch.is_closed(),
                )
            });
        if started.is_err() {
            return;
        }
        while let Some(e) = rx.recv().await {
            if out.send(e).await.is_err() {
                break;
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn events_read_as_the_protocol_names_them() {
        assert_eq!(
            SafeEvent::parse(&json!({"event": "locked", "reason": "screen"})),
            Some(SafeEvent::Locked("screen".into()))
        );
        assert_eq!(
            SafeEvent::parse(&json!({"event": "unlocked"})),
            Some(SafeEvent::Unlocked)
        );
        assert_eq!(
            SafeEvent::parse(&json!({"event": "changed"})),
            Some(SafeEvent::Changed)
        );
        assert_eq!(
            SafeEvent::parse(&json!({"event": "sync", "sync": {"state": "pending"}})),
            Some(SafeEvent::Sync(json!({"state": "pending"})))
        );
        assert_eq!(
            SafeEvent::parse(&json!({"event": "new-thing"})),
            Some(SafeEvent::Other("new-thing".into()))
        );
        assert_eq!(SafeEvent::parse(&json!({"ok": true})), None);
    }

    #[test]
    fn a_missing_daemon_is_said_once_and_the_pump_ends_when_nobody_listens() {
        let dir = std::env::temp_dir().join(format!("safe-ev-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sock = dir.join("none.sock");
        let mut seen = Vec::new();
        pump(
            Some(&sock),
            |e| {
                seen.push(e);
                true
            },
            || false,
        );
        assert_eq!(seen.len(), 1);
        match &seen[0] {
            Event::Daemon(d) => {
                assert!(!d.available);
                assert_eq!(d.error.as_deref(), Some("daemon-unavailable"));
            }
            e => panic!("{e:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
