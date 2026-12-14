//! What the window's tests share: the window over the demo's answers with
//! every call written down ([`Tap`]), and the window's task loop without a
//! window ([`Runner`]: iced's task streams on a tokio runtime, the messages
//! fed back to `update` as they come). Nothing reaches the system: no
//! daemon, no socket, no tool, no clipboard.
//!
//! The Tap is the transport: it sees what a request carries, secrets too
//! (that is what the tests check: each secret in exactly the one request it
//! belongs to), then wipes the arguments as `safe_client` does.

#![allow(dead_code)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use ewe::iced::Task;
use ewe::iced::futures::StreamExt;
use ewe::iced::futures::stream::{BoxStream, SelectAll};
use iced_runtime::Action;
use safe_window::back::{Api, Transport};
use safe_window::demo::Demo;
use safe_window::launch::Launch;
use safe_window::secret::Secret;
use safe_window::{Message, Safe};
use serde_json::Value;

/// The demo's answers, every call written down; `answer` overrides one.
pub struct Tap {
    pub demo: Demo,
    /// (verb, arguments as sent — secrets included), daemon verbs.
    pub calls: Mutex<Vec<(String, Value)>>,
    /// The window's tools asked (never a secret).
    pub tools: Mutex<Vec<String>>,
    /// `check_login` asked (the count; the value never kept).
    pub login_checks: Mutex<usize>,
    pub overrides: Mutex<Vec<(String, Value)>>,
    /// Verbs that never answer from now on.
    pub hung: Mutex<Vec<String>>,
}

impl Tap {
    pub fn new(demo: Demo) -> Arc<Tap> {
        Arc::new(Tap {
            demo,
            calls: Mutex::new(Vec::new()),
            tools: Mutex::new(Vec::new()),
            login_checks: Mutex::new(0),
            overrides: Mutex::new(Vec::new()),
            hung: Mutex::new(Vec::new()),
        })
    }

    /// The dev mock, unlocked (or locked).
    pub fn unlocked() -> Arc<Tap> {
        Tap::new(Demo::for_scene("main", true))
    }

    pub fn locked() -> Arc<Tap> {
        Tap::new(Demo::for_scene("unlock", true))
    }

    pub fn answer(&self, verb: &str, v: Value) {
        self.overrides.lock().unwrap().push((verb.to_string(), v));
    }

    pub fn hang(&self, verb: &str) {
        self.hung.lock().unwrap().push(verb.to_string());
    }

    pub fn unhang(&self, verb: &str) {
        self.hung.lock().unwrap().retain(|c| c != verb);
    }

    pub fn calls(&self) -> Vec<(String, Value)> {
        self.calls.lock().unwrap().clone()
    }

    pub fn take(&self) -> Vec<(String, Value)> {
        std::mem::take(&mut *self.calls.lock().unwrap())
    }

    pub fn names(&self) -> Vec<String> {
        self.calls().into_iter().map(|(c, _)| c).collect()
    }

    pub fn of(&self, verb: &str) -> Vec<Value> {
        self.calls()
            .into_iter()
            .filter(|(c, _)| c == verb)
            .map(|(_, a)| a)
            .collect()
    }

    /// The calls whose arguments hold `needle` anywhere.
    pub fn holding(&self, needle: &str) -> Vec<(String, Value)> {
        self.calls()
            .into_iter()
            .filter(|(_, a)| a.to_string().contains(needle))
            .collect()
    }
}

impl Transport for Tap {
    fn call(&self, verb: &str, args: Value, _wait: Duration) -> Value {
        let mut args = args;
        self.calls
            .lock()
            .unwrap()
            .push((verb.to_string(), args.clone()));
        let over = self
            .overrides
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|(c, _)| c == verb)
            .map(|(_, v)| v.clone());
        let v = over.unwrap_or_else(|| self.demo.answer(verb, &args));
        // what safe_client does once the line is written
        safe_client::scrub(&mut args);
        v
    }

    fn tool(&self, name: &str, _args: &Value) -> Value {
        self.tools.lock().unwrap().push(name.to_string());
        self.demo.tool_answer(name)
    }

    fn check_login(&self, password: &Secret) -> Value {
        *self.login_checks.lock().unwrap() += 1;
        self.demo.check_login(password)
    }

    fn hangs(&self, verb: &str) -> bool {
        let hung = self.hung.lock().unwrap().iter().any(|c| c == verb);
        if hung {
            // asked, never answered: still written down (no arguments)
            self.calls
                .lock()
                .unwrap()
                .push((verb.to_string(), Value::Null));
        }
        hung
    }
}

/// The window on `tap`, no task run yet.
pub fn window_on(tap: &Arc<Tap>, launch: Launch) -> Safe {
    let mut s = Safe::new(Api::stand_in(tap.clone()), true, launch);
    s.cx.clock = Some(safe_window::demo::clock());
    s
}

/// The window's task loop, without the window.
pub struct Runner {
    rt: tokio::runtime::Runtime,
    streams: SelectAll<BoxStream<'static, Action<Message>>>,
    pub log: Vec<Message>,
}

impl Default for Runner {
    fn default() -> Self {
        Runner::new()
    }
}

impl Runner {
    pub fn new() -> Runner {
        Runner {
            rt: tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .expect("a runtime"),
            streams: SelectAll::new(),
            log: Vec::new(),
        }
    }

    pub fn push(&mut self, t: Task<Message>) {
        if let Some(s) = iced_runtime::task::into_stream(t) {
            self.streams.push(s);
        }
    }

    /// `m` through `update`, its tasks queued.
    pub fn send(&mut self, a: &mut Safe, m: Message) {
        let t = a.update(m);
        self.push(t);
    }

    /// Run until `until(a)` holds (true) or `limit` passes (false).
    pub fn run(&mut self, a: &mut Safe, limit: Duration, until: impl Fn(&Safe) -> bool) -> bool {
        let Runner { rt, streams, log } = self;
        rt.block_on(async {
            let deadline = tokio::time::Instant::now() + limit;
            loop {
                if until(a) {
                    return true;
                }
                match tokio::time::timeout_at(deadline, streams.next()).await {
                    Ok(Some(Action::Output(m))) => {
                        log.push(m.clone());
                        let t = a.update(m);
                        if let Some(s) = iced_runtime::task::into_stream(t) {
                            streams.push(s);
                        }
                    }
                    Ok(Some(_)) => {}
                    Ok(None) | Err(_) => return until(a),
                }
            }
        })
    }

    /// Run everything queued to its end (or `limit`).
    pub fn settle(&mut self, a: &mut Safe, limit: Duration) {
        self.run(a, limit, |_| false);
    }
}

pub const SOON: Duration = Duration::from_secs(5);
/// Long enough for every answer a step asks for (the demo answers at once).
pub const STEP: Duration = Duration::from_millis(400);

/// The window started (App.svelte's onMount), its answers in.
pub fn started(tap: &Arc<Tap>, run: &mut Runner) -> Safe {
    started_with(tap, run, Launch::default())
}

pub fn started_with(tap: &Arc<Tap>, run: &mut Runner, launch: Launch) -> Safe {
    let mut a = window_on(tap, launch);
    let t = a.start();
    run.push(t);
    run.settle(&mut a, STEP);
    a
}

/// `format!("{:?}")` of `v`, for "never prints a secret" checks.
pub fn debug<T: std::fmt::Debug>(v: &T) -> String {
    format!("{v:?} {v:#?}")
}
