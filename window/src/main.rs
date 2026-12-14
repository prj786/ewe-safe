//! Safe's window on libewe (`docs/SAFE-LIBEWE.md`). `--version` prints JSON
//! and exits 0; `--unlock`, `--confirm --reason TEXT` and `--approve` are the
//! compact prompts (app id `ewe-safe-unlock`, a process each, the exit code
//! is the answer); anything else is the main window (one instance: a second
//! launch hands `--show <id>`, `--new`, `--import`, `--ssh` over);
//! `--shot=<scene>` is a screenshot scene on the demo's answers.

use std::sync::atomic::Ordering;

fn main() {
    safe_window::trace::mark("main");
    // The software renderer unless the environment chose one: ewe Files
    // measured wgpu at ~250 ms of start-up and ~150 MB of PSS for a window of
    // text and small pictures that tiny-skia draws the same.
    if std::env::var_os("ICED_BACKEND").is_none() {
        // SAFETY: the first thing main does, before any thread exists.
        unsafe { std::env::set_var("ICED_BACKEND", "tiny-skia") };
    }
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let launch = safe_window::launch::Launch::parse(&raw);
    if launch.compact() && !raw.iter().any(|a| a == "--version") {
        // fail closed: 0 only for an answer the prompt gave (app::prompt_outcome)
        let answer = match ewe::app::run::<safe_window::Prompt>() {
            Ok(()) => safe_window::app::EXIT_CODE.load(Ordering::SeqCst),
            Err(_) => safe_window::app::NO_ANSWER,
        };
        let allowed = safe_window::app::ALLOWED.load(Ordering::SeqCst);
        let (code, line) = safe_window::app::prompt_outcome(&launch.mode(), answer, allowed);
        if let Some(line) = line {
            use std::io::Write;
            let mut out = std::io::stdout().lock();
            if writeln!(out, "{line}").and_then(|_| out.flush()).is_err() {
                // the daemon could not read the answer: it is no
                std::process::exit(1);
            }
        }
        std::process::exit(code);
    }
    if ewe::app::run::<safe_window::Window>().is_err() {
        std::process::exit(1);
    }
}
