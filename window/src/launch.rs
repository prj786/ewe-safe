//! What a process was started with (lib.rs's `Launch` in the Tauri window,
//! public API: callers are the Passwords plugin, the picker, the SSH agent,
//! the CLI's `--ask`, the shell):
//!
//! - `ewe-safe-app` opens the window (one instance; a second launch hands its
//!   arguments over); `--show <id>`, `--new`, `--import`, `--ssh` open those
//!   views.
//! - `--unlock` is a compact process that only unlocks (app id
//!   `ewe-safe-unlock`, which ewe's hyprland.lua floats at 560×200) and exits
//!   0 once the safe is open, 1 when it is closed.
//! - `--confirm --reason TEXT` is a card fill's fresh check (docs/SYSTEM.md
//!   §4), the same compact process: 0 confirmed, 1 closed.
//! - `--approve` is the SSH agent's question, the same compact process; the
//!   daemon names the app and the key in `EWE_SAFE_APPROVE_*`: 0 allow, 1
//!   deny.
//! - `--shot=<scene>` (+ `--shot-width=`, `--shot-height=`) is a screenshot
//!   scene on the demo's answers.

/// The SSH agent's question, from the daemon's environment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Approve {
    pub app: String,
    pub key: String,
    pub path: String,
    /// Both programs are system ones (a same-uid program can take any name:
    /// the paths say which it is).
    pub system: bool,
    /// The server the key goes to (GATE.md S27), "" when unknown.
    pub host: String,
    /// The request came through a forwarded agent connection.
    pub forwarded: bool,
    /// `ssh_confirm = once`: the answer holds until the computer turns off.
    pub once: bool,
}

/// What a process asks for.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Launch {
    pub unlock: bool,
    pub approve: Option<Approve>,
    /// A card fill's confirm: the reason to show.
    pub confirm: Option<String>,
    pub show: Option<String>,
    pub new: bool,
    pub import: bool,
    /// The SSH page (GATE.md S28).
    pub ssh: bool,
    pub shot: Option<String>,
    pub shot_width: Option<f32>,
    pub shot_height: Option<f32>,
}

/// Which window a process is.
#[derive(Debug, Clone, PartialEq)]
pub enum Mode {
    Main,
    Unlock,
    Confirm(String),
    Approve(Approve),
}

impl Launch {
    /// The arguments after the program name, with `env` for the approve
    /// question's variables.
    pub fn parse_with(raw: &[String], env: impl Fn(&str) -> String) -> Launch {
        let mut l = Launch::default();
        let mut confirm = false;
        let mut reason: Option<String> = None;
        let mut it = raw.iter();
        let num = |v: &str| v.parse::<f32>().ok().filter(|v| *v > 0.0);
        while let Some(a) = it.next() {
            match a.as_str() {
                "--unlock" => l.unlock = true,
                "--approve" => {
                    l.approve = Some(Approve {
                        app: env("EWE_SAFE_APPROVE_APP"),
                        key: env("EWE_SAFE_APPROVE_KEY"),
                        path: env("EWE_SAFE_APPROVE_PATH"),
                        system: env("EWE_SAFE_APPROVE_SYSTEM") == "1",
                        host: env("EWE_SAFE_APPROVE_HOST"),
                        forwarded: env("EWE_SAFE_APPROVE_FORWARDED") == "1",
                        once: env("EWE_SAFE_APPROVE_ONCE") == "1",
                    });
                }
                "--confirm" => confirm = true,
                "--reason" => reason = it.next().filter(|r| r.len() <= 200).cloned(),
                "--new" => l.new = true,
                "--import" => l.import = true,
                "--ssh" => l.ssh = true,
                "--show" => l.show = it.next().filter(|id| id.len() <= 64).cloned(),
                other => {
                    if let Some(s) = other.strip_prefix("--shot=") {
                        l.shot = Some(s.to_string());
                    } else if let Some(w) = other.strip_prefix("--shot-width=") {
                        l.shot_width = num(w);
                    } else if let Some(h) = other.strip_prefix("--shot-height=") {
                        l.shot_height = num(h);
                    }
                }
            }
        }
        if confirm {
            l.confirm = Some(reason.unwrap_or_default());
        }
        l
    }

    /// This process's own arguments.
    pub fn parse(raw: &[String]) -> Launch {
        Launch::parse_with(raw, |k| std::env::var(k).unwrap_or_default())
    }

    /// A compact process of its own: no single instance, a small window.
    pub fn compact(&self) -> bool {
        self.unlock || self.approve.is_some() || self.confirm.is_some()
    }

    pub fn mode(&self) -> Mode {
        if let Some(a) = &self.approve {
            Mode::Approve(a.clone())
        } else if let Some(r) = &self.confirm {
            Mode::Confirm(r.clone())
        } else if self.unlock {
            Mode::Unlock
        } else {
            Mode::Main
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(a: &[&str]) -> Launch {
        let raw: Vec<String> = a.iter().map(|s| s.to_string()).collect();
        Launch::parse_with(&raw, |k| match k {
            "EWE_SAFE_APPROVE_APP" => "ssh (from git)".into(),
            "EWE_SAFE_APPROVE_SYSTEM" => "1".into(),
            _ => String::new(),
        })
    }

    #[test]
    fn launch_reads_the_window_arguments_as_0_5_3_did() {
        assert_eq!(p(&[]), Launch::default());
        assert_eq!(p(&[]).mode(), Mode::Main);
        assert!(p(&["--unlock"]).unlock && p(&["--unlock"]).compact());
        assert_eq!(p(&["--unlock"]).mode(), Mode::Unlock);
        assert_eq!(p(&["--show", "4f9c0d1e"]).show.as_deref(), Some("4f9c0d1e"));
        assert!(p(&["--new"]).new && p(&["--import"]).import);
        let s = p(&["--ssh"]);
        assert!(s.ssh && !s.compact());
        // an over-long id is not an id
        assert_eq!(p(&["--show", &"x".repeat(65)]).show, None);
        let a = p(&["--approve"]);
        assert!(a.compact() && !a.unlock);
        let ap = a.approve.unwrap();
        assert_eq!(ap.app, "ssh (from git)");
        assert!(ap.system && !ap.once);
        let c = p(&["--confirm", "--reason", "Fill Visa •• 4242"]);
        assert_eq!(c.mode(), Mode::Confirm("Fill Visa •• 4242".into()));
        assert_eq!(p(&["--confirm"]).confirm.as_deref(), Some(""));
        // an over-long reason is dropped, the confirm stays
        assert_eq!(
            p(&["--confirm", "--reason", &"r".repeat(201)])
                .confirm
                .as_deref(),
            Some("")
        );
    }

    #[test]
    fn shot_flags() {
        let l = p(&["--shot=locked", "--shot-width=600", "--shot-height=0"]);
        assert_eq!(l.shot.as_deref(), Some("locked"));
        assert_eq!(l.shot_width, Some(600.0));
        assert_eq!(l.shot_height, None);
    }
}
