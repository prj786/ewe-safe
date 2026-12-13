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

/// The SSH agent's question, from the daemon's environment. Every name in
/// it comes from outside — the key's title from the safe file (imported or
/// synced: anyone's), the app's label from process names, the host from the
/// request — so each is [`clean`]ed and bounded as it is read: one line,
/// no control or direction-changing characters, at most [`NAME_MAX`] (the
/// path [`PATH_MAX`]) characters, so the question can't hide the paths,
/// the warnings or the countdown in a 560 × 200 window that can't grow.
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

/// At most this many characters of a name in `--approve`'s question (the
/// app, the key, the host); the question shortens them further to fit.
pub const NAME_MAX: usize = 64;
/// At most this many characters of `--approve`'s paths line.
pub const PATH_MAX: usize = 160;

/// A name from outside as one plain line: control characters, line and
/// paragraph breaks become spaces, runs of white space one space; the
/// characters that change the direction of text (the bidi embeddings,
/// overrides, isolates and marks, U+061C) become a visible U+FFFD, so a
/// spoof shows; zero-width and other invisible format characters go; then
/// at most `max` characters, the last "…" when cut.
pub fn clean(s: &str, max: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max * 4));
    let mut space = false;
    for c in s.chars() {
        let c = match c {
            // bidi: LRE RLE PDF LRO RLO, LRI RLI FSI PDI, LRM RLM, ALM
            '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{061C}' => Some('\u{FFFD}'),
            // invisible: zero-width space and joiners, word joiner and the
            // invisible operators, deprecated format controls, BOM,
            // interlinear annotations, soft hyphen, Mongolian vowel
            // separator, the tag characters
            '\u{200B}'..='\u{200D}'
            | '\u{2060}'..='\u{2064}'
            | '\u{206A}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{00AD}'
            | '\u{180E}'
            | '\u{E0000}'..='\u{E007F}' => None,
            c if c.is_control() || c.is_whitespace() => Some(' '),
            c => Some(c),
        };
        match c {
            Some(' ') => space = !out.is_empty(),
            Some(c) => {
                if space {
                    out.push(' ');
                    space = false;
                }
                out.push(c);
            }
            None => {}
        }
    }
    cut(&out, max)
}

/// At most `max` characters, the last one "…" when it was longer.
pub fn cut(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let kept: String = s.chars().take(max.saturating_sub(1)).collect();
    format!("{}…", kept.trim_end())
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
                        app: clean(&env("EWE_SAFE_APPROVE_APP"), NAME_MAX),
                        key: clean(&env("EWE_SAFE_APPROVE_KEY"), NAME_MAX),
                        path: clean(&env("EWE_SAFE_APPROVE_PATH"), PATH_MAX),
                        system: env("EWE_SAFE_APPROVE_SYSTEM") == "1",
                        host: clean(&env("EWE_SAFE_APPROVE_HOST"), NAME_MAX),
                        forwarded: env("EWE_SAFE_APPROVE_FORWARDED") == "1",
                        once: env("EWE_SAFE_APPROVE_ONCE") == "1",
                    });
                }
                "--confirm" => confirm = true,
                "--reason" => reason = it.next().filter(|r| r.len() <= 200).map(|r| clean(r, 200)),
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
    fn approves_names_are_one_bounded_line_with_no_hidden_turns() {
        let raw = vec!["--approve".to_string()];
        let rlo = "ssh \u{202E}tig morf\u{202C} (from git)";
        let title = format!("GitHub key\n\n{}", "line\r\n".repeat(1000));
        let l = Launch::parse_with(&raw, |k| match k {
            "EWE_SAFE_APPROVE_APP" => rlo.into(),
            "EWE_SAFE_APPROVE_KEY" => title.clone(),
            "EWE_SAFE_APPROVE_HOST" => "git\u{200B}hub.com\u{2066}".into(),
            "EWE_SAFE_APPROVE_PATH" => {
                format!("/usr/bin/ssh\tstarted by /usr/bin/git{}", "x".repeat(400))
            }
            _ => String::new(),
        });
        let a = l.approve.unwrap();
        // the override shows, nothing turns the text around
        assert_eq!(a.app, "ssh \u{FFFD}tig morf\u{FFFD} (from git)");
        assert_eq!(a.host, "github.com\u{FFFD}");
        // 5 kB over many lines: one line, cut with "…"
        assert!(title.len() > 5000);
        assert!(a.key.chars().count() <= NAME_MAX);
        assert!(a.key.starts_with("GitHub key line line") && a.key.ends_with('…'));
        assert!(a.path.chars().count() <= PATH_MAX);
        assert!(a.path.starts_with("/usr/bin/ssh started by") && a.path.ends_with('…'));
        for s in [&a.app, &a.key, &a.host, &a.path] {
            assert!(!s.chars().any(|c| c.is_control()), "{s:?}");
        }
        // what the daemon sends today stays as it is
        assert_eq!(clean("ssh (from git)", NAME_MAX), "ssh (from git)");
        assert_eq!(clean("  GitHub   key ", NAME_MAX), "GitHub key");
        assert_eq!(cut("abcdef", 4), "abc…");
    }

    #[test]
    fn shot_flags() {
        let l = p(&["--shot=locked", "--shot-width=600", "--shot-height=0"]);
        assert_eq!(l.shot.as_deref(), Some("locked"));
        assert_eq!(l.shot_width, Some(600.0));
        assert_eq!(l.shot_height, None);
    }
}
