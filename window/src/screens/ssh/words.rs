//! ssh.js' words and small facts that format.rs doesn't have yet (the gate's
//! state from `ssh-status`, an agent's name, the approval choice, the
//! service groups, a host name ssh takes), plus the page's own sentences.
//! Plain, short English, copied from 0.5.3. Pure and tested.

use serde_json::Value;

/// The approval choice (`ssh_confirm`), in the window's words.
pub const CONFIRMS: [(&str, &str); 4] = [
    ("once", "Once per start"),
    ("first-use", "Once per app"),
    ("every-time", "Every time"),
    ("never", "Never"),
];

/// A service's group glyph (no brand logos).
pub fn group_icon(group: &str) -> &'static str {
    match group {
        "git" => "git-branch",
        "cloud" => "cloud",
        "server" => "server",
        _ => "link",
    }
}

/// A service's group, in words.
pub fn group_label(group: &str) -> &'static str {
    match group {
        "git" => "Git",
        "cloud" => "Cloud",
        "server" => "Server",
        _ => "",
    }
}

/// "1Password" for its socket, else the socket's file name.
pub fn agent_name(sock: Option<&str>) -> String {
    match sock {
        None | Some("") => "another agent".into(),
        Some(s) if s.ends_with(".1password/agent.sock") => "1Password".into(),
        Some(s) => match s.rsplit('/').next() {
            Some(n) if !n.is_empty() => n.to_string(),
            _ => s.to_string(),
        },
    }
}

/// A name ssh can't take as a host (GATE.md S24: a space, `*`, `?`, `!`, or a
/// leading `-`).
pub fn bad_alias(a: &str) -> bool {
    a.chars().any(|c| c.is_whitespace() || matches!(c, '*' | '?' | '!')) || a.starts_with('-')
}

/// `/home/sam/.ssh/id_ed25519` → `~/.ssh/id_ed25519`.
pub fn tilde(f: &str) -> String {
    if let Some(rest) = f.strip_prefix("/home/")
        && let Some((user, tail)) = rest.split_once('/')
        && !user.is_empty()
    {
        return format!("~/{tail}");
    }
    f.to_string()
}

/// A path's last part.
pub fn base(f: &str) -> &str {
    f.rsplit('/').next().unwrap_or(f)
}

/// What the gate card shows (ssh.js `gateOf`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateKind {
    /// The agent is off.
    Off,
    /// The gate can't go on (a symlinked `~/.ssh/ewe-safe`): moving won't help.
    Problem,
    /// On, but ssh may still go elsewhere.
    Move,
    Good,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gate {
    pub kind: GateKind,
    pub problem: String,
    /// The Include line is on top and Safe's config file is there.
    pub on: bool,
    /// ewe.conf hosts that still name another agent.
    pub hosts: Vec<String>,
    /// Your own lines that name another agent (never changed; Safe answers anyway).
    pub own_lines: Vec<String>,
    /// Keys only another agent has.
    pub missing: u64,
    /// Key files in `~/.ssh` Safe doesn't have yet.
    pub files: usize,
    pub agent: String,
}

fn strs(v: &Value) -> impl Iterator<Item = &str> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

fn truthy(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::String(s) => !s.is_empty(),
        Value::Number(n) => n.as_f64().is_some_and(|n| n != 0.0),
        Value::Null => false,
        _ => true,
    }
}

/// The gate card's state from `ssh-status` and the hosts: `None` before
/// `ssh-status` answered. Hosts in your own lines that name another agent
/// don't make it `Move`: Safe never edits them and answers for them anyway.
pub fn gate_of(st: &Value, hosts: &Value) -> Option<Gate> {
    if !st.is_object() {
        return None;
    }
    let empty = Gate {
        kind: GateKind::Off,
        problem: String::new(),
        on: false,
        hosts: Vec::new(),
        own_lines: Vec::new(),
        missing: 0,
        files: 0,
        agent: String::new(),
    };
    if !truthy(&st["enabled"]) {
        return Some(empty);
    }
    let g = &st["gate"];
    if truthy(&g["problem"]) {
        return Some(Gate {
            kind: GateKind::Problem,
            problem: s(g, "problem").to_string(),
            ..empty
        });
    }
    // a daemon before the gate: only whether ssh reaches the agent
    if !g.is_object() {
        let others: Vec<&str> = strs(&st["ssh_config_agents"])
            .filter(|a| !a.ends_with("ewe-safe-ssh.sock"))
            .collect();
        let ok = truthy(&st["points_here"]) && others.is_empty();
        return Some(Gate {
            kind: if ok { GateKind::Good } else { GateKind::Move },
            on: ok,
            agent: agent_name(others.first().copied()),
            ..empty
        });
    }
    let yours: Vec<&str> = hosts
        .as_array()
        .into_iter()
        .flatten()
        .filter(|h| s(h, "source") == "yours")
        .map(|h| s(h, "alias"))
        .collect();
    let overridden: Vec<&Value> = g["overridden"].as_array().into_iter().flatten().collect();
    let ewe: Vec<&Value> = overridden
        .iter()
        .copied()
        .filter(|o| !yours.contains(&s(o, "host")))
        .collect();
    let own_lines: Vec<String> = overridden
        .iter()
        .filter(|o| yours.contains(&s(o, "host")))
        .map(|o| s(o, "host").to_string())
        .collect();
    let others: Vec<&Value> = g["other_agents"].as_array().into_iter().flatten().collect();
    let missing: u64 = others
        .iter()
        .map(|a| a["missing_from_safe"].as_u64().unwrap_or(0))
        .sum();
    let files = g["key_files"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|f| !truthy(&f["in_safe"]))
        .count();
    let agent = others
        .iter()
        .find(|a| a["missing_from_safe"].as_u64().unwrap_or(0) > 0)
        .map(|a| s(a, "name").to_string())
        .or_else(|| ewe.first().map(|o| agent_name(Some(s(o, "agent")))))
        .or_else(|| others.first().map(|a| s(a, "name").to_string()))
        .unwrap_or_else(|| "another agent".into());
    let on = truthy(&g["on"]);
    let good = on && ewe.is_empty() && missing == 0 && files == 0;
    Some(Gate {
        kind: if good { GateKind::Good } else { GateKind::Move },
        problem: String::new(),
        on,
        hosts: ewe.iter().map(|o| s(o, "host").to_string()).collect(),
        own_lines,
        missing,
        files,
        agent,
    })
}

/// The approval row's sentence (the page's "Ask before a key is used").
pub fn confirm_row(confirm: &str) -> &'static str {
    match confirm {
        "never" => "Any app can use your keys without a question while ewe Safe is open.",
        "once" => "ewe Safe asks one time after you turn on this computer.",
        _ => "ewe Safe asks you, and names the app.",
    }
}

/// The approval choice's caption under the off card's segmented control.
pub fn confirm_caption(choice: &str) -> &'static str {
    match choice {
        "once" => {
            "ewe Safe asks one time after you turn on this computer. If you typed your password, it doesn’t ask at all. From an SSH session it never asks on this screen."
        }
        "first-use" => "ewe Safe asks the first time each app uses a key, and names the app.",
        "every-time" => "ewe Safe asks every time a key is used.",
        _ => "ewe Safe never asks. Any app can use your keys while ewe Safe is open.",
    }
}

/// A host check's line (Ssh.svelte `resultOf`): a tone, a glyph, the words.
pub fn result_of(r: &Value) -> (Tone, &'static str, String) {
    let msg = |d: &str| {
        r.get("message")
            .and_then(Value::as_str)
            .map(String::from)
            .unwrap_or_else(|| d.to_string())
    };
    if r.get("ok").and_then(Value::as_bool) != Some(true) {
        return (Tone::Warning, "circle-alert", msg("The check didn’t run."));
    }
    if s(r, "host_key") == "changed" {
        return (Tone::Danger, "shield-alert", msg(""));
    }
    if truthy(&r["connected"]) {
        (Tone::Success, "circle-check", msg(""))
    } else {
        (Tone::Warning, "circle-alert", msg(""))
    }
}

use ewe::prelude::Tone;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn hosts() -> Value {
        json!([
            {"alias": "work", "source": "ewe"},
            {"alias": "nas", "source": "yours"},
        ])
    }

    #[test]
    fn the_gate_reads_as_ssh_js() {
        assert_eq!(gate_of(&Value::Null, &hosts()), None);
        let off = gate_of(&json!({"enabled": false}), &hosts()).unwrap();
        assert_eq!(off.kind, GateKind::Off);
        let problem = gate_of(
            &json!({"enabled": true, "gate": {"problem": "a link"}}),
            &hosts(),
        )
        .unwrap();
        assert_eq!(
            (problem.kind, problem.problem.as_str()),
            (GateKind::Problem, "a link")
        );
        // a daemon before the gate
        let old = gate_of(
            &json!({"enabled": true, "points_here": true, "ssh_config_agents": ["/home/sam/.1password/agent.sock"]}),
            &hosts(),
        )
        .unwrap();
        assert_eq!((old.kind, old.agent.as_str()), (GateKind::Move, "1Password"));
        let move_ = gate_of(
            &json!({"enabled": true, "gate": {
                "on": true,
                "overridden": [{"host": "work", "agent": "~/.1password/agent.sock"}, {"host": "nas", "agent": "~/.1password/agent.sock"}],
                "key_files": [{"path": "/home/sam/.ssh/id_ed25519", "in_safe": false}],
                "other_agents": [{"name": "1Password", "missing_from_safe": 1}],
            }}),
            &hosts(),
        )
        .unwrap();
        assert_eq!(move_.kind, GateKind::Move);
        assert_eq!(move_.hosts, ["work"]);
        assert_eq!(move_.own_lines, ["nas"]);
        assert_eq!((move_.missing, move_.files), (1, 1));
        assert_eq!(move_.agent, "1Password");
        let good = gate_of(
            &json!({"enabled": true, "gate": {
                "on": true,
                "overridden": [{"host": "nas", "agent": "~/.1password/agent.sock"}],
                "key_files": [{"path": "/home/sam/.ssh/id_ed25519", "in_safe": true}],
                "other_agents": [],
            }}),
            &hosts(),
        )
        .unwrap();
        assert_eq!((good.kind, good.own_lines.len()), (GateKind::Good, 1));
    }

    #[test]
    fn small_words() {
        assert_eq!(agent_name(None), "another agent");
        assert_eq!(agent_name(Some("~/.1password/agent.sock")), "1Password");
        assert_eq!(agent_name(Some("/run/user/1000/gcr/ssh")), "ssh");
        assert!(bad_alias("my server") && bad_alias("a*") && bad_alias("-o") && bad_alias("x!"));
        assert!(!bad_alias("github-2") && !bad_alias("20.61.14.9"));
        assert_eq!(tilde("/home/sam/.ssh/id_rsa_work"), "~/.ssh/id_rsa_work");
        assert_eq!(tilde("/etc/ssh/key"), "/etc/ssh/key");
        assert_eq!(base("/home/sam/.ssh/id_ed25519"), "id_ed25519");
        assert_eq!(group_icon("git"), "git-branch");
        assert_eq!(group_label("cloud"), "Cloud");
        let (tone, glyph, words) = result_of(&json!({"ok": true, "connected": true, "message": "Connected to GitHub as sam."}));
        assert_eq!((tone, glyph, words.as_str()), (Tone::Success, "circle-check", "Connected to GitHub as sam."));
        let (tone, ..) = result_of(&json!({"ok": true, "host_key": "changed", "message": "x"}));
        assert_eq!(tone, Tone::Danger);
        let (tone, _, words) = result_of(&json!({"ok": false}));
        assert_eq!((tone, words.as_str()), (Tone::Warning, "The check didn’t run."));
    }
}
