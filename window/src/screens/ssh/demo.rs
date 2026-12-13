//! The dev mock's SSH answers (devmock.js: the gate, the hosts, the
//! catalogue, the checks, the takeover, connect, signing) and the scenes'
//! switches (mock-shots.sh's `gate=`, `hosts=`, `test=`, `remote=`,
//! `signing=`, `email=`, `empty=`, `connect=`, `takeover=`). Fake data only:
//! Sam's keys, `example.*` hosts, and the mock's host named after a real
//! machine shows as `home-pc` (as the reference shots do).

use serde_json::{Value, json};

use crate::demo::{Demo, MOCK_SSH};

/// A scene's switches, kept in the demo as `extra["ssh:flags"]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flags {
    /// off | old | 1password | good | problem
    pub gate: String,
    pub hosts: bool,
    /// ok | fail | changed
    pub test: String,
    /// 1 | 0 | offline | empty
    pub remote: String,
    pub signing: bool,
    /// git knows the user's email
    pub email: bool,
    /// `ssh_confirm` (ssh-confirm-never wraps the status)
    pub confirm: String,
}

impl Default for Flags {
    fn default() -> Self {
        Flags {
            gate: "off".into(),
            hosts: true,
            test: "ok".into(),
            remote: "1".into(),
            signing: false,
            email: true,
            confirm: "once".into(),
        }
    }
}

impl Flags {
    fn json(&self) -> Value {
        json!({
            "gate": self.gate, "hosts": self.hosts, "test": self.test, "remote": self.remote,
            "signing": self.signing, "email": self.email, "confirm": self.confirm,
        })
    }

    pub fn of(d: &Demo) -> Flags {
        let Some(v) = d.extra.get("ssh:flags") else {
            return Flags::default();
        };
        let s = |k: &str, def: &str| v.get(k).and_then(Value::as_str).unwrap_or(def).to_string();
        let b = |k: &str, def: bool| v.get(k).and_then(Value::as_bool).unwrap_or(def);
        Flags {
            gate: s("gate", "off"),
            hosts: b("hosts", true),
            test: s("test", "ok"),
            remote: s("remote", "1"),
            signing: b("signing", false),
            email: b("email", true),
            confirm: s("confirm", "once"),
        }
    }
}

/// The two key files in `~/.ssh` (one with the passphrase "mock").
const FILES: [(&str, &str, &str, &str); 2] = [
    ("/home/sam/.ssh/id_ed25519", "SHA256:file1Hk2QpX9mVt7cR4bN", "sam@laptop", ""),
    ("/home/sam/.ssh/id_rsa_work", "SHA256:file2Lm8WqT3zYc6dK1eP", "", "mock"),
];
const OP_SOCK: &str = "~/.1password/agent.sock";
const NEVER: &str = "ssh_confirm is never: any program running as you can use your SSH keys while Safe is unlocked, without a question.";
const COPIED: &str = "Safe copied your public key.";
const BACK: &str = "Come back and press Check.";
const LATER: &str = "Then add the address here and press Check.";

/// The item ids of the key files once in the safe (gate=good).
pub const FILE_KEYS: [&str; 2] = [
    "0b6d2a1c-5558-4c3d-8e9f-0a1b2c3d4e01",
    "0b6d2a1c-5559-4c3d-8e9f-0a1b2c3d4e01",
];

/// The catalogue (GATE.md S24): the daemon's steps win, these are samples.
pub fn services() -> Value {
    let svc = |id: &str, name: &str, group: &str, host: Value, user: Value, kt: &str, page: Value, needs: Value, signing: bool, step: &str, last: &str| {
        json!({"service": id, "name": name, "group": group, "host": host, "user": user, "key_type": kt,
               "page": page, "needs": needs, "signing": signing, "steps": [COPIED, step, last]})
    };
    json!([
        svc("github", "GitHub", "git", json!("github.com"), json!("git"), "ed25519", json!("https://github.com/settings/ssh/new"), json!([]), true, "On the GitHub page, paste it into Key, give it a name and press Add SSH key.", BACK),
        svc("gitlab", "GitLab", "git", json!("gitlab.com"), json!("git"), "ed25519", json!("https://gitlab.com/-/user_settings/ssh_keys"), json!([]), true, "On the GitLab page, press Add new key. Paste it into Key and press Add key.", BACK),
        svc("azure-devops", "Azure DevOps", "git", json!("ssh.dev.azure.com"), json!("git"), "rsa", json!("https://dev.azure.com/"), json!(["org"]), false, "In Azure DevOps, open User settings (top right) → SSH public keys → New Key. Paste it into Public Key Data, give it a name and press Add.", BACK),
        svc("bitbucket", "Bitbucket", "git", json!("bitbucket.org"), json!("git"), "ed25519", json!("https://bitbucket.org/account/settings/ssh-keys/"), json!([]), false, "On the Bitbucket page, press Add key. Paste it into Key and press Add key.", BACK),
        svc("codeberg", "Codeberg", "git", json!("codeberg.org"), json!("git"), "ed25519", json!("https://codeberg.org/user/settings/keys"), json!([]), false, "On the Codeberg page, press Add key. Paste it into Content, give it a name and press Add key.", BACK),
        svc("gitea", "Gitea or Forgejo", "git", Value::Null, json!("git"), "ed25519", Value::Null, json!(["host"]), false, "On your server's page, press Add key. Paste it into Content, give it a name and press Add key.", BACK),
        svc("azure-vm", "Azure virtual machine", "cloud", Value::Null, json!("azureuser"), "ed25519", json!("https://portal.azure.com/#browse/Microsoft.Compute%2FVirtualMachines"), json!([]), false, "Paste it as the SSH public key when you create the VM. For a VM you have: Help → Reset password → Reset SSH public key.", LATER),
        svc("aws", "AWS EC2", "cloud", Value::Null, json!("ec2-user"), "ed25519", json!("https://console.aws.amazon.com/ec2/home#ImportKeyPair:"), json!([]), false, "On the AWS page, give the key a name, paste it and press Import key pair. Pick it when you start an instance.", LATER),
        svc("gcloud", "Google Cloud VM", "cloud", Value::Null, json!("your name"), "ed25519", json!("https://console.cloud.google.com/compute/metadata?tab=sshkeys"), json!([]), false, "On the Google Cloud page, press Edit, then Add item. Paste it and press Save.", LATER),
        svc("digitalocean", "DigitalOcean", "cloud", Value::Null, json!("root"), "ed25519", json!("https://cloud.digitalocean.com/account/security"), json!([]), false, "On the DigitalOcean page, press Add SSH Key. Paste it, give it a name and press Add SSH Key.", LATER),
        svc("hetzner", "Hetzner Cloud", "cloud", Value::Null, json!("root"), "ed25519", json!("https://console.hetzner.cloud/"), json!([]), false, "Open your project → Security → SSH keys → Add SSH key. Paste it and press Add SSH key.", LATER),
        json!({"service": "server", "name": "A server you can log in to", "group": "server", "host": null, "user": null,
               "key_type": "ed25519", "page": null, "needs": ["host", "user"], "signing": false,
               "steps": ["Safe opens a terminal that puts your key on the server.", "Type your password for the server there, once.", BACK]}),
    ])
}

fn find<'a>(items: &'a [Value], id: &str) -> Option<&'a Value> {
    items.iter().find(|i| i["id"] == id && i["kind"] == "ssh-key")
}

fn key_ref(k: Option<&Value>) -> Value {
    match k {
        Some(k) => json!({"item_id": k["id"], "title": k["title"], "fingerprint": k["ssh"]["fingerprint"]}),
        None => Value::Null,
    }
}

/// Every host ssh knows (`_agent`: the host's own IdentityAgent).
fn hosts(f: &Flags, items: &[Value]) -> Vec<Value> {
    if !f.hosts {
        return Vec::new();
    }
    let good = f.gate == "good";
    let op = if good { Value::Null } else { json!(OP_SOCK) };
    let gh = find(items, MOCK_SSH);
    let work = find(items, "0b6d2a1c-5556-4c3d-8e9f-0a1b2c3d4e01");
    let laptop = items
        .iter()
        .find(|i| i["kind"] == "ssh-key" && i["title"] == "sam@laptop");
    let host = |alias: &str, o: Value| {
        let mut h = json!({"alias": alias, "host_name": null, "user": null, "port": null, "source": "ewe",
                           "key": null, "file": null, "service": null, "_agent": null});
        if let (Value::Object(m), Value::Object(o)) = (&mut h, o) {
            m.extend(o);
        }
        h
    };
    vec![
        host("github.com", json!({"user": "git", "key": key_ref(gh), "file": gh.map(|k| k["ssh"]["file"].clone()), "service": "github"})),
        host("work", json!({"host_name": "work.example.com", "user": "sam", "_agent": op})),
        host("work-proxy", json!({"host_name": "proxy.example.com", "user": "sam", "port": 2222, "_agent": op})),
        host("dev-vm", json!({"host_name": "20.61.14.2", "user": "azureuser", "key": key_ref(work), "file": work.map(|k| k["ssh"]["file"].clone())})),
        host("home-pc", json!({"host_name": "home-pc.lan", "user": "sam", "source": "yours", "file": "~/.ssh/id_ed25519", "key": key_ref(laptop)})),
        host("nas", json!({"host_name": "nas.lan", "user": "admin", "source": "yours", "_agent": OP_SOCK})),
    ]
}

fn hosts_reply(f: &Flags, items: &[Value], on: bool) -> Value {
    Value::Array(
        hosts(f, items)
            .into_iter()
            .map(|mut h| {
                let agent = h["_agent"].clone();
                if let Value::Object(m) = &mut h {
                    m.remove("_agent");
                    m.insert("agent".into(), if on { json!("safe") } else { agent });
                }
                h
            })
            .collect(),
    )
}

fn gate_reply(f: &Flags, items: &[Value], on: bool) -> Value {
    let good = f.gate == "good";
    let hs = hosts(f, items);
    let mut g = json!({
        "on": on,
        "include": on,
        "config_file": "/home/sam/.ssh/ewe-safe/config",
        "overridden": hs.iter().filter(|h| !h["_agent"].is_null()).map(|h| json!({"host": h["alias"], "agent": h["_agent"]})).collect::<Vec<_>>(),
        "key_files": FILES.iter().map(|(p, fp, _, _)| json!({"path": p, "fingerprint": fp, "in_safe": good})).collect::<Vec<_>>(),
        "other_agents": if good { json!([]) } else { json!([{"socket": "/home/sam/.1password/agent.sock", "name": "1Password", "keys": 4, "missing_from_safe": 1}]) },
    });
    if f.gate == "problem" {
        g["problem"] = json!(
            "~/.ssh/ewe-safe is a link to another folder. Safe doesn't write through links: make it a plain folder (or remove it) and turn the agent on again."
        );
    }
    g
}

fn missing(f: &Flags) -> Value {
    if f.gate == "good" {
        json!([])
    } else {
        json!([{"agent": "1Password", "comment": "Staging deploy key", "fingerprint": "SHA256:op9Qm2Lx7RkVt3eN1bW8uYc5", "key_type": "ed25519"}])
    }
}

fn fail(error: &str, message: &str) -> Value {
    json!({"ok": false, "error": error, "message": message})
}

fn sync() -> Value {
    json!({"state": "in-sync", "pending": false})
}

/// An SSH key item as the mock makes one (n: the mock's key number).
pub fn key_item(id: &str, title: &str, ty: &str, n: usize) -> Value {
    json!({
        "id": id, "kind": "ssh-key", "title": title, "username": "", "urls": [], "apps": [],
        "tags": [], "folder": "", "has_password": false, "has_otp": false,
        "modified": "2026-12-13T06:30:00Z", "passkey": null, "card": null, "address": null,
        "_notes": "",
        "ssh": {
            "public_key": format!("{} AAAAC3NzaC1lZDI1NTE5AAAAIMock{n}KeyForTheWindowOnlyXXXXXXXXXXXXXXXX {title}",
                if ty == "rsa" { "ssh-rsa" } else { "ssh-ed25519" }),
            "fingerprint": format!("SHA256:mock{n}Kp3zQ9xVt1bW7uYc2nRj8eLh5aGfD0sT4oM6iN"),
            "key_type": ty, "agent": true,
            "file": format!("~/.ssh/ewe-safe/key-mock{n}Kp3zQ9xVt1b.pub"),
            "last_used": null,
        },
    })
}

/// The dev mock's answer to an `ssh-*` verb (devmock.js).
pub fn answer(d: &Demo, verb: &str, a: &Value) -> Option<Value> {
    if !verb.starts_with("ssh-") {
        return None;
    }
    let f = Flags::of(d);
    let mut st = d.state.lock().expect("the demo's state");
    if st.sw.daemon_down {
        return Some(json!({"ok": false, "error": "daemon-unavailable", "message": "Safe's service isn't running (mock).", "hint": "systemctl --user start ewe-safe.socket"}));
    }
    const NEEDS_UNLOCK: &[&str] = &[
        "ssh-new", "ssh-add", "ssh-adopt", "ssh-takeover", "ssh-connect", "ssh-test", "ssh-sign",
    ];
    if NEEDS_UNLOCK.contains(&verb) && st.sw.locked {
        return Some(fail("locked", "Safe is locked."));
    }
    let s = |k: &str| a.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    // the agent: on when the scene says so, or once turned on here
    let enabled = st.sw.agent;
    let on = enabled && f.gate != "old" && f.gate != "problem";
    let confirm = st
        .settings
        .get("ssh_confirm")
        .and_then(Value::as_str)
        .unwrap_or(&f.confirm)
        .to_string();
    let n_keys = st.items.iter().filter(|i| i["kind"] == "ssh-key").count();
    let v = match verb {
        "ssh-status" => {
            let hs = hosts(&f, &st.items);
            let mut agents: Vec<String> = Vec::new();
            for h in &hs {
                if let Some(x) = h["_agent"].as_str()
                    && !agents.iter().any(|a| a == x)
                {
                    agents.push(x.to_string());
                }
            }
            let signing = if f.signing { find(&st.items, MOCK_SSH) } else { None };
            let mut v = json!({
                "ok": true, "enabled": enabled, "confirm": confirm,
                "socket": "/run/user/1000/ewe-safe-ssh.sock", "listening": true, "keys": n_keys,
                "locked": st.sw.locked,
                "ssh_auth_sock": if enabled { json!("/run/user/1000/ewe-safe-ssh.sock") } else { Value::Null },
                "points_here": on,
                "env_file": if enabled { json!("/home/sam/.config/environment.d/90-ewe-safe-ssh.conf") } else { Value::Null },
                "identity_agent": "IdentityAgent /run/user/1000/ewe-safe-ssh.sock",
                "ssh_config_agents": agents,
                "gate": gate_reply(&f, &st.items, on),
                "signing": key_ref(signing),
            });
            if confirm == "never" {
                v["warning"] = json!(NEVER);
            }
            v
        }
        "ssh-hosts" => json!({"ok": true, "hosts": hosts_reply(&f, &st.items, on)}),
        "ssh-services" => json!({"ok": true, "services": services()}),
        "ssh-enable" => {
            st.sw.agent = true;
            let c = s("confirm");
            if !c.is_empty() {
                st.settings["ssh_confirm"] = json!(c);
            }
            json!({"ok": true, "enabled": true, "recorded": true, "socket": "/run/user/1000/ewe-safe-ssh.sock",
                   "env_file": "/home/sam/.config/environment.d/90-ewe-safe-ssh.conf",
                   "identity_agent": "IdentityAgent /run/user/1000/ewe-safe-ssh.sock"})
        }
        "ssh-disable" => {
            st.sw.agent = false;
            json!({"ok": true, "enabled": false, "recorded": true, "env_file_removed": true})
        }
        "ssh-new" => {
            let title = s("title");
            if title.is_empty() {
                return Some(fail("bad-request", "ssh new needs --title"));
            }
            let n = st.items.len();
            let ty = match s("type").as_str() {
                "" => "ed25519".to_string(),
                t => t.to_string(),
            };
            let id = format!("0b6d2a1c-{n:04}-4c3d-8e9f-0a1b2c3d4e0f");
            let k = key_item(&id, &title, &ty, n);
            let ssh = k["ssh"].clone();
            st.items.push(k);
            json!({"ok": true, "item_id": id, "ssh": ssh, "sync": sync()})
        }
        "ssh-add" => {
            let name = s("file_name");
            if name.is_empty() {
                return Some(fail("bad-request", "ssh add needs the private key's file"));
            }
            let title = match s("title") {
                t if t.is_empty() => name,
                t => t,
            };
            let n = st.items.len();
            let id = format!("0b6d2a1c-{n:04}-4c3d-8e9f-0a1b2c3d4e0a");
            let k = key_item(&id, &title, "ed25519", n);
            let ssh = k["ssh"].clone();
            st.items.push(k);
            json!({"ok": true, "item_id": id, "ssh": ssh, "sync": sync()})
        }
        "ssh-adopt" => {
            let dry = a.get("dry_run").and_then(Value::as_bool) == Some(true);
            let mut v = json!({"ok": true, "adopted": [], "skipped": []});
            if dry {
                v["dry_run"] = json!(true);
            } else {
                v["sync"] = sync();
            }
            v
        }
        "ssh-takeover" => {
            let dry = a.get("dry_run").and_then(Value::as_bool) == Some(true);
            let good = f.gate == "good";
            let mut imported = Vec::new();
            let mut already = Vec::new();
            let mut needs = Vec::new();
            let mut skipped = Vec::new();
            for (n, (path, _, comment, pass)) in FILES.iter().enumerate() {
                let title = if comment.is_empty() {
                    path.rsplit('/').next().unwrap_or(path).to_string()
                } else {
                    comment.to_string()
                };
                if good {
                    already.push(json!({"item_id": FILE_KEYS[n], "title": title, "file": path}));
                    continue;
                }
                if !pass.is_empty() {
                    match a["passphrases"].get(*path).and_then(Value::as_str) {
                        None | Some("") => {
                            needs.push(json!(path));
                            continue;
                        }
                        Some(p) if p != *pass => {
                            skipped.push(json!({"file": path, "reason": "That passphrase is wrong."}));
                            continue;
                        }
                        _ => {}
                    }
                }
                imported.push(json!({"item_id": if dry { Value::Null } else { json!(FILE_KEYS[n]) }, "title": title, "file": path}));
            }
            let hs = hosts(&f, &st.items);
            let fixed: Vec<Value> = hs
                .iter()
                .filter(|h| h["source"] == "ewe" && !h["_agent"].is_null())
                .map(|h| h["alias"].clone())
                .collect();
            let overridden: Vec<Value> = hs
                .iter()
                .filter(|h| h["source"] == "yours" && !h["_agent"].is_null())
                .map(|h| json!({"host": h["alias"], "agent": h["_agent"]}))
                .collect();
            let files_left: Vec<Value> = imported.iter().chain(&already).map(|x| x["file"].clone()).collect();
            let miss = missing(&f);
            let hint = if miss.as_array().is_some_and(|m| !m.is_empty()) {
                "Import them from 1Password first: Safe → Import (or `ewe-safe import op`), then `ewe-safe ssh adopt`."
            } else {
                "Safe signs for these keys now. Delete the files when you are ready."
            };
            let mut v = json!({
                "ok": true, "enabled": true, "imported": imported, "already": already,
                "needs_passphrase": needs, "skipped": skipped, "hosts_fixed": fixed,
                "overridden": overridden, "missing_from_safe": miss, "files_left": files_left,
                "hint": hint, "gate": gate_reply(&f, &st.items, on),
            });
            if dry {
                v["dry_run"] = json!(true);
            } else {
                st.sw.agent = true;
                v["sync"] = sync();
            }
            v
        }
        "ssh-connect" => {
            let services = services();
            let service = s("service");
            let Some(sv) = services
                .as_array()
                .and_then(|a| a.iter().find(|x| x["service"] == service.as_str()))
                .cloned()
            else {
                return Some(fail("bad-request", &format!("Safe doesn't know the service {service}.")));
            };
            let h = s("host");
            let user = s("user");
            if service == "server" && (h.is_empty() || user.is_empty()) {
                return Some(fail("bad-request", "A server needs its address and your user name on it."));
            }
            if service == "gitea" && h.is_empty() {
                return Some(fail("bad-request", "Gitea needs its address: --host."));
            }
            let key = s("key");
            let mut k = if key.is_empty() { None } else { find(&st.items, &key).cloned() };
            if !key.is_empty() && k.is_none() {
                return Some(fail("not-found", &format!("No SSH key {key}.")));
            }
            let target = if h.is_empty() {
                sv["host"].as_str().unwrap_or("").to_string()
            } else {
                h.clone()
            };
            let alias = match s("alias") {
                x if !x.is_empty() => x,
                _ => target.clone(),
            };
            let there = hosts(&f, &st.items)
                .into_iter()
                .find(|x| !alias.is_empty() && x["alias"] == alias.as_str());
            if let Some(t) = &there {
                if t["source"] == "yours" {
                    let mut v = fail("conflict", &format!("You set up {alias} yourself in ~/.ssh/config. Change it there, or use --alias."));
                    v["alias"] = json!(alias);
                    return Some(v);
                }
                let replace = a.get("replace").and_then(Value::as_bool) == Some(true);
                if !t["key"].is_null() && t["key"]["item_id"] != k.as_ref().map_or(Value::Null, |k| k["id"].clone()) && !replace {
                    let mut v = fail(
                        "conflict",
                        &format!(
                            "{alias} already uses the key {}. Use --replace, or --alias {service}-2 for a second account.",
                            t["key"]["title"].as_str().unwrap_or("")
                        ),
                    );
                    v["alias"] = json!(alias);
                    return Some(v);
                }
            }
            if k.is_none() {
                let title = match s("title") {
                    t if t.is_empty() => sv["name"].as_str().unwrap_or("").to_string(),
                    t => t,
                };
                let n = st.items.len();
                let ty = if sv["key_type"] == "rsa" { "rsa" } else { "ed25519" };
                let id = format!("0b6d2a1c-{n:04}-4c3d-8e9f-0a1b2c3d4e0c");
                let item = key_item(&id, &title, ty, n);
                st.items.push(item.clone());
                k = Some(item);
            }
            let k = k.unwrap_or_default();
            let org = s("org");
            let page = if service == "gitlab" && !h.is_empty() {
                json!(format!("https://{h}/-/user_settings/ssh_keys"))
            } else if service == "gitea" {
                json!(format!("https://{h}/user/settings/keys"))
            } else if service == "azure-devops" && !org.is_empty() {
                json!(format!("https://dev.azure.com/{org}/_usersSettings/keys"))
            } else {
                sv["page"].clone()
            };
            let hint = if sv["group"] != "git" || alias.is_empty() {
                Value::Null
            } else if service == "azure-devops" {
                json!(format!("git@{alias}:v3/{}/<project>/<repo>", if org.is_empty() { "<org>" } else { &org }))
            } else {
                json!(format!("git@{alias}:<owner>/<repo>.git"))
            };
            json!({"ok": true, "item_id": k["id"], "ssh": k["ssh"], "service": service,
                   "alias": if alias.is_empty() { Value::Null } else { json!(alias) }, "page": page,
                   "copied": true, "opened": a.get("no_open").and_then(Value::as_bool) != Some(true),
                   "steps": sv["steps"], "remote_hint": hint, "sync": sync()})
        }
        "ssh-test" => {
            let target = s("target");
            let hs = hosts(&f, &st.items);
            let known = hs.iter().find(|x| x["alias"] == target.as_str());
            let services = services();
            let svc_of = |id: &str| {
                services
                    .as_array()
                    .and_then(|a| a.iter().find(|x| x["service"] == id))
                    .cloned()
            };
            let id = known
                .and_then(|h| h["service"].as_str().map(String::from))
                .or_else(|| {
                    services.as_array().and_then(|a| {
                        a.iter()
                            .find(|x| {
                                x["host"].as_str().is_some_and(|hh| {
                                    hh == target || Some(hh) == known.and_then(|h| h["host_name"].as_str())
                                })
                            })
                            .and_then(|x| x["service"].as_str().map(String::from))
                    })
                })
                .or_else(|| svc_of(&target).map(|_| target.clone()));
            let name = id
                .as_deref()
                .and_then(svc_of)
                .and_then(|x| x["name"].as_str().map(String::from))
                .unwrap_or_else(|| target.clone());
            if f.test == "changed" {
                return Some(json!({"ok": true, "connected": false, "account": null, "host_key": "changed",
                    "message": "The server's key changed. Safe stopped. Check with the server's owner.",
                    "detail": "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\nHost key verification failed."}));
            }
            if target == "work-proxy" && f.test != "fail" {
                return Some(json!({"ok": true, "connected": false, "account": null, "host_key": "known",
                    "message": "Safe couldn't reach proxy.example.com. Check the address, and that you are online.",
                    "detail": "ssh: connect to host proxy.example.com port 2222: Connection timed out"}));
            }
            if f.test == "fail" {
                let hn = known
                    .and_then(|h| h["host_name"].as_str())
                    .unwrap_or(&target)
                    .to_string();
                return Some(json!({"ok": true, "connected": false, "account": null, "host_key": "known",
                    "message": format!("{name} doesn't know this key yet. Add it on the page, then check again."),
                    "detail": format!("git@{hn}: Permission denied (publickey).")}));
            }
            let git = ["github", "gitlab", "bitbucket", "codeberg", "gitea", "azure-devops"]
                .contains(&id.as_deref().unwrap_or(&target));
            json!({"ok": true, "connected": true, "account": if git { json!("sam") } else { Value::Null },
                   "host_key": if known.is_some() { "known" } else { "added" },
                   "message": if git { format!("Connected to {name} as sam.") } else { format!("Connected to {name}.") },
                   "detail": if git { "Hi sam! You've successfully authenticated, but GitHub does not provide shell access." } else { "" }})
        }
        "ssh-host-set" => {
            let alias = s("alias");
            if alias.is_empty() || crate::screens::ssh::words::bad_alias(&alias) {
                return Some(fail("bad-request", "A host name can't be empty or have a space, *, ? or !."));
            }
            if hosts(&f, &st.items)
                .iter()
                .any(|x| x["alias"] == alias.as_str() && x["source"] == "yours")
            {
                let mut v = fail("conflict", &format!("You set up {alias} yourself in ~/.ssh/config. Change it there."));
                v["alias"] = json!(alias);
                return Some(v);
            }
            let key = s("key");
            if !key.is_empty() && find(&st.items, &key).is_none() {
                return Some(fail("not-found", &format!("No SSH key {key}.")));
            }
            json!({"ok": true, "alias": alias, "sync": sync()})
        }
        "ssh-host-remove" => {
            let alias = s("alias");
            let hs = hosts(&f, &st.items);
            let Some(there) = hs.iter().find(|x| x["alias"] == alias.as_str()) else {
                return Some(fail("not-found", &format!("There is no host {alias}.")));
            };
            if there["source"] == "yours" {
                let mut v = fail("conflict", &format!("You set up {alias} yourself in ~/.ssh/config. Change it there."));
                v["alias"] = json!(alias);
                return Some(v);
            }
            json!({"ok": true, "alias": alias, "sync": sync()})
        }
        "ssh-sign" => {
            if a.get("off").and_then(Value::as_bool) == Some(true) {
                return Some(json!({"ok": true, "signing": null, "sync": sync()}));
            }
            let id = s("item_id");
            let Some(k) = find(&st.items, &id) else {
                return Some(fail("not-found", &format!("No SSH key {id}.")));
            };
            let email = s("email");
            if !f.email && email.is_empty() {
                return Some(fail("bad-request", "Tell Safe your Git email: --email"));
            }
            json!({"ok": true, "signing": key_ref(Some(k)), "email": if email.is_empty() { "sam@example.org".to_string() } else { email }, "sync": sync()})
        }
        _ => return None,
    };
    Some(v)
}

/// `ewe-remote status --offline` as the window passes it on.
pub fn remote(f: &Flags) -> Value {
    if f.remote == "0" {
        return json!({"ok": false, "code": "missing", "error": "missing", "message": "ewe-remote is not installed."});
    }
    let online = f.remote != "offline";
    let all = json!([
        {"id": "a1b2c3d4e5f60718", "name": "desk", "user": "sam", "online": online, "paired": true, "allowed": true, "sharing": true},
        {"id": "0f1e2d3c4b5a6978", "name": "travel laptop", "user": "sam", "online": false, "paired": true, "allowed": true, "sharing": true},
        {"id": "99aa88bb77cc66dd", "name": "living-room", "user": "sam", "online": online, "paired": false, "allowed": false, "sharing": true},
    ]);
    json!({"ok": true, "this": {"name": "laptop", "sharing": true},
           "computers": if f.remote == "empty" { json!([]) } else { all }})
}

/// Is this scene the SSH slice's (the page, its sheets, connect, a new key)?
pub fn ours(scene: &str) -> bool {
    scene.starts_with("ssh") || scene.starts_with("connect-")
}

/// A scene's switches (mock-shots.sh), and its data.
pub fn scene_flags(b: &str) -> Flags {
    let mut f = Flags::default();
    match b {
        "ssh-gate-old" | "ssh-takeover-old" => f.gate = "old".into(),
        "ssh-gate-1password" | "ssh-takeover" | "ssh-takeover-moving" | "ssh-takeover-done" => {
            f.gate = "1password".into()
        }
        // item-ssh-key-agent: `gate=good` (the key files are in the safe too)
        "ssh-gate-good" | "ssh-takeover-nothing" | "ssh-gate-menu" | "ssh-turn-off"
        | "item-ssh-key-agent" => f.gate = "good".into(),
        "ssh-gate-problem" => f.gate = "problem".into(),
        "ssh-confirm-never" => {
            f.gate = "good".into();
            f.confirm = "never".into();
        }
        "ssh-signing" => {
            f.gate = "good".into();
            f.signing = true;
        }
        "ssh-empty" => {
            f.hosts = false;
            f.remote = "empty".into();
        }
        "ssh-remote-offline" => f.remote = "offline".into(),
        "ssh-no-remote" => f.remote = "0".into(),
        "ssh-host-check-fail" | "connect-github-check-fail" => f.test = "fail".into(),
        "ssh-host-check-changed" => f.test = "changed".into(),
        "ssh-sign-email" | "ssh-sign-email-error" | "connect-github-sign-email" => f.email = false,
        _ => {}
    }
    f
}

/// The demo set up for one of the slice's scenes: unlocked (`$U`), the
/// switches, the key files in the safe once all is good, a call held.
pub fn scene_data(d: &mut Demo, b: &str) {
    // the page's scenes, and an SSH key's with the agent on (its query's
    // `gate=good`: the mock's gate, its key files in the safe)
    if !ours(b) && b != "item-ssh-key-agent" {
        return;
    }
    let f = scene_flags(b);
    {
        let mut st = d.state.lock().expect("the demo's state");
        st.sw.locked = false;
        st.sw.agent = f.gate != "off";
        if b == "ssh-empty" {
            st.items.clear();
            st.deleted.clear();
        }
        if f.gate == "good" {
            // the key files, already in the safe
            let mut a = key_item(FILE_KEYS[0], "sam@laptop", "ed25519", 4);
            a["ssh"]["last_used"] = json!({"at": "2026-12-10T06:30:00Z", "program": "ssh"});
            st.items.push(a);
            st.items.push(key_item(FILE_KEYS[1], "id_rsa_work", "rsa", 5));
        }
    }
    d.extra.insert("ssh:flags".into(), f.json());
    // your ewe computers: what `ewe-remote status --offline` says in this scene
    d.extra.insert("tool:remote_status".into(), remote(&f));
    let hang = |d: &mut Demo, v: &str| d.hung.push(v.into());
    match b {
        "ssh-loading" => {
            hang(d, "ssh-status");
            hang(d, "ssh-services");
        }
        "ssh-host-checking" => hang(d, "ssh-test"),
        "ssh-takeover-checking" => hang(d, "ssh-takeover"),
        "connect-busy" => hang(d, "ssh-connect"),
        "ssh-key-new-busy" => hang(d, "ssh-new"),
        "ssh-takeover-error" => {
            d.extra
                .insert("cmd:ssh-takeover".into(), fail("internal", "ewe-conf didn't answer."));
        }
        _ => {}
    }
}
