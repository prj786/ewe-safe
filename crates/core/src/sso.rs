//! "Sign in with Google": a login whose way in is another account.
//!
//! Safe keeps the provider's name in one plain custom field, `Sign in with`
//! ("Google"); the account is the login's own `UserName`. It is no secret, so a
//! list shows it, and any other KeePass app shows it as a field. The browser
//! offers it on the site's sign-in page and presses the site's own button;
//! nothing here signs in anywhere.
//!
//! 1Password calls the same thing "sign in with". Its export formats don't
//! document the field, so [`read`] takes a name, an id, a web address or a
//! small JSON object, and an entry imported before Safe knew the field (a
//! custom field ending in "sign in with") counts too.

use keepass::db::{Entry, Value};

/// The custom field.
pub const FIELD: &str = "Sign in with";

/// The providers with a name of their own: (id, name, hosts).
const PROVIDERS: &[(&str, &str, &[&str])] = &[
    ("google", "Google", &["google.com"]),
    ("apple", "Apple", &["apple.com"]),
    (
        "microsoft",
        "Microsoft",
        &["microsoft.com", "microsoftonline.com", "live.com"],
    ),
    ("github", "GitHub", &["github.com"]),
    ("gitlab", "GitLab", &["gitlab.com"]),
    ("facebook", "Facebook", &["facebook.com"]),
    ("x", "X", &["x.com", "twitter.com"]),
    ("linkedin", "LinkedIn", &["linkedin.com"]),
    ("amazon", "Amazon", &["amazon.com"]),
    ("discord", "Discord", &["discord.com"]),
    ("slack", "Slack", &["slack.com"]),
    ("yahoo", "Yahoo", &["yahoo.com"]),
    ("paypal", "PayPal", &["paypal.com"]),
    ("twitch", "Twitch", &["twitch.tv"]),
    (
        "steam",
        "Steam",
        &["steampowered.com", "steamcommunity.com"],
    ),
    ("spotify", "Spotify", &["spotify.com"]),
    ("dropbox", "Dropbox", &["dropbox.com"]),
    ("atlassian", "Atlassian", &["atlassian.com"]),
    ("bitbucket", "Bitbucket", &["bitbucket.org"]),
    ("okta", "Okta", &["okta.com"]),
];

/// The longest name kept.
const LONGEST: usize = 48;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Provider {
    /// Lower case letters, digits and hyphens: "google".
    pub id: String,
    /// What a person reads: "Google".
    pub name: String,
}

/// The ids and names Safe knows, for an editor's list.
pub fn known() -> impl Iterator<Item = (&'static str, &'static str)> {
    PROVIDERS.iter().map(|(id, name, _)| (*id, *name))
}

fn known_by(word: &str) -> Option<Provider> {
    let word = if word == "twitter" { "x" } else { word };
    PROVIDERS
        .iter()
        .find(|(id, name, _)| *id == word || name.eq_ignore_ascii_case(word))
        .map(|(id, name, _)| Provider {
            id: id.to_string(),
            name: name.to_string(),
        })
}

fn known_host(host: &str) -> Option<Provider> {
    PROVIDERS
        .iter()
        .find(|(_, _, hosts)| {
            hosts
                .iter()
                .any(|h| host == *h || host.ends_with(&format!(".{h}")))
        })
        .and_then(|(id, _, _)| known_by(id))
}

/// The provider a text names: "Google", "google", "Sign in with Google",
/// "accounts.google.com", `{"provider": "google"}`. A name Safe doesn't know is
/// kept as it is. None for no name at all.
pub fn read(text: &str) -> Option<Provider> {
    let text = text.trim();
    if text.starts_with('{') {
        return read_json(&serde_json::from_str(text).ok()?);
    }
    let mut name = text;
    for lead in ["sign in with ", "log in with ", "continue with "] {
        if name.is_char_boundary(lead.len())
            && name.len() > lead.len()
            && name[..lead.len()].eq_ignore_ascii_case(lead)
        {
            name = name[lead.len()..].trim();
        }
    }
    if name.is_empty()
        || name.chars().count() > LONGEST
        || name.chars().any(|c| c.is_control())
        || !name.chars().any(char::is_alphanumeric)
    {
        // an address can be longer than a name
        return name
            .contains("://")
            .then(|| known_host(&crate::search::host(name)))
            .flatten();
    }
    if let Some(p) = known_by(&name.to_lowercase()) {
        return Some(p);
    }
    if name.contains('.')
        && !name.contains(' ')
        && let Some(p) = known_host(&crate::search::host(name))
    {
        return Some(p);
    }
    let id: Vec<String> = name
        .to_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_string)
        .collect();
    Some(Provider {
        id: if id.is_empty() {
            "other".to_string()
        } else {
            id.join("-")
        },
        name: name.to_string(),
    })
}

/// [`read`] for an export's value: a text, or an object that names the
/// provider under one of the usual words.
pub fn read_json(value: &serde_json::Value) -> Option<Provider> {
    match value {
        serde_json::Value::String(s) => read(s),
        serde_json::Value::Object(o) => ["provider", "providerId", "name", "title", "id", "type"]
            .iter()
            .filter_map(|k| o.get(*k).and_then(serde_json::Value::as_str))
            .find_map(read),
        _ => None,
    }
}

/// Whether a field's name means this: "Sign in with", or an imported
/// "Section: sign in with".
pub fn is_label(name: &str) -> bool {
    let last = name.rsplit(": ").next().unwrap_or(name);
    last.trim().eq_ignore_ascii_case(FIELD)
}

fn plain(value: &Value<String>) -> Option<&str> {
    (!value.is_protected()).then(|| value.get().as_str())
}

/// The provider an entry signs in with. A protected field is somebody's
/// secret, whatever its name: never read.
pub fn of(entry: &Entry) -> Option<Provider> {
    if let Some(p) = entry.fields.get(FIELD).and_then(plain).and_then(read) {
        return Some(p);
    }
    let mut named: Vec<(&String, &str)> = entry
        .fields
        .iter()
        .filter(|(k, _)| is_label(k))
        .filter_map(|(k, v)| plain(v).map(|v| (k, v)))
        .collect();
    named.sort();
    named.into_iter().find_map(|(_, v)| read(v))
}

/// Write the provider's name, or take the field out ("" for none). An entry
/// that already says so is left as it is.
pub fn apply(entry: &mut Entry, name: &str) {
    let wanted = read(name);
    if of(entry) == wanted {
        return;
    }
    entry.fields.retain(|k, v| !is_label(k) || v.is_protected());
    if let Some(p) = wanted
        && !entry.fields.contains_key(FIELD)
    {
        entry.set_unprotected(FIELD, p.name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keepass::Database;

    fn with_entry<R>(f: impl FnOnce(&mut Entry) -> R) -> R {
        let mut db = Database::new();
        let id = db.root_mut().add_entry().id();
        let mut e = db.entry_mut(id).expect("entry");
        f(&mut e)
    }

    fn id(text: &str) -> Option<String> {
        read(text).map(|p| p.id)
    }

    #[test]
    fn a_provider_is_known_by_name_address_or_object() {
        for t in [
            "Google",
            " google ",
            "Sign in with Google",
            "https://accounts.google.com/o/oauth2/v2/auth?client_id=1",
            "accounts.google.com",
            r#"{"provider": "google", "itemId": "x"}"#,
        ] {
            assert_eq!(read(t).map(|p| p.name).as_deref(), Some("Google"), "{t}");
        }
        assert_eq!(id("Twitter").as_deref(), Some("x"));
        assert_eq!(
            id("login.microsoftonline.com").as_deref(),
            Some("microsoft")
        );
        // a look-alike host is not the provider
        assert_eq!(
            id("google.com.evil.example").as_deref(),
            Some("google-com-evil-example")
        );
        assert_eq!(id("notgoogle.com").as_deref(), Some("notgoogle-com"));
    }

    #[test]
    fn an_unknown_name_is_kept_and_nonsense_is_not() {
        let p = read("Contoso SSO").expect("kept");
        assert_eq!(
            (p.id.as_str(), p.name.as_str()),
            ("contoso-sso", "Contoso SSO")
        );
        assert_eq!(id("Яндекс").as_deref(), Some("other"));
        for t in ["", "   ", "{}", "{not json", "a\nb", "--", &"x".repeat(60)] {
            assert_eq!(read(t), None, "{t:?}");
        }
    }

    #[test]
    fn the_field_is_plain_and_an_older_import_counts() {
        with_entry(|e| {
            e.set_unprotected("Web: sign in with", "google");
            assert_eq!(of(e).map(|p| p.id).as_deref(), Some("google"));
            // the same provider again writes nothing
            apply(e, "Google");
            assert!(e.get(FIELD).is_none());
            // another one replaces the old field
            apply(e, "GitHub");
            assert_eq!(e.get(FIELD), Some("GitHub"));
            assert!(e.get("Web: sign in with").is_none());
            assert!(!e.fields[FIELD].is_protected());
            apply(e, "");
            assert!(e.get(FIELD).is_none());
        });
    }

    #[test]
    fn a_protected_field_is_never_read_or_lost() {
        with_entry(|e| {
            e.set_protected(FIELD, "my secret");
            assert_eq!(of(e), None);
            apply(e, "Google");
            apply(e, "");
            assert_eq!(e.get(FIELD), Some("my secret"));
        });
    }
}
