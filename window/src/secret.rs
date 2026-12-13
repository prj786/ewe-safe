//! A secret the window holds for a moment: a password typed into a field,
//! or a value the daemon revealed (`reveal`, a note's text from `show`).
//!
//! - It never prints: `Debug` says `Secret(…)` — not the value, not its
//!   length — and there is no `Display`, no `Serialize`. A message or a state
//!   that carries one can be logged whole and still says nothing.
//! - It is wiped when it goes: the bytes are zeroed on drop (`zeroize`), every
//!   clone too, and [`Secret::clear`] zeroes it in place.
//! - It leaves the window only by moving: [`Secret::into_value`] moves the
//!   string into a request's arguments without copying it, and
//!   `safe_client` wipes the arguments once the line is sent
//!   (`safe_client::scrub`, which knows the keys: [`crate::back`] sends a
//!   secret only under one of them).
//!
//! What is out of reach: iced's text input keeps its own copy of what is
//! typed (its graphemes) and the field gets a `String` per frame; both are
//! freed but not wiped. The daemon's reply is parsed into a fresh string
//! that is moved here; `serde_json`'s scratch buffer for an escaped string
//! is not wiped. (docs/SAFE-LIBEWE.md, "Secrets".)

use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

/// A value that must not be seen except where the person asked to see it.
#[derive(Clone, Default)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    /// Take `s` (moved, not copied: the caller has nothing left to wipe).
    pub fn new(s: String) -> Secret {
        Secret(Zeroizing::new(s))
    }

    /// The value, to draw in a field or a revealed row. Never format it into
    /// a message, a log line or a toast.
    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Wipe it now (a field after its submit, a value hidden again).
    pub fn clear(&mut self) {
        self.0.zeroize();
    }

    /// The string, moved into a request's JSON arguments. The `Secret` is
    /// left empty; whoever sends the request wipes the value
    /// (`safe_client::scrub`).
    pub fn into_value(mut self) -> Value {
        Value::String(std::mem::take(&mut *self.0))
    }

    /// The string out of a reply's `field` (moved, not copied); `None` when
    /// the reply has no string there. The reply keeps an empty string.
    pub fn take_from(reply: &mut Value, field: &str) -> Option<Secret> {
        match reply.get_mut(field) {
            Some(Value::String(s)) => Some(Secret::new(std::mem::take(s))),
            _ => None,
        }
    }
}

/// Personal text that isn't a secret — a title, a user name, a card's
/// holder, an address part, keys typed to search: never in a log either.
/// `Debug` says how long it is and nothing more (as [`redacted`] does for a
/// `&str`).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Words(pub String);

impl std::fmt::Debug for Words {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Words({})", self.0.chars().count())
    }
}

/// `s` for a `Debug` impl: its length only.
pub fn redacted(s: &str) -> impl std::fmt::Debug + '_ {
    struct R<'a>(&'a str);
    impl std::fmt::Debug for R<'_> {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "‹{}›", self.0.chars().count())
        }
    }
    R(s)
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(…)")
    }
}

impl From<String> for Secret {
    fn from(s: String) -> Secret {
        Secret::new(s)
    }
}

/// The two secrets are the same (Setup's "Type it again", Change the master
/// password): compared in place, byte by byte, without a copy into a plain
/// string, in a time that depends on the length only.
pub fn same(a: &Secret, b: &Secret) -> bool {
    let (a, b) = (a.expose().as_bytes(), b.expose().as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    const PW: &str = "correct-horse-7781";

    #[test]
    fn debug_never_shows_the_value_or_its_length() {
        let s = Secret::new(PW.to_string());
        let d = format!("{s:?} {:?} {:#?}", Some(s.clone()), vec![s.clone()]);
        assert!(!d.contains(PW), "{d}");
        assert!(!d.contains(&PW.len().to_string()), "{d}");
        assert_eq!(format!("{s:?}"), "Secret(…)");
    }

    #[test]
    fn into_value_moves_the_string_without_a_copy() {
        let s = Secret::new(PW.to_string());
        let before = s.expose().as_ptr();
        let v = s.into_value();
        let Value::String(out) = &v else {
            panic!("a string")
        };
        assert_eq!(out, PW);
        // the same heap buffer: moved, not copied
        assert_eq!(out.as_ptr(), before);
    }

    #[test]
    fn clear_wipes_in_place() {
        let mut s = Secret::new(PW.to_string());
        s.clear();
        assert!(s.is_empty());
        assert_eq!(s.expose(), "");
    }

    #[test]
    fn take_from_leaves_nothing_in_the_reply() {
        let mut r = serde_json::json!({"ok": true, "value": PW});
        let s = Secret::take_from(&mut r, "value").expect("a value");
        assert_eq!(s.expose(), PW);
        assert!(!r.to_string().contains(PW));
        assert!(Secret::take_from(&mut r, "missing").is_none());
    }

    #[test]
    fn a_sent_request_keeps_no_copy_once_scrubbed() {
        // what safe_client does after it writes the line
        let mut args = serde_json::json!({"password": Secret::new(PW.into()).into_value()});
        safe_client::scrub(&mut args);
        assert!(!args.to_string().contains(PW));
    }

    #[test]
    fn same_compares_without_a_copy() {
        let a = Secret::new("amble-crisp".into());
        assert!(same(&a, &Secret::new("amble-crisp".into())));
        assert!(!same(&a, &Secret::new("amble-crisq".into())));
        assert!(!same(&a, &Secret::new("amble".into())));
        assert!(same(&Secret::default(), &Secret::default()));
    }
}
