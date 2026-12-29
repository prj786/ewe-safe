//! Words and numbers the screens show (format.js, cards.js, ssh.js): place
//! names, times, the sync states in ewe Sync's words, a card's groups and
//! expiry, an SSH key's facts. Plain and short; nothing here keeps a value.
//! Times are read in the clock's own zone (the page's `Date` was local).

use jiff::{Timestamp, ZonedDateTime as Zoned};
use serde_json::Value;

use crate::back::{Address, CardInfo, LastUsed};

// ── places ──────────────────────────────────────────────────────────────

/// A place kind's label, its name inside a sentence and its glyph.
fn place(kind: &str) -> Option<(&'static str, &'static str, &'static str)> {
    Some(match kind {
        "nextcloud" => ("Your ewe account", "your ewe account", "cloud"),
        "local" => ("This computer only", "this computer", "laptop"),
        "webdav" => ("Your own server (WebDAV)", "your own server", "server"),
        "folder" => ("A synced folder", "a synced folder", "folder-sync"),
        "sftp" => ("SSH server", "your SSH server", "terminal"),
        "dropbox" => ("Dropbox", "Dropbox", "cloud"),
        "gdrive" => ("Google Drive", "Google Drive", "cloud"),
        _ => return None,
    })
}

/// "Your ewe account", on its own line.
pub fn place_label(kind: &str) -> &'static str {
    place(kind).map_or("Your safe", |p| p.0)
}

/// "your ewe account", inside a sentence.
pub fn place_name(kind: &str) -> &'static str {
    place(kind).map_or("your safe", |p| p.1)
}

pub fn place_icon(kind: &str) -> &'static str {
    place(kind).map_or("vault", |p| p.2)
}

// ── times ───────────────────────────────────────────────────────────────

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
const LONG_MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

/// `iso` in `now`'s zone.
fn to_date(iso: &str, now: &Zoned) -> Option<Zoned> {
    let t: Timestamp = iso.parse().ok()?;
    Some(t.to_zoned_datetime(now.time_zone().clone()))
}

fn same_day(a: &Zoned, b: &Zoned) -> bool {
    a.date() == b.date()
}

fn yesterday_of(now: &Zoned) -> Option<jiff::civil::Date> {
    now.date().yesterday().ok()
}

fn hm(d: &Zoned) -> String {
    format!("{:02}:{:02}", d.hour(), d.minute())
}

/// "12 Sep 2026".
pub fn day(iso: &str, now: &Zoned) -> String {
    match to_date(iso, now) {
        Some(d) => format!(
            "{} {} {}",
            d.day(),
            MONTHS[(d.month() - 1) as usize],
            d.year()
        ),
        None => String::new(),
    }
}

/// "12 Sep" this year, "12 Sep 2025" before.
pub fn short_day(iso: &str, now: &Zoned) -> String {
    match to_date(iso, now) {
        Some(d) if d.year() == now.year() => {
            format!("{} {}", d.day(), MONTHS[(d.month() - 1) as usize])
        }
        Some(_) => day(iso, now),
        None => String::new(),
    }
}

/// "14 October 2026" (the Emergency Kit).
pub fn long_day(now: &Zoned) -> String {
    format!(
        "{} {} {}",
        now.day(),
        LONG_MONTHS[(now.month() - 1) as usize],
        now.year()
    )
}

/// "today, 16:02" · "yesterday, 9:14" · "12 Sep 2026".
pub fn when(iso: &str, now: &Zoned) -> String {
    let Some(d) = to_date(iso, now) else {
        return String::new();
    };
    if same_day(&d, now) {
        return format!("today, {}", hm(&d));
    }
    if yesterday_of(now) == Some(d.date()) {
        return format!("yesterday, {}", hm(&d));
    }
    day(iso, now)
}

/// "just now" · "2 min ago" · "3 h ago" · "yesterday" · "12 Sep 2026".
pub fn ago(iso: &str, now: &Zoned) -> String {
    let Some(d) = to_date(iso, now) else {
        return String::new();
    };
    let ms = now.timestamp().as_millisecond() - d.timestamp().as_millisecond();
    // Math.round(ms / 1000), never below 0
    let s = ((ms as f64) / 1000.0).round().max(0.0) as i64;
    if s < 60 {
        return "just now".into();
    }
    if s < 3600 {
        return format!("{} min ago", s / 60);
    }
    if same_day(&d, now) {
        return format!("{} h ago", s / 3600);
    }
    if yesterday_of(now) == Some(d.date()) {
        return "yesterday".into();
    }
    day(iso, now)
}

// ── sync ────────────────────────────────────────────────────────────────

/// A sync state in ewe Sync's own words: the word, a tone and a glyph.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncState {
    pub key: &'static str,
    pub word: &'static str,
    /// `success` | `info` | `warning` | `neutral`.
    pub tone: &'static str,
    pub icon: &'static str,
}

fn sync_words(key: &str) -> Option<SyncState> {
    let (key, word, tone, icon) = match key {
        "in-sync" => ("in-sync", "Up to date", "success", "cloud-check"),
        "pending" => ("pending", "Waiting to upload", "info", "upload"),
        "offline" => ("offline", "Offline", "warning", "cloud-off"),
        "error" => ("error", "Couldn’t sync", "warning", "triangle-alert"),
        "local" => ("local", "On this computer only", "neutral", "laptop"),
        "attention" => ("attention", "Needs attention", "warning", "triangle-alert"),
        _ => return None,
    };
    Some(SyncState {
        key,
        word,
        tone,
        icon,
    })
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

/// The state of a `status.sync` object, or `None`.
pub fn sync_state(sync: &Value) -> Option<SyncState> {
    if !sync.is_object() {
        return None;
    }
    let w = s(sync, "warning");
    let key = if w == "rollback" || w == "single-writer" {
        "attention"
    } else {
        s(sync, "state")
    };
    sync_words(key)
}

/// The side navigation's last line: "Up to date · 2 min ago", "Offline"…
pub fn sync_line(sync: &Value, now: &Zoned) -> Option<(SyncState, String)> {
    let st = sync_state(sync)?;
    let last = s(sync, "last");
    let text = if st.key == "in-sync" && !last.is_empty() {
        format!("{} · {}", st.word, ago(last, now))
    } else {
        st.word.to_string()
    };
    Some((st, text))
}

/// Settings' sync row: the word and one sentence (`action`: "ewe-sync"
/// when an Open ewe Sync button belongs beside it); `server` is the
/// account's host.
pub fn sync_detail(
    sync: &Value,
    place_kind: &str,
    server: &str,
    now: &Zoned,
) -> Option<(SyncState, String, Option<&'static str>)> {
    let st = sync_state(sync)?;
    let host = if server.is_empty() {
        "Your server".to_string()
    } else {
        let h = server
            .trim_start_matches("https://")
            .trim_start_matches("http://");
        h.trim_end_matches('/').to_string()
    };
    let by = s(sync, "by_machine");
    let last = s(sync, "last");
    let saved = [
        if by.is_empty() {
            "Saved".to_string()
        } else {
            format!("Saved by {by}")
        },
        when(last, now),
    ]
    .into_iter()
    .filter(|x| !x.is_empty())
    .collect::<Vec<_>>()
    .join(" · ");
    let w = s(sync, "warning");
    if w == "rollback" {
        return Some((st, "Your server gave an older copy. ewe Safe kept your newer passwords and uploaded them again. If this happens again, check your server’s backups.".into(), None));
    }
    if w == "single-writer" {
        return Some((st, "This server can’t stop two saves at once. Use ewe Safe on one computer at a time with it, or move the safe to your ewe account.".into(), None));
    }
    let (desc, action) = match st.key {
        "in-sync" if !last.is_empty() => (saved, None),
        "in-sync" => (format!("Saved to {}.", place_name(place_kind)), None),
        "pending" => ("Your changes are saved on this computer. ewe Safe uploads them as soon as your server answers.".into(), None),
        "offline" => (format!("{host} can’t be reached. You can still read and change your safe; changes upload later."), None),
        "error" => ("ewe Safe can’t reach your server. Your passwords are still here. Check your account in ewe Sync.".into(), Some("ewe-sync")),
        "local" => ("Nothing is uploaded. Back up the file yourself.".into(), None),
        _ => (String::new(), None),
    };
    Some((st, desc, action))
}

/// An item's foot: "Up to date in your ewe account", "Waiting to upload"…
pub fn sync_where(sync: &Value, place_kind: &str) -> String {
    let Some(st) = sync_state(sync) else {
        return String::new();
    };
    if st.key == "in-sync" && !place_kind.is_empty() && place_kind != "local" {
        format!("{} in {}", st.word, place_name(place_kind))
    } else {
        st.word.to_string()
    }
}

// ── items ───────────────────────────────────────────────────────────────

/// "github.com" from "https://github.com/login" (the URL's host, `www.`
/// dropped, as `new URL(…).host` gave it).
pub fn host_of(url: &str) -> String {
    let rest = match url.find("://") {
        Some(i) => &url[i + 3..],
        None => url,
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let auth = &rest[..end];
    let host = auth.rsplit('@').next().unwrap_or(auth).to_lowercase();
    if host.is_empty() {
        return url.to_string();
    }
    host.strip_prefix("www.")
        .map(str::to_string)
        .unwrap_or(host)
}

/// The address an item's website opens at.
pub fn href(url: &str) -> String {
    if url.contains("://") {
        url.to_string()
    } else {
        format!("https://{url}")
    }
}

/// A website as the detail shows it: without `http(s)://`.
pub fn bare_url(url: &str) -> &str {
    url.strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url)
}

/// The tile letter of an item.
pub fn letter(title: &str) -> String {
    match title.trim().chars().next() {
        Some(c) => c.to_uppercase().collect(),
        None => "?".into(),
    }
}

/// A rough strength for a password typed in (format.js `strength`): the
/// size of the character set times its length, less for repeats and runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Strength {
    pub bits: u32,
    pub label: &'static str,
    pub tone: &'static str,
    pub pct: u32,
}

pub fn strength(pw: &str) -> Strength {
    if pw.is_empty() {
        return Strength {
            bits: 0,
            label: "",
            tone: "",
            pct: 0,
        };
    }
    let is_sep = |c: char| c.is_whitespace() || matches!(c, '-' | '_' | '.');
    let words = pw.split(is_sep).filter(|w| w.chars().count() >= 3).count();
    let mut set = 0u32;
    if pw.chars().any(|c| c.is_ascii_lowercase()) {
        set += 26;
    }
    if pw.chars().any(|c| c.is_ascii_uppercase()) {
        set += 26;
    }
    if pw.chars().any(|c| c.is_ascii_digit()) {
        set += 10;
    }
    if pw.chars().any(|c| !c.is_ascii_alphanumeric()) {
        set += 32;
    }
    // JavaScript counts UTF-16 units; a password is nearly always BMP text
    let len = pw.encode_utf16().count() as f64;
    let mut bits = len * (set.max(2) as f64).log2();
    // a passphrase: about 12.9 bits a word from a 7776-word list
    let phrase = {
        let parts: Vec<&str> = pw.split(is_sep).collect();
        parts.len() >= 2
            && parts
                .iter()
                .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_alphabetic()))
    };
    if words >= 4 && phrase {
        bits = (bits * 0.5).max(words as f64 * 12.9);
    }
    let distinct = {
        let mut u: Vec<u16> = pw.encode_utf16().collect();
        u.sort_unstable();
        u.dedup();
        u.len() as f64
    };
    bits -= (len - distinct) * 2.0;
    let chars: Vec<char> = pw.chars().collect();
    if chars.windows(3).any(|w| w[0] == w[1] && w[1] == w[2]) {
        bits -= 10.0;
    }
    let lower = pw.to_lowercase();
    if [
        "012", "123", "234", "345", "456", "567", "678", "789", "abc", "bcd", "qwe", "asd",
        "password",
    ]
    .iter()
    .any(|r| lower.contains(r))
    {
        bits -= 15.0;
    }
    let bits = bits.round().max(0.0) as u32;
    let label = match bits {
        0..40 => "Weak",
        40..60 => "Fair",
        60..80 => "Good",
        _ => "Strong",
    };
    let tone = match bits {
        0..40 => "danger",
        40..60 => "warning",
        _ => "success",
    };
    Strength {
        bits,
        label,
        tone,
        pct: bits.min(100),
    }
}

// ── cards and addresses (cards.js) ──────────────────────────────────────

/// Every brand Safe names, with how people write it.
pub const BRANDS: [(&str, &str); 10] = [
    ("visa", "Visa"),
    ("mastercard", "Mastercard"),
    ("amex", "Amex"),
    ("discover", "Discover"),
    ("jcb", "JCB"),
    ("unionpay", "UnionPay"),
    ("diners", "Diners Club"),
    ("maestro", "Maestro"),
    ("mir", "Mir"),
    ("other", "Other card"),
];

/// The accounts people sign in with, as safe_core::sso names them; the editor
/// offers these and keeps any other name an item already has.
pub const PROVIDERS: [&str; 20] = [
    "Google",
    "Apple",
    "Microsoft",
    "GitHub",
    "GitLab",
    "Facebook",
    "X",
    "LinkedIn",
    "Amazon",
    "Discord",
    "Slack",
    "Yahoo",
    "PayPal",
    "Twitch",
    "Steam",
    "Spotify",
    "Dropbox",
    "Atlassian",
    "Bitbucket",
    "Okta",
];

/// "visa" → "Visa"; an unknown brand is a card.
pub fn brand_name(b: &str) -> &'static str {
    if b.is_empty() || b == "other" {
        return "Card";
    }
    BRANDS
        .iter()
        .find(|(id, _)| *id == b)
        .map_or("Card", |(_, n)| n)
}

/// The one line on the Card form and in Settings.
pub const ENCRYPTED_NOTE: &str =
    "Encrypted on this computer before it leaves it. Nextcloud only sees a locked file.";

pub fn digits(t: &str) -> String {
    t.chars().filter(char::is_ascii_digit).collect()
}

/// The brand of a number from its first digits (safe_core::card::brand_of).
pub fn brand_of(d: &str) -> &'static str {
    let p = |n: usize| -> u32 {
        if d.len() >= n {
            d[..n].parse().unwrap_or(0)
        } else {
            0
        }
    };
    let (p2, p3, p4, p6) = (p(2), p(3), p(4), p(6));
    if d.is_empty() {
        return "other";
    }
    if d.starts_with('4') {
        return "visa";
    }
    if (2200..=2204).contains(&p4) {
        return "mir";
    }
    if (51..=55).contains(&p2) || (2221..=2720).contains(&p4) {
        return "mastercard";
    }
    if p2 == 34 || p2 == 37 {
        return "amex";
    }
    if p4 == 6011 || (644..=649).contains(&p3) || p2 == 65 || (622126..=622925).contains(&p6) {
        return "discover";
    }
    if (3528..=3589).contains(&p4) {
        return "jcb";
    }
    if p2 == 62 || p2 == 81 {
        return "unionpay";
    }
    if (300..=305).contains(&p3) || p4 == 3095 || [36, 38, 39].contains(&p2) {
        return "diners";
    }
    if [50, 56, 57, 58, 67].contains(&p2) || p4 == 6304 || p4 == 6390 {
        return "maestro";
    }
    "other"
}

/// The Luhn check every card number passes.
pub fn luhn(d: &str) -> bool {
    if d.is_empty() || !d.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let mut sum = 0;
    for (i, c) in d.chars().rev().enumerate() {
        let mut n = c.to_digit(10).unwrap_or(0);
        if i % 2 == 1 {
            n *= 2;
            if n > 9 {
                n -= 9;
            }
        }
        sum += n;
    }
    sum % 10 == 0
}

/// A warning for a number that looks mistyped, or "" (Safe keeps it anyway).
pub fn check(d: &str) -> &'static str {
    if d.is_empty() {
        return "";
    }
    if d.len() < 12 || d.len() > 19 {
        return "A card number has 12 to 19 digits. Check it for a typo.";
    }
    if !luhn(d) {
        return "The card number doesn’t pass the card check. Check it for a typo.";
    }
    ""
}

/// The number in the groups its card prints: Amex 4-6-5, others by four.
pub fn grouped(text: &str, brand: &str) -> String {
    let all = digits(text);
    let d: String = all.chars().take(19).collect();
    let b = if brand.is_empty() {
        brand_of(&d)
    } else {
        brand
    };
    let sizes: &[usize] = if b == "amex" {
        &[4, 6, 5]
    } else if b == "diners" && d.len() == 14 {
        &[4, 6, 4]
    } else {
        &[]
    };
    let mut out = Vec::new();
    let mut at = 0;
    for n in sizes {
        if at >= d.len() {
            break;
        }
        out.push(d[at..(at + n).min(d.len())].to_string());
        at += n;
    }
    while at < d.len() {
        out.push(d[at..(at + 4).min(d.len())].to_string());
        at += 4;
    }
    out.join(" ")
}

/// "•••• •••• •••• 4242" in the card's own groups.
pub fn masked(last4: &str, brand: &str) -> String {
    if last4.is_empty() {
        return "••••".into();
    }
    if brand == "amex" {
        format!("•••• •••••• •{last4}")
    } else {
        format!("•••• •••• •••• {last4}")
    }
}

/// What the expiry field shows while typing: digits, a "/" after the month.
pub fn expiry_typed(text: &str) -> String {
    let mut d = digits(text);
    let b: Vec<u8> = d.bytes().collect();
    if !b.is_empty() && (b[0] > b'1' || (b[0] == b'1' && b.len() > 1 && b[1] > b'2')) {
        d = format!("0{d}");
    }
    let d: String = d.chars().take(4).collect();
    if d.len() > 2 {
        format!("{}/{}", &d[..2], &d[2..])
    } else {
        d
    }
}

/// "08/2029" → "08/29"; anything else as it is.
pub fn expiry_short(e: &str) -> String {
    let b = e.as_bytes();
    if b.len() == 7
        && b[2] == b'/'
        && e[..2].chars().all(|c| c.is_ascii_digit())
        && e[3..].chars().all(|c| c.is_ascii_digit())
    {
        format!("{}/{}", &e[..2], &e[5..])
    } else {
        e.to_string()
    }
}

/// True when an "MM/YYYY" expiry is in the past.
pub fn expired(e: &str, now: &Zoned) -> bool {
    let b = e.as_bytes();
    if !(b.len() == 7 && b[2] == b'/') {
        return false;
    }
    let (Ok(mo), Ok(y)) = (e[..2].parse::<i32>(), e[3..].parse::<i32>()) else {
        return false;
    };
    let ny = now.year() as i32;
    let nm = now.month() as i32;
    y < ny || (y == ny && mo < nm)
}

/// "GE" → "Georgia"; a value that isn't a code stays as it is.
pub fn country_name(code: &str) -> String {
    let is_code = code.len() == 2 && code.chars().all(|c| c.is_ascii_uppercase());
    if !is_code {
        return code.to_string();
    }
    crate::countries::name(code)
        .map(str::to_string)
        .unwrap_or_else(|| code.to_string())
}

/// An address as it goes on an envelope, one line each.
pub fn address_lines(a: &Address) -> Vec<String> {
    let city = [a.postal_code.as_str(), a.city.as_str()]
        .into_iter()
        .filter(|x| !x.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let name = if a.full_name.is_empty() {
        &a.name
    } else {
        &a.full_name
    };
    [
        name.clone(),
        a.organization.clone(),
        a.line1.clone(),
        a.line2.clone(),
        city,
        a.region.clone(),
        country_name(&a.country),
    ]
    .into_iter()
    .filter(|l| !l.trim().is_empty())
    .collect()
}

/// A card list row's second line ("Visa •••• 4242 · 08/29").
pub fn card_line(c: Option<&CardInfo>) -> String {
    let Some(c) = c else {
        return "Card".into();
    };
    let first = if c.last4.is_empty() {
        brand_name(&c.brand).to_string()
    } else {
        format!("{} •••• {}", brand_name(&c.brand), c.last4)
    };
    [first, expiry_short(&c.expiry)]
        .into_iter()
        .filter(|x| !x.is_empty())
        .collect::<Vec<_>>()
        .join(" · ")
}

/// An address list row's second line.
pub fn address_line(a: Option<&Address>) -> String {
    let Some(a) = a else {
        return "Address".into();
    };
    let l = [a.line1.as_str(), a.city.as_str()]
        .into_iter()
        .filter(|x| !x.is_empty())
        .collect::<Vec<_>>()
        .join(", ");
    if !l.is_empty() {
        l
    } else if !a.name.is_empty() {
        a.name.clone()
    } else {
        "Address".into()
    }
}

// ── SSH (ssh.js) ────────────────────────────────────────────────────────

/// "Ed25519", "RSA", "ECDSA".
pub fn key_type_name(t: &str) -> String {
    match t {
        "ed25519" => "Ed25519".into(),
        "rsa" => "RSA".into(),
        "ecdsa" => "ECDSA".into(),
        other => other.into(),
    }
}

/// "Last used 2 min ago by ssh (from git)" or "Not used on this computer yet".
pub fn last_used(lu: Option<&LastUsed>, now: &Zoned) -> String {
    match lu {
        Some(l) if !l.at.is_empty() => {
            let by = if l.program.is_empty() {
                String::new()
            } else {
                format!(" by {}", l.program)
            };
            format!("Last used {}{by}", ago(&l.at, now))
        }
        _ => "Not used on this computer yet".into(),
    }
}

/// The aliases of the hosts (`ssh-hosts`' `hosts`) whose key is this item.
pub fn used_by(hosts: &Value, item_id: &str) -> Vec<String> {
    hosts
        .as_array()
        .map(|hs| {
            hs.iter()
                .filter(|h| {
                    h.get("key")
                        .and_then(|k| k.get("item_id"))
                        .and_then(Value::as_str)
                        == Some(item_id)
                })
                .map(|h| s(h, "alias").to_string())
                .collect()
        })
        .unwrap_or_default()
}

/// "SHA256:p2QAMXNIC1TJ…".
pub fn short_fp(fp: &str) -> String {
    if fp.is_empty() {
        return String::new();
    }
    let (kind, rest) = match fp.split_once(':') {
        Some((k, r)) => (format!("{k}:"), r),
        None => (String::new(), fp),
    };
    let head: String = rest.chars().take(12).collect();
    let more = if rest.chars().count() > 12 { "…" } else { "" };
    format!("{kind}{head}{more}")
}

/// "sam@work.example.com:2222" (the port only when it isn't 22).
pub fn host_line(h: &Value) -> String {
    let host = match s(h, "host_name") {
        "" => s(h, "alias"),
        x => x,
    };
    let port = match h.get("port").and_then(Value::as_u64) {
        Some(p) if p != 22 => format!(":{p}"),
        _ => String::new(),
    };
    let user = match s(h, "user") {
        "" => String::new(),
        u => format!("{u}@"),
    };
    format!("{user}{host}{port}")
}

/// "a", "a and b", "a, b and c".
pub fn and_list(xs: &[String]) -> String {
    match xs {
        [] => String::new(),
        [one] => one.clone(),
        [head @ .., last] => format!("{} and {last}", head.join(", ")),
    }
}

/// "1 key" / "2 keys".
pub fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// "1 item" / "3 items".
pub fn items(n: usize) -> String {
    if n == 1 {
        "1 item".into()
    } else {
        format!("{n} items")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> Zoned {
        "2026-12-13T10:30:00+04:00[Asia/Tbilisi]".parse().unwrap()
    }

    #[test]
    fn times_read_as_the_page_wrote_them() {
        let n = now();
        assert_eq!(day("2026-09-12T16:02:00Z", &n), "12 Sep 2026");
        assert_eq!(short_day("2026-09-12T16:02:00Z", &n), "12 Sep");
        assert_eq!(short_day("2025-12-02T19:00:00Z", &n), "2 Dec 2025");
        assert_eq!(ago("2026-12-13T06:29:50Z", &n), "just now");
        assert_eq!(ago("2026-12-13T06:28:00Z", &n), "2 min ago");
        assert_eq!(ago("2026-12-13T03:00:00Z", &n), "3 h ago");
        assert_eq!(ago("2026-12-12T09:00:00Z", &n), "yesterday");
        assert_eq!(ago("2026-12-01T09:00:00Z", &n), "1 Dec 2026");
        assert_eq!(when("2026-12-13T06:02:00Z", &n), "today, 10:02");
        assert_eq!(when("2026-12-12T05:14:00Z", &n), "yesterday, 09:14");
        assert_eq!(long_day(&n), "13 December 2026");
        assert_eq!(day("not a date", &n), "");
    }

    #[test]
    fn the_sync_line_in_ewe_syncs_words() {
        let n = now();
        let sync = serde_json::json!({"state": "in-sync", "last": "2026-12-13T06:28:00Z"});
        assert_eq!(sync_line(&sync, &n).unwrap().1, "Up to date · 2 min ago");
        let w = serde_json::json!({"state": "in-sync", "warning": "rollback"});
        assert_eq!(sync_state(&w).unwrap().word, "Needs attention");
        assert_eq!(
            sync_where(&serde_json::json!({"state": "in-sync"}), "nextcloud"),
            "Up to date in your ewe account"
        );
        assert_eq!(
            sync_where(&serde_json::json!({"state": "pending"}), "nextcloud"),
            "Waiting to upload"
        );
        assert!(sync_state(&Value::Null).is_none());
    }

    #[test]
    fn hosts_letters_and_links() {
        assert_eq!(host_of("https://www.github.com/login"), "github.com");
        assert_eq!(host_of("http://192.168.1.1"), "192.168.1.1");
        assert_eq!(host_of("bank.example.com/x"), "bank.example.com");
        assert_eq!(href("bank.example.com"), "https://bank.example.com");
        assert_eq!(bare_url("https://cloud.example.org"), "cloud.example.org");
        assert_eq!(letter("  discord"), "D");
        assert_eq!(letter(""), "?");
    }

    #[test]
    fn cards_as_cards_js() {
        assert_eq!(brand_of("4242424242424242"), "visa");
        assert_eq!(brand_of("378282246310005"), "amex");
        assert_eq!(brand_of("5555555555554444"), "mastercard");
        assert!(luhn("4242424242424242") && !luhn("4242424242424241"));
        assert_eq!(grouped("378282246310005", "amex"), "3782 822463 10005");
        assert_eq!(grouped("4242424242424242", ""), "4242 4242 4242 4242");
        assert_eq!(masked("4242", "visa"), "•••• •••• •••• 4242");
        assert_eq!(masked("0005", "amex"), "•••• •••••• •0005");
        assert_eq!(expiry_short("08/2029"), "08/29");
        assert_eq!(expiry_typed("829"), "08/29");
        assert!(expired("11/2024", &now()) && !expired("08/2029", &now()));
        assert_eq!(brand_name("other"), "Card");
        assert_eq!(country_name("GE"), "Georgia");
        assert_eq!(country_name("Georgia"), "Georgia");
        assert_eq!(
            check("4242"),
            "A card number has 12 to 19 digits. Check it for a typo."
        );
    }

    #[test]
    fn a_strength_like_format_js() {
        assert_eq!(strength("").label, "");
        assert_eq!(strength("password").label, "Weak");
        assert_eq!(strength("Tq7!vR2#mZp9wL4@xK8s").label, "Strong");
        // 26 × log2(58) halved for a passphrase, less 2 a repeat: 54, "Fair"
        assert_eq!(strength("amble-crisp-lantern-oyster").label, "Fair");
    }
}
