//! The Emergency Kit (Kit.svelte): one page on paper — where the safe
//! lives, a line to write the master password on by hand, and how to open
//! the file without ewe. Setup's last step and Settings' "Print…" show it.
//!
//! **What it holds**: the place, the account's server and user name, the
//! file's location, the person's display name and the day. **No secret**:
//! the master password is a blank line, written by hand on the printed
//! page. The facts are personal though, so the printed copy is handled as
//! private.
//!
//! **Printing** (0.5.3: WebKit's print of the page; libewe has none): the
//! kit is written as a one-page PDF (`pdf`, Helvetica and Courier, text
//! only) into a file of its own in `$XDG_RUNTIME_DIR` (the person's
//! tmpfs, mode 0700), created 0600 and exclusive, rewound and **unlinked at
//! once** — nothing is left on disk while the dialog is open — and its open
//! descriptor is handed to the XDG desktop portal's Print interface
//! (`org.freedesktop.portal.Print.Print`, the GTK backend's print dialog).
//! The portal keeps its own copy of the descriptor; ours closes when the
//! call returns. Only the session's window prints: the demo, a stand-in
//! and a sandboxed daemon (the tests) never reach the portal.

use std::io::{Seek, Write};
use std::path::Path;

use ewe::iced::font::Weight;
use ewe::iced::widget::{column, container, row, space};
use ewe::iced::{Background, Border, Pixels};
use ewe::prelude::*;
use ewe::theme::{Container, Text as TextClass};
use serde_json::Value;

use crate::app::Message;
use crate::cx::Cx;
use crate::format;
use crate::parts::kit::{self, md, sans, sm, xs};

/// What the kit says (never a secret).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Facts {
    /// "13 December 2026".
    pub made: String,
    /// The account's display name (or user name), "" when not signed in.
    pub who: String,
    /// "Your ewe account (Nextcloud)".
    pub place: String,
    /// The account's server, without its scheme.
    pub server: Option<String>,
    /// The account's user name.
    pub account: Option<String>,
    /// The file's location in its place.
    pub file: String,
}

/// The kit's facts from `status.place` and `ewe-cloud status` (`cloud`).
pub fn facts(cx: &Cx, cloud: &Value) -> Facts {
    let s = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let signed_in = cloud.get("signed_in").and_then(Value::as_bool) == Some(true);
    let place = cx.place();
    let kind = s(place, "kind");
    let account = kind == "nextcloud";
    let label = format::place_label(&kind);
    let server = s(cloud, "server");
    let (server, user) = if account && signed_in && !server.is_empty() {
        let host = server
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .to_string();
        (Some(host), Some(s(cloud, "user")))
    } else {
        (None, None)
    };
    let who = if signed_in {
        let d = s(cloud, "display_name");
        if d.is_empty() { s(cloud, "user") } else { d }
    } else {
        String::new()
    };
    let file = place
        .get("location")
        .and_then(Value::as_str)
        .unwrap_or("passwords.kdbx")
        .to_string();
    Facts {
        made: format::long_day(&cx.now()),
        who,
        place: if account {
            format!("{label} (Nextcloud)")
        } else {
            label.to_string()
        },
        server,
        account: user,
        file,
    }
}

fn paper_ink(c: ewe::tokens::Rgba) -> TextClass {
    TextClass::Role(c)
}

/// `.safe-paper`: the kit on paper (`neutral-0`, in both modes).
pub fn paper<'a>(f: Facts) -> Element<'a, Message> {
    let t = ewe::theme::tokens();
    let s = t.size;
    let c = t.color;
    let (ink, secondary, muted) = (c.neutral_950, c.neutral_700, c.neutral_600);
    let made = if f.who.is_empty() {
        format!("Made {}", f.made)
    } else {
        format!("Made {} for {}", f.made, f.who)
    };
    let head = row![
        kit::tile("vault", s.icon_3xl),
        column![
            kit::ty(Type::H3, "ewe Safe — Emergency Kit").class(paper_ink(ink)),
            xs(made).class(paper_ink(secondary))
        ]
        .spacing(s.space_xs)
    ]
    .spacing(s.space_s + s.space_xs)
    .align_y(Alignment::Center);
    let mut rows: Vec<(String, String, bool)> = vec![("Where the safe lives".into(), f.place, false)];
    if let (Some(server), Some(user)) = (f.server, f.account) {
        rows.push(("Server".into(), server, true));
        rows.push(("Account".into(), user, true));
    }
    rows.push(("File".into(), f.file, true));
    let n = rows.len();
    let line = c.neutral_200;
    let cell = move |e: Element<'a, Message>, w: Length| -> Element<'a, Message> {
        container(e)
            .padding(Padding::from([s.space_xs, 0.0]))
            .width(w)
            .into()
    };
    let hair = t.shape.border_1;
    let rule = move |w: Length| -> Element<'a, Message> {
        container(space().height(hair))
            .width(w)
            .class(Container::custom(move |_| ewe::iced::widget::container::Style {
                background: Some(Background::Color(ewe::theme::color(line))),
                ..Default::default()
            }))
            .into()
    };
    // the longest label's width ("Where the safe lives": the grid's
    // max-content column)
    let label_w = 3.0 * s.control_xl + s.space_s;
    let mut kv = column![].width(Length::Fill);
    for (i, (k, v, mono)) in rows.into_iter().enumerate() {
        let last = i + 1 == n;
        let value: Element<'a, Message> = if mono {
            ewe::iced::widget::text(v)
                .size(s.font_s)
                .line_height(Pixels(s.line_md))
                .font(ewe::font::MONO)
                .class(paper_ink(ink))
                .into()
        } else {
            md(v).class(paper_ink(ink)).into()
        };
        let mut l = column![cell(md(k).class(paper_ink(muted)).into(), Length::Fixed(label_w))];
        let mut r = column![cell(value, Length::Fill)].width(Length::Fill);
        if !last {
            l = l.push(rule(Length::Fixed(label_w)));
            r = r.push(rule(Length::Fill));
        }
        kv = kv.push(row![l, r].spacing(s.space_md));
    }
    let strong = c.neutral_500;
    let blank = space().height(s.control_xl - t.shape.border_2);
    let blank_line = container(space().height(t.shape.border_2))
        .width(Length::Fill)
        .class(Container::custom(move |_| ewe::iced::widget::container::Style {
            background: Some(Background::Color(ewe::theme::color(strong))),
            ..Default::default()
        }));
    let label = |w: &'a str| sm(w).font(sans(Weight::Medium)).class(paper_ink(ink));
    let body = column![
        head,
        // a `<dl>`'s own 1em above and below
        container(kv).padding(Padding::from([s.font_md, 0.0])),
        column![label("Master password"), column![blank, blank_line]].spacing(s.space_s),
        column![
            label("If ewe isn’t there"),
            md(OUTSIDE).class(paper_ink(secondary)).width(Length::Fill)
        ]
        .spacing(s.space_s),
    ]
    .spacing(s.space_md)
    .width(Length::Fill);
    container(body)
        .padding(s.space_lg + t.shape.border_1)
        .width(Length::Fill)
        .class(Container::custom(|_| {
            let t = ewe::theme::tokens();
            let c = t.color;
            ewe::iced::widget::container::Style {
                background: Some(Background::Color(ewe::theme::color(c.neutral_0))),
                text_color: Some(ewe::theme::color(c.neutral_950)),
                border: Border {
                    color: ewe::theme::color(c.neutral_200),
                    width: t.shape.border_1,
                    radius: t.shape.primary.into(),
                },
                shadow: ewe::theme::shadow(t.shadow.float),
                ..Default::default()
            }
        }))
        .into()
}

const OUTSIDE: &str = "The file is a standard KeePass file (KDBX 4). KeePassXC opens it on any computer. KeePassDX (Android), Strongbox or KeePassium (iPhone) open it on a phone.";

// ── the printed page ────────────────────────────────────────────────────

/// Print the kit (see the module notes). `done(false)` when the portal
/// couldn't be asked; the demo and the tests never print.
pub fn print(cx: &Cx, f: Facts, done: fn(bool) -> Message) -> Task<Message> {
    if cx.demo || cx.api.events() != Some(None) {
        return Task::none();
    }
    Task::perform(
        async move {
            tokio::task::spawn_blocking(move || send(&f).is_ok())
                .await
                .unwrap_or(false)
        },
        done,
    )
}

fn send(f: &Facts) -> Result<(), String> {
    use std::collections::HashMap;
    use std::os::fd::AsFd;
    let dir = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|d| !d.is_empty())
        .ok_or("no runtime dir")?;
    let file = private_file(Path::new(&dir), &pdf(f)).map_err(|e| e.to_string())?;
    let conn = zbus::blocking::Connection::session().map_err(|e| e.to_string())?;
    let mut opts: HashMap<&str, zbus::zvariant::Value<'_>> = HashMap::new();
    opts.insert(
        "handle_token",
        zbus::zvariant::Value::from(format!("ewesafe{}", std::process::id())),
    );
    opts.insert("modal", zbus::zvariant::Value::from(true));
    conn.call_method(
        Some("org.freedesktop.portal.Desktop"),
        "/org/freedesktop/portal/desktop",
        Some("org.freedesktop.portal.Print"),
        "Print",
        &(
            "",
            "ewe Safe — Emergency Kit",
            zbus::zvariant::Fd::from(file.as_fd()),
            opts,
        ),
    )
    .map_err(|e| e.to_string())?;
    // ours closes here; the portal holds its own descriptor
    drop(file);
    Ok(())
}

/// `bytes` in a new file in `dir` that only this user can read (0600,
/// exclusive), rewound, and already unlinked: the open file is all that is
/// left of it.
pub fn private_file(dir: &Path, bytes: &[u8]) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let name = dir.join(format!(
        ".ewe-safe-kit-{}-{}.pdf",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&name)?;
    let written = file
        .write_all(bytes)
        .and_then(|_| file.flush())
        .and_then(|_| file.rewind());
    // gone from the folder whatever happened
    let removed = std::fs::remove_file(&name);
    written?;
    removed?;
    Ok(file)
}

/// The kit as a one-page A4 PDF: text and two kinds of lines, the
/// standard Helvetica and Courier (no font embedded).
pub fn pdf(f: &Facts) -> Vec<u8> {
    let mut c = String::new();
    let (left, right) = (56.0_f32, 539.0_f32);
    let mut y = 770.0_f32;
    let text = |c: &mut String, font: &str, size: f32, grey: f32, x: f32, y: f32, words: &str| {
        c.push_str(&format!(
            "BT {grey:.2} g /{font} {size} Tf {x:.1} {y:.1} Td ({}) Tj ET\n",
            pdf_string(words)
        ));
    };
    let line = |c: &mut String, grey: f32, width: f32, x1: f32, x2: f32, y: f32| {
        c.push_str(&format!("{grey:.2} G {width} w {x1:.1} {y:.1} m {x2:.1} {y:.1} l S\n"));
    };
    text(&mut c, "F2", 18.0, 0.0, left, y, "ewe Safe — Emergency Kit");
    y -= 20.0;
    let made = if f.who.is_empty() {
        format!("Made {}", f.made)
    } else {
        format!("Made {} for {}", f.made, f.who)
    };
    text(&mut c, "F1", 10.0, 0.3, left, y, &made);
    y -= 40.0;
    let mut rows: Vec<(&str, &str, bool)> = vec![("Where the safe lives", &f.place, false)];
    if let (Some(server), Some(user)) = (&f.server, &f.account) {
        rows.push(("Server", server, true));
        rows.push(("Account", user, true));
    }
    rows.push(("File", &f.file, true));
    let n = rows.len();
    for (i, (k, v, mono)) in rows.into_iter().enumerate() {
        text(&mut c, "F1", 10.0, 0.4, left, y, k);
        text(
            &mut c,
            if mono { "F3" } else { "F1" },
            10.0,
            0.0,
            left + 140.0,
            y,
            v,
        );
        if i + 1 < n {
            line(&mut c, 0.85, 0.5, left, right, y - 8.0);
        }
        y -= 24.0;
    }
    y -= 20.0;
    text(&mut c, "F2", 11.0, 0.0, left, y, "Master password");
    y -= 44.0;
    line(&mut c, 0.45, 1.5, left, right, y);
    y -= 36.0;
    text(&mut c, "F2", 11.0, 0.0, left, y, "If ewe isn’t there");
    y -= 18.0;
    for l in wrap(OUTSIDE, 10.0, right - left) {
        text(&mut c, "F1", 10.0, 0.25, left, y, &l);
        y -= 14.0;
    }
    let objects = [
        "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R /F2 5 0 R /F3 6 0 R >> >> /Contents 7 0 R >>".to_string(),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".to_string(),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>".to_string(),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>".to_string(),
    ];
    let mut out: Vec<u8> = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n".to_vec();
    let mut offsets = Vec::new();
    for (i, o) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n{o}\nendobj\n", i + 1).as_bytes());
    }
    let stream = winansi(&c);
    offsets.push(out.len());
    out.extend_from_slice(format!("7 0 obj\n<< /Length {} >>\nstream\n", stream.len()).as_bytes());
    out.extend_from_slice(&stream);
    out.extend_from_slice(b"\nendstream\nendobj\n");
    let xref = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", offsets.len() + 1).as_bytes());
    for o in &offsets {
        out.extend_from_slice(format!("{o:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
            offsets.len() + 1
        )
        .as_bytes(),
    );
    out
}

/// A PDF string's body: the three special characters escaped.
fn pdf_string(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '(' | ')' | '\\' => {
                o.push('\\');
                o.push(ch);
            }
            '\n' | '\r' => o.push(' '),
            _ => o.push(ch),
        }
    }
    o
}

/// The content stream in WinAnsiEncoding: Latin-1 as itself, the few
/// typographic marks the kit uses at their places, anything else `?`.
fn winansi(s: &str) -> Vec<u8> {
    s.chars()
        .map(|ch| match ch {
            '—' => 0x97,
            '–' => 0x96,
            '’' => 0x92,
            '‘' => 0x91,
            '“' => 0x93,
            '”' => 0x94,
            '…' => 0x85,
            '•' => 0x95,
            c if (c as u32) < 0x80 => c as u8,
            c if (0xA0..=0xFF).contains(&(c as u32)) => c as u32 as u8,
            _ => b'?',
        })
        .collect()
}

/// Helvetica's advance widths (thousandths of an em) for ASCII 32–126.
const HELVETICA: [u16; 95] = [
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556,
    556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778,
    722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278,
    278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556,
    556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
];

fn width(s: &str, size: f32) -> f32 {
    s.chars()
        .map(|c| match c as u32 {
            n @ 32..=126 => HELVETICA[(n - 32) as usize],
            _ => 556,
        } as f32)
        .sum::<f32>()
        * size
        / 1000.0
}

/// `s` in lines no wider than `max` at `size`.
fn wrap(s: &str, size: f32, max: f32) -> Vec<String> {
    let mut lines = Vec::new();
    let mut cur = String::new();
    for w in s.split_whitespace() {
        let next = if cur.is_empty() {
            w.to_string()
        } else {
            format!("{cur} {w}")
        };
        if width(&next, size) > max && !cur.is_empty() {
            lines.push(std::mem::take(&mut cur));
            cur = w.to_string();
        } else {
            cur = next;
        }
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Facts {
        Facts {
            made: "13 December 2026".into(),
            who: "Sam".into(),
            place: "Your ewe account (Nextcloud)".into(),
            server: Some("cloud.example.org".into()),
            account: Some("sam".into()),
            file: "ewe/safe/passwords.kdbx".into(),
        }
    }

    #[test]
    fn the_pdf_is_one_page_with_the_facts_and_no_password() {
        let p = pdf(&sample());
        let text = String::from_utf8_lossy(&p);
        assert!(text.starts_with("%PDF-1.4"));
        assert!(text.trim_end().ends_with("%%EOF"));
        assert_eq!(text.matches("/Type /Page ").count(), 1);
        for w in ["cloud.example.org", "ewe/safe/passwords.kdbx", "Master password", "Made 13 December 2026 for Sam"] {
            assert!(text.contains(w), "{w}");
        }
        // the em dash in WinAnsi, the xref pointing at the objects
        assert!(p.windows(4).any(|w| w == b"e \x97 "));
        let xref: usize = text
            .rsplit("startxref\n")
            .next()
            .and_then(|t| t.lines().next())
            .and_then(|n| n.parse().ok())
            .expect("startxref");
        // (on the bytes: the lossy text has wider stand-ins for the binary ones)
        assert!(p[xref..].starts_with(b"xref"));
    }

    #[test]
    fn a_kit_without_an_account_leaves_server_and_account_out() {
        let f = Facts {
            server: None,
            account: None,
            who: String::new(),
            place: "This computer only".into(),
            file: "/home/sam/.local/share/ewe/safe/passwords.kdbx".into(),
            ..sample()
        };
        let text = String::from_utf8_lossy(&pdf(&f)).into_owned();
        assert!(!text.contains("(Server)") && !text.contains("(Account)"));
        assert!(text.contains("(Made 13 December 2026)"));
    }

    /// `SAFE_KIT_PDF=<file> cargo test -- --ignored kit_pdf_to_a_file`: the
    /// sample kit as a file, to look at (`pdfinfo`, `pdftotext`, a viewer).
    #[test]
    #[ignore = "writes a file: run by hand"]
    fn kit_pdf_to_a_file() {
        if let Some(path) = std::env::var_os("SAFE_KIT_PDF") {
            std::fs::write(path, pdf(&sample())).unwrap();
        }
    }

    #[test]
    fn pdf_strings_escape_parentheses() {
        assert_eq!(pdf_string(r"a (b) \c"), r"a \(b\) \\c");
    }

    #[test]
    fn the_private_file_is_gone_from_its_folder_but_reads_back() {
        use std::io::Read;
        let dir = std::env::temp_dir().join(format!("safe-kit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut f = private_file(&dir, b"%PDF-1.4 test").unwrap();
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0, "unlinked at once");
        let mut s = String::new();
        f.read_to_string(&mut s).unwrap();
        assert_eq!(s, "%PDF-1.4 test");
        use std::os::unix::fs::MetadataExt;
        assert_eq!(f.metadata().unwrap().mode() & 0o777, 0o600);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_paragraph_wraps_inside_the_page() {
        let lines = wrap(OUTSIDE, 10.0, 483.0);
        assert!(lines.len() >= 2);
        assert!(lines.iter().all(|l| width(l, 10.0) <= 483.0));
        assert_eq!(lines.join(" "), OUTSIDE);
    }
}
