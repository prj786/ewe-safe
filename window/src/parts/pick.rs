//! The file chooser (`tauri-plugin-dialog`'s place: the XDG desktop portal,
//! ewe's picker), one door for every screen: Import's export file, Setup's
//! safe file, Add a key file. **Only the session's window opens the
//! portal**: the demo answers the dev mock's path, and a stand-in or a
//! sandboxed daemon (the tests) gets no answer at all — no test ever opens a
//! dialog on the desktop.

use ewe::prelude::*;

use crate::app::Message;
use crate::cx::Cx;

/// What a file is for: the portal's title, filter and first folder, the
/// dev mock's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pick {
    Kdbx,
    Onepux,
    Csv,
    /// A private SSH key: no filter, starts in `~/.ssh`.
    SshKey,
}

impl Pick {
    fn request(self) -> ewe::dialog::OpenRequest {
        let filter = |name: &str, glob: &str| ewe::dialog::FileFilter::new(name).glob(glob);
        match self {
            Pick::Kdbx => {
                ewe::dialog::OpenRequest::default().filter(filter("KeePass files", "*.kdbx"))
            }
            Pick::Onepux => ewe::dialog::OpenRequest::default()
                .filter(filter("1Password export files", "*.1pux")),
            Pick::Csv => ewe::dialog::OpenRequest::default().filter(filter("CSV files", "*.csv")),
            Pick::SshKey => ewe::dialog::OpenRequest {
                title: "Choose the private key".into(),
                current_folder: std::env::var_os("HOME")
                    .map(|h| std::path::PathBuf::from(h).join(".ssh")),
                ..ewe::dialog::OpenRequest::default()
            },
        }
    }

    /// The dev mock's answer.
    fn mock(self) -> &'static str {
        match self {
            Pick::Kdbx => "/home/sam/Downloads/1PasswordExport.kdbx",
            Pick::Onepux => "/home/sam/Downloads/1PasswordExport.1pux",
            Pick::Csv => "/home/sam/Downloads/1PasswordExport.csv",
            Pick::SshKey => "/home/sam/.ssh/id_ed25519",
        }
    }
}

/// Ask for one file; `done` gets its path, or `None` when the chooser was
/// closed. A scene gets the dev mock's path at once; a test, nothing.
pub fn pick(
    cx: &Cx,
    what: Pick,
    done: impl Fn(Option<String>) -> Message + Send + 'static,
) -> Task<Message> {
    if cx.demo {
        return Task::done(done(Some(what.mock().to_string())));
    }
    if cx.api.events() != Some(None) {
        return Task::none();
    }
    ewe::dialog::open_file(what.request()).map(move |p| {
        done(
            p.and_then(|v| v.into_iter().next())
                .map(|p| p.to_string_lossy().into_owned()),
        )
    })
}
