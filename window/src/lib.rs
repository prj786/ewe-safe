//! Safe's window on libewe (docs/SAFE-LIBEWE.md): the main window
//! (the binary `ewe-safe-app`, app id `ewe-safe`) and the compact prompts
//! (`--unlock`, `--confirm`, `--approve`: app id `ewe-safe-unlock`), one
//! binary.
//!
//! - [`back`]: every protocol verb the window uses, typed, over one
//!   transport (the daemon through `safe_client`, or the demo); the daemon's
//!   events; the window's desktop tools.
//! - [`secret`]: [`secret::Secret`], how the window holds a secret.
//! - [`app`]: [`app::Safe`], the state and the frame; the two libewe apps
//!   [`app::Window`] and [`app::Prompt`].
//! - [`cx`]: what every screen shares (safe.svelte.js + ui.svelte.js).
//! - [`screens`]: one module per screen, registered once.
//! - [`parts`]: the rail, the item detail, the small shared looks.
//! - [`demo`]: the dev mock's answers (`--shot=` scenes, tests).

pub mod app;
pub mod back;
pub mod countries;
pub mod cx;
pub mod demo;
pub mod format;
pub mod launch;
pub mod parts;
pub mod screens;
pub mod secret;
pub mod trace;

pub use app::{Message, Prompt, Safe, Window};
