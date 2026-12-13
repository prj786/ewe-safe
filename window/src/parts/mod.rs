//! The pieces screens are made of: the rail ([`rail`], Sidenav.svelte), an
//! item ([`detail`], ItemDetail.svelte), and the small shared looks
//! ([`kit`]). A phase-2 slice keeps its own components inside its screen's
//! directory module (`screens/edit/…`), so this file doesn't change.

pub mod detail;
pub mod kit;
pub mod rail;
