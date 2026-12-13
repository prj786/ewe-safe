//! The pieces screens are made of: the rail ([`rail`], Sidenav.svelte), an
//! item ([`detail`], ItemDetail.svelte), and the small shared looks
//! ([`kit`]). A slice's own components go in a module of their own here
//! (`parts/<slice>/…`), registered in this file at the end of the phase.

pub mod detail;
pub mod kit;
pub mod rail;
