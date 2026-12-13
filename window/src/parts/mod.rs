//! The pieces screens are made of, one copy each: the rail ([`rail`],
//! Sidenav.svelte), an item ([`detail`], ItemDetail.svelte), the shared looks
//! ([`kit`]: text, the stage, a page and its sections, alerts, the choice
//! card, the strength meter …), what sits over the window ([`layer`]:
//! Sheet.svelte, the Esc catcher, a focus inside a sheet), a form's sticky
//! foot ([`form`]) and the portal's file chooser ([`pick`]). A look only one
//! screen draws stays in that screen's module (`screens/ssh/look.rs`,
//! `screens/edit/view.rs`).

pub mod detail;
pub mod form;
pub mod kit;
pub mod layer;
pub mod pick;
pub mod rail;
