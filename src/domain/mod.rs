//! Rules without input or output: no network, files, processes or window.
//!
//! Everything here is decided from its arguments, so it can be tested without
//! a server. `tests/architecture.rs` checks that nothing else is imported.

pub mod health;
pub mod history;
pub mod recovery;
pub mod server_switch;
pub mod state;
