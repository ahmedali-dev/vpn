//! Connection business orchestration.
//!
//! Module index only: follow session -> preparation -> orchestrator -> attempt. Each service declares its dependencies explicitly; public compatibility exports are listed below.

mod attempt;
mod core_logs;
mod dns_forwarder;
mod endpoint_latency;
mod forwarding;
mod handover;
mod health;
mod held_lookup;
mod orchestrator;
mod outage;
mod pac;
mod preparation;
pub mod server;
pub mod server_check;
mod session;
mod status;
mod target;
mod tun_hold;
mod tun_ownership;
mod upkeep;
pub use crate::infrastructure::privileges::is_admin;
pub use forwarding::SocksParse;
pub use forwarding::parse_socks_greeting;
pub use forwarding::parse_socks_request;
pub use forwarding::socks_reply_code;
pub use forwarding::socks_reply_code_for_reason;
pub use health::has_split_policy;
pub use health::verify;
pub use pac::pac_script;
pub use session::Session;
pub use status::Reporter;
pub use status::Status;
pub use status::{lock_poison_tolerant, read_poison_tolerant, write_poison_tolerant};
#[cfg(test)]
mod tests;
