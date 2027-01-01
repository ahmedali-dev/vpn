//! Verified SSH/TLS transport service.
//!
//! Builds upstream proxy/payload transports, enforces TLS policy and SSH host-key trust, then authenticates SSH.

use tokio::io::AsyncRead;
use tokio::io::AsyncWrite;
pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}
pub type BoxStream = Box<dyn Stream>;
pub fn authority(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

mod tls;
pub use tls::certificate_pin;
pub use tls::resolve_pin;
pub use tls::resolve_pin_candidates;
pub use tls::tls;
mod greeting;
pub use greeting::greet_before_handshakes;
mod first_words;
mod http_proxy;
pub use http_proxy::expand_payload;
pub use http_proxy::http_connect;
mod ssh;
pub use ssh::HostVerifier;
pub use ssh::SUSPECT_REPLACEMENT_GRACE;
pub use ssh::SshSession;
pub use ssh::authenticate;
pub use ssh::connect_candidates;
pub use ssh::connect_ssh;
pub use ssh::connect_ssh_logged;
pub use ssh::connect_ssh_pool_logged;
pub use ssh::enable_tcp_keepalive;
pub use ssh::pick_least_loaded;
pub use ssh::race_connect;
pub use ssh::record_channel_rate;
pub use ssh::ssh_preferred;
pub use ssh::ssh_transport;
pub use ssh::{ChannelLoadGuard, SshPool};
