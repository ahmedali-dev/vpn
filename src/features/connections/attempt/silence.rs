//! Speaks up when a running WireGuard download goes silent.
//!
//! A client that only receives sends nothing after a cut, for up to 15
//! seconds. If its address changed meanwhile (new Wi-Fi, router or mobile
//! cell), the server keeps sending to the old one and doubles its own wait
//! after every miss. One small packet a second shows the new address at once.

use crate::features::connections::health::ask_through_tunnel;
use crate::features::connections::status::Reporter;
use std::net::IpAddr;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// Received in one second by something that is really loading.
const LOADING: u64 = 8 * 1024;
/// Questions per silence; later the connection checks take over.
const QUESTIONS: u8 = 60;

#[derive(Default)]
struct Silence {
    total: u64,
    left: u8,
    asked: bool,
}

impl Silence {
    /// Takes the bytes received so far, once a second. True to ask now.
    fn ask(&mut self, total: u64) -> bool {
        let moved = total.saturating_sub(self.total);
        self.total = total;
        if moved >= LOADING {
            (self.left, self.asked) = (QUESTIONS, false);
        } else if moved > 0 && self.asked {
            self.left = 0; // the answer: the tunnel works, nothing is loading
        }
        if moved > 0 || self.left == 0 {
            return false;
        }
        self.left -= 1;
        self.asked = true;
        true
    }
}

pub(super) async fn end_silence(
    report: Reporter,
    cancel: CancellationToken,
    port: u16,
    target: IpAddr,
) {
    let mut silence = Silence::default();
    let mut second = tokio::time::interval(Duration::from_secs(1));
    second.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Kept until the next question, because closing it drops the answer.
    let mut _open = None;
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = second.tick() => {}
        }
        _open = match report.download_bytes() {
            Some(total) if silence.ask(total) => ask_through_tunnel(port, target).await,
            _ => None,
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asks_only_while_a_download_is_silent() {
        let mut silence = Silence::default();
        assert!(!silence.ask(0), "nothing was loading");
        assert!(!silence.ask(500), "a few bytes are not a download");
        assert!(!silence.ask(500));
        // A download that is cut in the middle of a second.
        assert!(!silence.ask(1_000_000));
        assert!(!silence.ask(1_001_000));
        assert!(silence.ask(1_001_000));
        assert!(silence.ask(1_001_000));
        // It goes on, and is cut again.
        assert!(!silence.ask(2_000_000));
        assert!(silence.ask(2_000_000));
        // Only the answer came back: the download was simply finished.
        assert!(!silence.ask(2_000_100));
        assert!(!silence.ask(2_000_100));
    }

    #[test]
    fn gives_up_after_a_minute() {
        let mut silence = Silence::default();
        silence.ask(1_000_000);
        let asked = (0..200).filter(|_| silence.ask(1_000_000)).count();
        assert_eq!(asked, usize::from(QUESTIONS));
    }
}
