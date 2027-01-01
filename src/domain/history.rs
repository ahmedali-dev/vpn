//! What happened during a session, in the order it happened.
//!
//! The log tells support everything; this list tells the user the few things
//! that matter. It holds no addresses and no logins, only kinds and the names
//! the user gave to the servers.

use super::recovery::FailureCategory;
use std::collections::VecDeque;

/// Enough for a day with many interruptions, small enough to send each time.
const KEPT: usize = 40;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Happened {
    Connecting,
    Connected,
    /// A working connection ended by itself.
    Lost(FailureCategory),
    AttemptFailed(FailureCategory),
    /// Tested outside the tunnel: this part does not work.
    Outage(&'static str),
    ServerChanged,
    /// The attempts are used up and traffic stays blocked.
    Blocked,
    Stopped(FailureCategory),
    Disconnected,
}

impl Happened {
    pub fn kind(self) -> &'static str {
        match self {
            Self::Connecting => "connecting",
            Self::Connected => "connected",
            Self::Lost(_) => "lost",
            Self::AttemptFailed(_) => "failed",
            Self::Outage(_) => "outage",
            Self::ServerChanged => "server",
            Self::Blocked => "blocked",
            Self::Stopped(_) => "stopped",
            Self::Disconnected => "disconnected",
        }
    }

    /// The error code or the part that does not work, or "".
    pub fn detail(self) -> &'static str {
        match self {
            Self::Lost(category) | Self::AttemptFailed(category) | Self::Stopped(category) => {
                category.code()
            }
            Self::Outage(cause) => cause,
            _ => "",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub at: String,
    pub what: Happened,
    pub server: String,
    /// The same thing several times in a row is one entry.
    pub times: u32,
}

#[derive(Debug, Default)]
pub struct History {
    entries: VecDeque<Entry>,
    interruptions: u32,
}

impl History {
    /// `at` is the current time as text.
    pub fn add(&mut self, what: Happened, server: &str, at: String) {
        if matches!(what, Happened::Lost(_)) {
            self.interruptions += 1;
        }
        if let Some(last) = self.entries.back_mut()
            && last.what == what
            && last.server == server
        {
            last.at = at;
            last.times += 1;
            return;
        }
        if self.entries.len() == KEPT {
            self.entries.pop_front();
        }
        self.entries.push_back(Entry {
            at,
            what,
            server: server.into(),
            times: 1,
        });
    }

    pub fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.entries.iter()
    }

    /// How often a working connection was lost.
    pub fn interruptions(&self) -> u32 {
        self.interruptions
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeats_are_one_entry_and_only_lost_connections_count() {
        let mut history = History::default();
        let failed = Happened::AttemptFailed(FailureCategory::Connectivity);
        let lost = Happened::Lost(FailureCategory::Connectivity);
        for what in [Happened::Connected, lost, failed, failed, failed] {
            history.add(what, "Home", "now".into());
        }
        history.add(failed, "Backup", "later".into());
        let seen: Vec<_> = history
            .entries()
            .map(|e| (e.what.kind(), e.server.as_str(), e.times))
            .collect();
        assert_eq!(
            seen,
            [
                ("connected", "Home", 1),
                ("lost", "Home", 1),
                ("failed", "Home", 3),
                ("failed", "Backup", 1)
            ]
        );
        assert_eq!(history.interruptions(), 1);
    }

    #[test]
    fn old_entries_make_room() {
        let mut history = History::default();
        for n in 0..100 {
            history.add(Happened::Connecting, &n.to_string(), String::new());
        }
        assert_eq!(history.entries().count(), KEPT);
        assert_eq!(history.entries().last().unwrap().server, "99");
    }
}
