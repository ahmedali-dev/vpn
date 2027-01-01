//! When to leave a server that stays down, and where to go.

use super::recovery::FailureCategory;
use std::time::{Duration, Instant};

/// Failures in a row before another server is tried.
const FAILURES: u32 = 3;
/// A server that restarts quickly is worth waiting for.
const DOWN: Duration = Duration::from_secs(15);

/// The first server is the user's choice; the others are its backups.
#[derive(Debug)]
pub struct ServerSwitch {
    current: usize,
    failures: u32,
    down_since: Option<Instant>,
    /// Servers that refused the login, key or certificate this session.
    refused: Vec<bool>,
    /// Servers used since the last working connection.
    tried: Vec<bool>,
}

/// Why an attempt ended.
pub struct Ended {
    pub category: FailureCategory,
    /// Trying the same server again is useless.
    pub permanent: bool,
    /// This device has no internet, so no server can work.
    pub internet_down: bool,
    /// The user's attempt limit for this server is used up.
    pub exhausted: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Next {
    pub server: usize,
    /// Not used in this outage yet, so it deserves its own attempts.
    pub fresh: bool,
}

impl ServerSwitch {
    pub fn new(servers: usize) -> Self {
        let servers = servers.max(1);
        Self {
            current: 0,
            failures: 0,
            down_since: None,
            refused: vec![false; servers],
            tried: vec![false; servers],
        }
    }

    pub fn current(&self) -> usize {
        self.current
    }

    fn is_first_choice(&self) -> bool {
        self.current == 0 && !self.tried.iter().any(|tried| *tried)
    }

    /// Would a refused login end the session?
    pub fn refusal_is_final(&self) -> bool {
        self.is_first_choice() || self.peek().is_none()
    }

    /// The connection worked for a while.
    pub fn connected(&mut self) {
        self.failures = 0;
        self.down_since = None;
        self.tried.fill(false);
    }

    /// The server to use next, or None to stay with this one.
    pub fn failed(&mut self, ended: &Ended, now: Instant) -> Option<Next> {
        use FailureCategory::*;
        if ended.permanent {
            // Hiding a wrong password of the chosen server behind another
            // server would be confusing; a broken device setup follows along.
            if self.is_first_choice() || matches!(ended.category, Cleanup | Routing) {
                return None;
            }
            self.refused[self.current] = true;
            return self.advance();
        }
        if ended.internet_down {
            return None;
        }
        self.failures += 1;
        let since = *self.down_since.get_or_insert(now);
        let down = now.saturating_duration_since(since) >= DOWN;
        if ended.exhausted {
            return self.peek().filter(|next| next.fresh).and(self.advance());
        }
        if self.failures >= FAILURES && down {
            return self.advance();
        }
        None
    }

    fn peek(&self) -> Option<Next> {
        let count = self.refused.len();
        let server = (1..count)
            .map(|step| (self.current + step) % count)
            .find(|server| !self.refused[*server])?;
        Some(Next {
            server,
            fresh: !self.tried[server],
        })
    }

    fn advance(&mut self) -> Option<Next> {
        let next = self.peek()?;
        self.tried[self.current] = true;
        self.current = next.server;
        self.failures = 0;
        self.down_since = None;
        Some(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fault() -> Ended {
        Ended {
            category: FailureCategory::Connectivity,
            permanent: false,
            internet_down: false,
            exhausted: false,
        }
    }
    fn refused() -> Ended {
        Ended {
            category: FailureCategory::Authentication,
            permanent: true,
            ..fault()
        }
    }
    fn to(server: usize, fresh: bool) -> Option<Next> {
        Some(Next { server, fresh })
    }

    #[test]
    fn a_server_is_left_only_after_repeated_failures_over_time() {
        let now = Instant::now();
        let mut switch = ServerSwitch::new(3);
        for _ in 0..5 {
            assert_eq!(switch.failed(&fault(), now), None);
        }
        let later = now + DOWN;
        assert_eq!(switch.failed(&fault(), later), to(1, true));
        // The next server gets the same patience.
        assert_eq!(switch.failed(&fault(), later), None);
        switch.connected();
        assert_eq!(switch.current(), 1);
        assert_eq!(switch.failed(&fault(), later + DOWN), None);
    }

    #[test]
    fn a_refused_login_is_shown_for_the_choice_and_skipped_for_backups() {
        let now = Instant::now();
        let mut switch = ServerSwitch::new(3);
        assert_eq!(switch.failed(&refused(), now), None);
        for step in 0..3 {
            switch.failed(&fault(), now + DOWN * step);
        }
        assert_eq!(switch.current(), 1);
        assert_eq!(switch.failed(&refused(), now), to(2, true));
        assert_eq!(switch.failed(&refused(), now), to(0, false));
        // Every backup refused: nothing is left to try.
        assert_eq!(switch.failed(&refused(), now), None);
    }

    #[test]
    fn no_internet_is_not_the_servers_fault() {
        let now = Instant::now();
        let mut switch = ServerSwitch::new(2);
        let offline = Ended {
            internet_down: true,
            ..fault()
        };
        for step in 0..20 {
            assert_eq!(switch.failed(&offline, now + DOWN * step), None);
        }
    }

    #[test]
    fn the_attempt_limit_gives_each_server_one_turn() {
        let now = Instant::now();
        let mut switch = ServerSwitch::new(2);
        let limit = Ended {
            exhausted: true,
            ..fault()
        };
        assert_eq!(switch.failed(&limit, now), to(1, true));
        assert_eq!(switch.failed(&limit, now), None);
        assert_eq!(ServerSwitch::new(1).failed(&limit, now), None);
    }
}
