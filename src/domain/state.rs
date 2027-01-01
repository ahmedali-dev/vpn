//! The states of a connection, and the moves between them.

/// What the window shows. The names are part of the control API.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionState {
    Disconnected,
    Connecting,
    /// Connected to the server; the strict tests are still running.
    Verifying,
    Connected,
    /// Trying again after a failure.
    Reconnecting,
    Stopping,
    Error,
}

impl ConnectionState {
    pub const ALL: [Self; 7] = [
        Self::Disconnected,
        Self::Connecting,
        Self::Verifying,
        Self::Connected,
        Self::Reconnecting,
        Self::Stopping,
        Self::Error,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Disconnected => "disconnected",
            Self::Connecting => "connecting",
            Self::Verifying => "verifying",
            Self::Connected => "connected",
            Self::Reconnecting => "reconnecting",
            Self::Stopping => "stopping",
            Self::Error => "error",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|state| state.name() == name)
    }

    /// Is this move part of a normal session?
    pub fn may_become(self, next: Self) -> bool {
        use ConnectionState::*;
        match next {
            _ if next == self => true,
            // A user can disconnect, and a session can fail, at any time.
            Disconnected | Stopping | Error => true,
            Connecting => matches!(self, Disconnected | Error),
            Verifying => matches!(self, Connecting | Reconnecting),
            Connected => matches!(self, Connecting | Verifying | Reconnecting),
            Reconnecting => matches!(self, Connecting | Verifying | Connected),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ConnectionState::{self, *};

    #[test]
    fn names_are_unique_and_read_back() {
        for state in ConnectionState::ALL {
            assert_eq!(ConnectionState::from_name(state.name()), Some(state));
        }
        assert_eq!(ConnectionState::from_name("unknown"), None);
    }

    #[test]
    fn a_session_cannot_skip_connecting() {
        assert!(!Disconnected.may_become(Connected));
        assert!(!Stopping.may_become(Connected));
        assert!(!Stopping.may_become(Reconnecting));
        assert!(!Connected.may_become(Connecting));
        for state in [Connecting, Verifying, Connected, Reconnecting] {
            assert!(state.may_become(Stopping));
            assert!(state.may_become(Error));
            assert!(state.may_become(Reconnecting));
        }
    }
}
