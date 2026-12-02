// SPDX-License-Identifier: MIT

use std::fmt::{self, Display};

use genetlink::{GenetlinkError, RawGenlMessage};
use netlink_packet_core::DecodeError;
use netlink_packet_core::{ErrorMessage, NetlinkMessage};
use netlink_packet_generic::GenlMessage;

use crate::Nl80211Message;

#[derive(Debug)]
pub enum Nl80211Error {
    UnexpectedMessage(NetlinkMessage<GenlMessage<Nl80211Message>>),
    UnexpectedRawMessage(NetlinkMessage<RawGenlMessage>),
    NetlinkError(ErrorMessage),
    RequestFailed(String),
    DecodeFailed(DecodeError),
    Bug(String),
}

impl Display for Nl80211Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedMessage(msg) => {
                write!(f, "Received an unexpected message {msg:?}")
            }
            Self::UnexpectedRawMessage(msg) => {
                write!(f, "Received an unexpected raw message {msg:?}")
            }
            Self::NetlinkError(msg) => {
                write!(f, "Received a netlink error message {msg}")
            }
            Self::RequestFailed(msg) => {
                write!(f, "A netlink request failed: {msg}")
            }
            Self::DecodeFailed(e) => {
                write!(f, "Failed to decode netlink package: {e}")
            }
            Self::Bug(msg) => write!(f, "A bug in this crate: {msg}"),
        }
    }
}

impl std::error::Error for Nl80211Error {}
impl From<GenetlinkError> for Nl80211Error {
    fn from(err: GenetlinkError) -> Self {
        match err {
            GenetlinkError::NetlinkError(err) => Self::NetlinkError(err),
            GenetlinkError::DecodeError(err) => Self::DecodeFailed(err),
            err => Self::RequestFailed(err.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Nl80211Error;

    #[test]
    fn display_includes_request_failure_message() {
        let err = Nl80211Error::RequestFailed("connection closed".to_string());

        assert_eq!(
            "A netlink request failed: connection closed",
            err.to_string()
        );
    }

    #[test]
    fn display_includes_bug_message() {
        let err = Nl80211Error::Bug("invalid reply state".to_string());

        assert_eq!("A bug in this crate: invalid reply state", err.to_string());
    }
}
