// SPDX-License-Identifier: MIT

use std::fmt::{self, Display};
use std::io;

use genetlink::{GenetlinkError, RawGenlMessage};
use netlink_packet_core::{DecodeError, EncodeError};
use netlink_packet_core::{ErrorMessage, NetlinkMessage, NetlinkPayload};
use netlink_packet_generic::GenlMessage;
use netlink_proto::NetlinkProtoError;

use crate::{Nl80211Attr, Nl80211KeyAttr, Nl80211Message, Nl80211RekeyData};

/// Kind of a [`Nl80211Error`].
///
/// This enum is `#[non_exhaustive]`, a `match` on it needs a wildcard arm.
/// Otherwise every new error kind would break the code of every user.
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
#[non_exhaustive]
pub enum ErrorKind {
    /// An internal invariant was violated.
    Bug,
    /// The kernel returned a netlink error message.
    NetlinkError,
    /// A request failed before a netlink error could be received.
    RequestFailed,
    /// A netlink message could not be decoded.
    DecodeError,
    /// A netlink message could not be encoded.
    EncodeError,
    /// The netlink socket failed with an I/O error.
    IoError,
    /// The caller supplied an invalid configuration or argument.
    InvalidInput,
    /// The requested object was not found.
    NotFound,
    /// A dump was interrupted or messages were lost; retry it.
    IncompleteDump,
}

impl Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Bug => "bug",
            Self::NetlinkError => "netlink_error",
            Self::RequestFailed => "request_failed",
            Self::DecodeError => "decode_error",
            Self::EncodeError => "encode_error",
            Self::IoError => "io_error",
            Self::InvalidInput => "invalid_input",
            Self::NotFound => "not_found",
            Self::IncompleteDump => "incomplete_dump",
        })
    }
}

/// Error returned by nl80211 requests, parsing and connection setup.
///
/// This enum is `#[non_exhaustive]`, a `match` on it needs a wildcard arm.
/// Use [`Self::kind()`] to classify an error without matching every variant.
#[derive(Debug)]
#[non_exhaustive]
pub enum Nl80211Error {
    /// Received a netlink message payload the request did not expect.
    UnexpectedMessage(NetlinkMessage<GenlMessage<Nl80211Message>>),
    /// Received an unexpected raw generic netlink message.
    UnexpectedRawMessage(NetlinkMessage<RawGenlMessage>),
    /// The kernel replied with a netlink error message.
    NetlinkError {
        /// The kernel error message with any echoed request removed.
        error: ErrorMessage,
        /// Redacted copy of the structured request which triggered the error.
        request: Option<Box<NetlinkMessage<GenlMessage<Nl80211Message>>>>,
    },
    /// A netlink request failed.
    RequestFailed(String),
    /// Failed to decode a netlink message.
    DecodeFailed(DecodeError),
    /// Failed to encode a netlink request.
    EncodeFailed(EncodeError),
    /// A netlink socket I/O operation failed.
    IoError(io::Error),
    /// The supplied configuration or argument is invalid.
    InvalidInput(String),
    /// The requested object was not found.
    NotFound(String),
    /// An internal bug was detected.
    Bug(String),
    /// The netlink dump was incomplete because messages were lost or the
    /// dump was inconsistent; the operation can be retried.
    IncompleteDump,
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
            Self::NetlinkError { error, request } => {
                write!(f, "Received a netlink error message {error}")?;
                if let Some(request) = request {
                    write!(f, ", request: {request:?}")?;
                }
                Ok(())
            }
            Self::RequestFailed(msg) => {
                write!(f, "A netlink request failed: {msg}")
            }
            Self::DecodeFailed(e) => {
                write!(f, "Failed to decode netlink package: {e}")
            }
            Self::EncodeFailed(e) => {
                write!(f, "Failed to encode netlink package: {e}")
            }
            Self::IoError(e) => write!(f, "Netlink I/O failed: {e}"),
            Self::InvalidInput(msg) => write!(f, "Invalid input: {msg}"),
            Self::NotFound(msg) => write!(f, "Not found: {msg}"),
            Self::Bug(msg) => write!(f, "A bug in this crate: {msg}"),
            Self::IncompleteDump => write!(
                f,
                "Netlink dump was incomplete or interrupted; retry the dump"
            ),
        }
    }
}

impl std::error::Error for Nl80211Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NetlinkError { error, .. } => Some(error),
            Self::DecodeFailed(err) => Some(err),
            Self::EncodeFailed(err) => Some(err),
            Self::IoError(err) => Some(err),
            _ => None,
        }
    }
}

impl From<GenetlinkError> for Nl80211Error {
    fn from(err: GenetlinkError) -> Self {
        Self::from_genetlink_error(err, None)
    }
}

impl From<io::Error> for Nl80211Error {
    fn from(err: io::Error) -> Self {
        Self::IoError(err)
    }
}

impl From<EncodeError> for Nl80211Error {
    fn from(err: EncodeError) -> Self {
        Self::EncodeFailed(err)
    }
}

impl From<DecodeError> for Nl80211Error {
    fn from(err: DecodeError) -> Self {
        Self::DecodeFailed(err)
    }
}

impl Nl80211Error {
    /// Return the high-level category of this error.
    pub fn kind(&self) -> ErrorKind {
        match self {
            Self::UnexpectedMessage(_) | Self::UnexpectedRawMessage(_) => {
                ErrorKind::Bug
            }
            Self::NetlinkError { .. } => ErrorKind::NetlinkError,
            Self::RequestFailed(_) => ErrorKind::RequestFailed,
            Self::DecodeFailed(_) => ErrorKind::DecodeError,
            Self::EncodeFailed(_) => ErrorKind::EncodeError,
            Self::IoError(_) => ErrorKind::IoError,
            Self::InvalidInput(_) => ErrorKind::InvalidInput,
            Self::NotFound(_) => ErrorKind::NotFound,
            Self::Bug(_) => ErrorKind::Bug,
            Self::IncompleteDump => ErrorKind::IncompleteDump,
        }
    }

    /// Return the redacted request that triggered a [`Self::NetlinkError`],
    /// when present.
    pub fn request(
        &self,
    ) -> Option<&NetlinkMessage<GenlMessage<Nl80211Message>>> {
        match self {
            Self::NetlinkError { request, .. } => request.as_deref(),
            _ => None,
        }
    }

    /// Return the unexpected nl80211 message stored by
    /// [`Self::UnexpectedMessage`].
    pub fn unexpected_message(
        &self,
    ) -> Option<&NetlinkMessage<GenlMessage<Nl80211Message>>> {
        match self {
            Self::UnexpectedMessage(msg) => Some(msg),
            _ => None,
        }
    }

    /// Return the unexpected raw generic-netlink message stored by
    /// [`Self::UnexpectedRawMessage`].
    pub fn unexpected_raw_message(
        &self,
    ) -> Option<&NetlinkMessage<RawGenlMessage>> {
        match self {
            Self::UnexpectedRawMessage(msg) => Some(msg),
            _ => None,
        }
    }

    /// Create an [`Self::InvalidInput`] error.
    pub fn invalid_input(msg: impl Into<String>) -> Self {
        Self::InvalidInput(msg.into())
    }

    pub(crate) fn from_genetlink_error(
        err: GenetlinkError,
        request: Option<&NetlinkMessage<GenlMessage<Nl80211Message>>>,
    ) -> Self {
        match err {
            GenetlinkError::NetlinkError(err) => {
                Self::from_netlink_error(err, request)
            }
            GenetlinkError::DecodeError(err) => Self::DecodeFailed(err),
            GenetlinkError::EncodeError(err) => Self::EncodeFailed(err),
            GenetlinkError::ProtocolError(NetlinkProtoError::SocketIo(err)) => {
                Self::IoError(err)
            }
            GenetlinkError::ProtocolError(NetlinkProtoError::Decode(err)) => {
                Self::DecodeFailed(err)
            }
            GenetlinkError::ProtocolError(NetlinkProtoError::Encode(err)) => {
                Self::EncodeFailed(err)
            }
            GenetlinkError::MulticastGroupNotFound { family, group } => {
                Self::NotFound(format!(
                    "multicast group '{group}' of generic netlink family \
                     '{family}'"
                ))
            }
            err => Self::RequestFailed(err.to_string()),
        }
    }

    pub(crate) fn from_netlink_error(
        mut err: ErrorMessage,
        request: Option<&NetlinkMessage<GenlMessage<Nl80211Message>>>,
    ) -> Self {
        err.original_request.clear();
        let request = request.cloned().map(|mut msg| {
            redact_message(&mut msg);
            Box::new(msg)
        });
        Self::NetlinkError {
            error: err,
            request,
        }
    }

    pub(crate) fn from_unexpected_message(
        mut msg: NetlinkMessage<GenlMessage<Nl80211Message>>,
    ) -> Self {
        redact_message(&mut msg);
        Self::UnexpectedMessage(msg)
    }

    pub(crate) fn from_unexpected_raw_message(
        mut msg: NetlinkMessage<RawGenlMessage>,
    ) -> Self {
        redact_raw_message(&mut msg);
        Self::UnexpectedRawMessage(msg)
    }
}

fn redact_message(msg: &mut NetlinkMessage<GenlMessage<Nl80211Message>>) {
    match &mut msg.payload {
        NetlinkPayload::InnerMessage(genl_msg) => {
            redact_attributes(&mut genl_msg.payload.attributes);
        }
        NetlinkPayload::Error(err) => err.original_request.clear(),
        NetlinkPayload::Overrun(bytes) => bytes.clear(),
        _ => (),
    }
}

fn redact_raw_message(msg: &mut NetlinkMessage<RawGenlMessage>) {
    match &mut msg.payload {
        NetlinkPayload::InnerMessage(raw_genl_msg) => {
            // Raw bytes cannot be redacted reliably.
            raw_genl_msg.payload.clear();
        }
        NetlinkPayload::Error(err) => err.original_request.clear(),
        NetlinkPayload::Overrun(bytes) => bytes.clear(),
        _ => (),
    }
}

fn redact_attributes(attrs: &mut Vec<Nl80211Attr>) {
    attrs.retain(|attr| !matches!(attr, Nl80211Attr::Other(_)));
    for attr in attrs {
        match attr {
            Nl80211Attr::AuthData(data)
            | Nl80211Attr::Frame(data)
            | Nl80211Attr::Pmk(data)
            | Nl80211Attr::VendorData(data) => data.fill(0),
            Nl80211Attr::Pmkid(pmkid) => pmkid.0.fill(0),
            Nl80211Attr::Key(subattrs) => redact_key_attributes(subattrs),
            Nl80211Attr::RekeyData(subattrs) => {
                redact_rekey_data(subattrs);
            }
            _ => (),
        }
    }
}

fn redact_key_attributes(attrs: &mut Vec<Nl80211KeyAttr>) {
    attrs.retain(|attr| !matches!(attr, Nl80211KeyAttr::Other(_)));
    for attr in attrs {
        match attr {
            Nl80211KeyAttr::Data(data) | Nl80211KeyAttr::Seq(data) => {
                data.fill(0);
            }
            _ => (),
        }
    }
}

fn redact_rekey_data(attrs: &mut Vec<Nl80211RekeyData>) {
    attrs.retain(|attr| !matches!(attr, Nl80211RekeyData::Other(_)));
    for attr in attrs {
        match attr {
            Nl80211RekeyData::Kek(data) | Nl80211RekeyData::Kck(data) => {
                data.fill(0);
            }
            _ => (),
        }
    }
}

#[cfg(test)]
mod tests {
    use genetlink::{GenetlinkError, RawGenlMessage};
    use netlink_packet_core::{
        EncodeError, ErrorMessage, NetlinkHeader, NetlinkMessage,
        NetlinkPayload,
    };
    use netlink_packet_generic::GenlMessage;

    use super::{ErrorKind, Nl80211Error};
    use crate::{
        Ieee80211Pmkid, Nl80211Attr, Nl80211Command, Nl80211KeyAttr,
        Nl80211Message, Nl80211RekeyData,
    };

    #[test]
    fn display_includes_request_failure_message() {
        let err = Nl80211Error::RequestFailed("connection closed".to_string());

        assert_eq!(
            "A netlink request failed: connection closed",
            err.to_string()
        );
        assert_eq!(err.kind(), ErrorKind::RequestFailed);
    }

    #[test]
    fn display_includes_bug_message() {
        let err = Nl80211Error::Bug("invalid reply state".to_string());

        assert_eq!("A bug in this crate: invalid reply state", err.to_string());
        assert_eq!(err.kind(), ErrorKind::Bug);
    }

    #[test]
    fn invalid_input_error_reports_kind() {
        let err = Nl80211Error::invalid_input("missing SSID");

        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!("Invalid input: missing SSID", err.to_string());
    }

    #[test]
    fn error_kind_display() {
        for (kind, name) in [
            (ErrorKind::Bug, "bug"),
            (ErrorKind::NetlinkError, "netlink_error"),
            (ErrorKind::RequestFailed, "request_failed"),
            (ErrorKind::DecodeError, "decode_error"),
            (ErrorKind::EncodeError, "encode_error"),
            (ErrorKind::IoError, "io_error"),
            (ErrorKind::InvalidInput, "invalid_input"),
            (ErrorKind::NotFound, "not_found"),
            (ErrorKind::IncompleteDump, "incomplete_dump"),
        ] {
            assert_eq!(name, kind.to_string());
        }
    }

    #[test]
    fn display_names_incomplete_dump_correctly() {
        let error = Nl80211Error::IncompleteDump;
        assert!(error.to_string().contains("retry"));
        assert_eq!(error.kind(), ErrorKind::IncompleteDump);
    }

    #[test]
    fn genetlink_socket_errors_use_io_error() {
        let err = Nl80211Error::from(GenetlinkError::from(
            std::io::Error::from_raw_os_error(13),
        ));

        assert_eq!(err.kind(), ErrorKind::IoError);
        let Nl80211Error::IoError(err) = err else {
            panic!("unexpected error variant")
        };
        assert_eq!(Some(13), err.raw_os_error());
    }

    #[test]
    fn genetlink_missing_multicast_group_uses_not_found() {
        let err = Nl80211Error::from(GenetlinkError::MulticastGroupNotFound {
            family: "nl80211".to_string(),
            group: "config".to_string(),
        });

        assert_eq!(err.kind(), ErrorKind::NotFound);
        let Nl80211Error::NotFound(msg) = err else {
            panic!("unexpected error variant")
        };
        assert!(msg.contains("config"));
        assert!(msg.contains("nl80211"));
    }

    #[test]
    fn genetlink_encode_errors_preserve_kind() {
        let err = Nl80211Error::from(GenetlinkError::EncodeError(
            EncodeError::too_large("attribute"),
        ));

        assert_eq!(err.kind(), ErrorKind::EncodeError);
        assert!(matches!(err, Nl80211Error::EncodeFailed(_)));
    }

    #[test]
    fn unexpected_message_redacts_secrets() {
        let msg = Nl80211Message::new(
            Nl80211Command::NewKey,
            vec![
                Nl80211Attr::Key(vec![
                    Nl80211KeyAttr::Data(vec![0x11; 16]),
                    Nl80211KeyAttr::Seq(vec![0x22; 6]),
                ]),
                Nl80211Attr::RekeyData(vec![
                    Nl80211RekeyData::Kek(vec![0x33; 16]),
                    Nl80211RekeyData::Kck(vec![0x44; 16]),
                ]),
                Nl80211Attr::AuthData(vec![0x55; 16]),
                Nl80211Attr::Frame(vec![0x66; 32]),
                Nl80211Attr::VendorData(vec![0x77; 16]),
                Nl80211Attr::Pmk(vec![0x88; 32]),
                Nl80211Attr::Pmkid(Ieee80211Pmkid([0x99; 16])),
            ],
        );
        let err = Nl80211Error::from_unexpected_message(NetlinkMessage::from(
            GenlMessage::from_payload(msg),
        ));

        let report = format!("{err:?}");
        assert!(!report.contains("17, 17, 17"));
        assert!(!report.contains("153, 153, 153"));
        assert!(err.unexpected_message().is_some());
        assert!(err.request().is_none());
        assert!(err.unexpected_raw_message().is_none());

        let Nl80211Error::UnexpectedMessage(msg) = err else {
            panic!("unexpected error variant")
        };
        let NetlinkPayload::InnerMessage(msg) = msg.payload else {
            panic!("unexpected payload")
        };
        for attr in msg.payload.attributes {
            match attr {
                Nl80211Attr::Key(attrs) => {
                    for attr in attrs {
                        match attr {
                            Nl80211KeyAttr::Data(data)
                            | Nl80211KeyAttr::Seq(data) => {
                                assert!(data.iter().all(|byte| *byte == 0));
                            }
                            other => {
                                panic!("unexpected key attribute {other:?}")
                            }
                        }
                    }
                }
                Nl80211Attr::RekeyData(attrs) => {
                    for attr in attrs {
                        match attr {
                            Nl80211RekeyData::Kek(data)
                            | Nl80211RekeyData::Kck(data) => {
                                assert!(data.iter().all(|byte| *byte == 0));
                            }
                            other => {
                                panic!("unexpected rekey attribute {other:?}")
                            }
                        }
                    }
                }
                Nl80211Attr::AuthData(data)
                | Nl80211Attr::Frame(data)
                | Nl80211Attr::VendorData(data)
                | Nl80211Attr::Pmk(data) => {
                    assert!(data.iter().all(|byte| *byte == 0));
                }
                Nl80211Attr::Pmkid(pmkid) => {
                    assert!(pmkid.0.iter().all(|byte| *byte == 0));
                }
                other => panic!("unexpected attribute {other:?}"),
            }
        }
    }

    #[test]
    fn netlink_error_drops_echo_and_retains_redacted_request() {
        let mut error = ErrorMessage::default();
        error.original_request = vec![0xaa; 32];
        let request = Nl80211Message::new(
            Nl80211Command::NewKey,
            vec![Nl80211Attr::Key(vec![Nl80211KeyAttr::Data(vec![0x11; 16])])],
        );
        let request_msg =
            NetlinkMessage::from(GenlMessage::from_payload(request));

        let err = Nl80211Error::from_netlink_error(error, Some(&request_msg));
        assert!(err.request().is_some());
        assert!(err.unexpected_message().is_none());
        assert!(err.unexpected_raw_message().is_none());
        let Nl80211Error::NetlinkError {
            error: stored,
            request: stored_request,
        } = err
        else {
            panic!("unexpected error variant")
        };

        assert!(stored.original_request.is_empty());
        let stored_request = stored_request.expect("request not retained");
        let report = format!("{stored_request:?}");
        assert!(!report.contains("17, 17, 17"));
    }

    #[test]
    fn unexpected_raw_message_clears_overrun_data() {
        let msg = NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::<RawGenlMessage>::Overrun(vec![0xaa; 32]),
        );

        let err = Nl80211Error::from_unexpected_raw_message(msg);
        assert!(err.unexpected_raw_message().is_some());
        assert!(err.request().is_none());
        assert!(err.unexpected_message().is_none());
        let Nl80211Error::UnexpectedRawMessage(msg) = err else {
            panic!("unexpected error variant")
        };
        let NetlinkPayload::Overrun(bytes) = msg.payload else {
            panic!("unexpected payload")
        };

        assert!(bytes.is_empty());
    }
    #[test]
    fn decode_conversion_and_error_sources() {
        let err = Nl80211Error::from(netlink_packet_core::DecodeError::from(
            "bad decode",
        ));
        assert_eq!(err.kind(), ErrorKind::DecodeError);
        assert!(std::error::Error::source(&err).is_some());

        let err = Nl80211Error::from(std::io::Error::other("io failure"));
        assert_eq!(err.kind(), ErrorKind::IoError);
        assert!(std::error::Error::source(&err).is_some());

        let err = Nl80211Error::RequestFailed("failed".to_string());
        assert!(std::error::Error::source(&err).is_none());
    }
}
