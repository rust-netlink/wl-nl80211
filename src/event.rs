// SPDX-License-Identifier: MIT

use genetlink::RawGenlMessage;
use netlink_packet_core::{NetlinkMessage, NetlinkPayload, Parseable};

use crate::{
    ETH_ALEN, Ieee80211AkmSuite, Ieee80211AssocRespFrame, Ieee80211AuthFrame,
    Ieee80211EapolFrame, Ieee80211Frame, Ieee80211ReasonCode,
    Ieee80211StatusCode, Nl80211Attr, Nl80211Command, Nl80211CqmAttr,
    Nl80211Error, Nl80211ExternalAuthAction, Nl80211Message, Nl80211RadarEvent,
    Nl80211RekeyData, Nl80211Ssid, Nl80211WowlanTrigger,
};

/// `NL80211_CMD_AUTHENTICATE` event.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211EventAuthenticated {
    /// The authentication result status.
    pub status: Ieee80211StatusCode,
    /// The full 802.11 authentication frame, parsed, when the kernel
    /// delivered one (SAE exchanges).
    pub frame: Option<Ieee80211AuthFrame>,
    /// Whether the kernel reported that the authentication attempt timed
    /// out (`NL80211_ATTR_TIMED_OUT`).
    ///
    /// On a timeout there is no `NL80211_ATTR_FRAME` and no
    /// `NL80211_ATTR_STATUS_CODE`; `status` is then set to
    /// [`Ieee80211StatusCode::UnspecifiedFailure`]. Consumers must check
    /// this flag before treating `status` as an AP result.
    pub timed_out: bool,
}

/// `NL80211_CMD_ASSOCIATE` event.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211EventAssociated {
    /// The association result status.
    pub status: Ieee80211StatusCode,
    /// Information elements from the Association Response frame.
    pub ies: Option<Vec<u8>>,
    /// Whether the kernel reported that the association attempt timed out
    /// (`NL80211_ATTR_TIMED_OUT`).
    ///
    /// On a timeout there is no `NL80211_ATTR_FRAME` and no
    /// `NL80211_ATTR_STATUS_CODE`; `status` is then set to
    /// [`Ieee80211StatusCode::UnspecifiedFailure`]. Consumers must check
    /// this flag before treating `status` as an AP result.
    pub timed_out: bool,
}

/// `NL80211_CMD_CONNECT` event.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211EventConnectResult {
    /// The connection result status.
    pub status: Ieee80211StatusCode,
    /// Whether the kernel reported that the connection attempt timed out
    /// (`NL80211_ATTR_TIMED_OUT`).
    pub timed_out: bool,
    /// Driver-reported reason for a connection timeout
    /// (`NL80211_ATTR_TIMEOUT_REASON`).
    pub timeout_reason: Option<u32>,
    /// (Re)association request information elements as sent out by the
    /// card (`NL80211_ATTR_REQ_IE`). Use
    /// [`crate::Ieee80211Elements::parse()`] to parse the raw octets.
    pub req_ie: Option<Vec<u8>>,
    /// (Re)association response information elements as sent by the
    /// peer (`NL80211_ATTR_RESP_IE`). Use
    /// [`crate::Ieee80211Elements::parse()`] to parse the raw octets.
    pub resp_ie: Option<Vec<u8>>,
}

/// `NL80211_CMD_SET_REKEY_OFFLOAD` notification.
///
/// The driver/firmware completed a GTK rekey on its own (GTK rekey
/// offload during WoWLAN suspend) and reports the BSSID and the replay
/// counter it used, so the supplicant can keep its replay counter state
/// in sync with the device.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211EventRekeyOffload {
    /// BSSID of the AP the GTK was rekeyed with.
    pub bssid: [u8; ETH_ALEN],
    /// Replay counter used by the driver/firmware.
    pub replay_ctr: [u8; 8],
}

/// `NL80211_CMD_EXTERNAL_AUTH` event.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211EventExternalAuth {
    /// Whether userspace should start or abort external authentication.
    pub action: Option<Nl80211ExternalAuthAction>,
    /// SSID being authenticated.
    pub ssid: Option<Nl80211Ssid>,
    /// BSSID of the peer.
    pub bssid: Option<[u8; ETH_ALEN]>,
    /// AKM suites advertised for the authentication.
    pub akm_suites: Vec<Ieee80211AkmSuite>,
    /// AP MLD address for Multi-Link Operation.
    pub mld_address: Option<[u8; ETH_ALEN]>,
    /// The original message, including attributes this crate does not model.
    pub message: Nl80211Message,
}

/// `NL80211_CMD_DISCONNECT` event.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211EventDisconnect {
    /// IEEE 802.11 reason code.
    pub reason: Ieee80211ReasonCode,
    /// Whether the AP initiated the disconnect
    /// (`NL80211_ATTR_DISCONNECTED_BY_AP`).
    pub from_ap: bool,
}

/// A scheduled scan start, results or stop notification.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211EventSchedScan {
    /// Request ID (`NL80211_ATTR_COOKIE`) identifying the scheduled scan,
    /// when supplied by the kernel. Zero is a valid ID.
    pub cookie: Option<u64>,
}

/// `NL80211_CMD_RADAR_DETECT` notification.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211EventRadarDetect {
    /// Frequency in MHz.
    pub freq: u32,
    /// Radar event type.
    pub event: Nl80211RadarEvent,
}

/// `NL80211_CMD_REG_CHANGE` notification.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211EventRegChange {
    /// New regulatory country code, when present.
    pub alpha2: Option<[u8; 2]>,
}

/// `NL80211_CMD_WIPHY_REG_CHANGE` notification. The affected wiphy is
/// always present in [`Nl80211EventContext::wiphy`].
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211EventWiphyRegChange {
    /// New regulatory country code, when present.
    pub alpha2: Option<[u8; 2]>,
}

/// `NL80211_CMD_DEL_STATION` notification.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211EventStationDeleted {
    /// Deleted station MAC address.
    pub mac: [u8; ETH_ALEN],
}

/// `NL80211_CMD_LINKS_REMOVED` notification during Multi-Link reconfiguration.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211EventLinksRemoved {
    /// IDs of the removed links (`NL80211_ATTR_MLO_LINK_ID`).
    pub link_ids: Vec<u8>,
}

/// `NL80211_CMD_ASSOC_MLO_RECONF` event reporting the result of adding
/// links to an MLO association.
///
/// Removed links are reported separately through
/// [`Nl80211EventKind::LinksRemoved`].
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211EventAssocMloReconf {
    /// The MLO Reconfiguration Response frame
    /// (`NL80211_ATTR_FRAME`).
    pub frame: Ieee80211Frame,
}

/// `NL80211_CMD_NOTIFY_CQM` notification.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211EventCqmRssi {
    /// `NL80211_ATTR_MAC`: the peer MAC, when the kernel included it.
    pub mac: Option<[u8; ETH_ALEN]>,
    /// The nested `NL80211_ATTR_CQM` sub-attributes
    /// (`RssiThresholdEvent`, `RssiLevel`, ...).
    pub events: Vec<Nl80211CqmAttr>,
}

/// A multicast nl80211 event received from the kernel, e.g. on the `mlme`,
/// `scan` or `config` groups (see [`crate::new_multicast_connection`]).
///
/// Use [`Self::context`] to filter events by interface before matching
/// [`Self::kind`].
///
/// ```
/// use wl_nl80211::{Nl80211Event, Nl80211EventKind};
///
/// fn scan_finished(event: &Nl80211Event, if_index: u32) -> bool {
///     event.context.if_index == Some(if_index)
///         && matches!(
///             event.kind,
///             Nl80211EventKind::NewScanResults | Nl80211EventKind::ScanAborted
///         )
/// }
/// ```
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211Event {
    /// Interface and radio identifiers supplied by the kernel.
    pub context: Nl80211EventContext,
    /// The event and its command-specific data.
    pub kind: Nl80211EventKind,
}

/// Identifiers reported with an event, including [`Nl80211EventKind::Unknown`].
/// Each field is `None` when the corresponding attribute is absent.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
#[non_exhaustive]
pub struct Nl80211EventContext {
    /// Interface index (`NL80211_ATTR_IFINDEX`).
    pub if_index: Option<u32>,
    /// Physical radio index (`NL80211_ATTR_WIPHY`), which may be zero.
    pub wiphy: Option<u32>,
    /// Wireless device identifier (`NL80211_ATTR_WDEV`).
    pub wdev: Option<u64>,
}

/// Command-specific data of an [`Nl80211Event`].
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Nl80211EventKind {
    /// `NL80211_CMD_AUTHENTICATE` event: the authentication result.
    Authenticated(Nl80211EventAuthenticated),
    /// `NL80211_CMD_ASSOCIATE` event: the association result.
    Associated(Nl80211EventAssociated),
    /// `NL80211_CMD_CONNECT` event: the connection result.
    ConnectResult(Nl80211EventConnectResult),
    /// `NL80211_CMD_DISCONNECT` event.
    Disconnect(Nl80211EventDisconnect),
    /// `NL80211_CMD_DEAUTHENTICATE` event.
    Deauthenticated(Ieee80211ReasonCode),
    /// `NL80211_CMD_DISASSOCIATE` event.
    Disassociated(Ieee80211ReasonCode),
    /// `NL80211_CMD_FRAME` event: a received management frame.
    Frame(Ieee80211Frame),
    /// `NL80211_CMD_CONTROL_PORT_FRAME` event.
    ControlPortFrame(Ieee80211EapolFrame),
    /// `NL80211_CMD_PORT_AUTHORIZED` event.
    PortAuthorized,
    /// `NL80211_CMD_TRIGGER_SCAN` event.
    ScanStart,
    /// `NL80211_CMD_NEW_SCAN_RESULTS` event.
    NewScanResults,
    /// `NL80211_CMD_SCAN_ABORTED` event. Partial results may be available.
    ScanAborted,
    /// `NL80211_CMD_START_SCHED_SCAN` notification.
    SchedScanStart(Nl80211EventSchedScan),
    /// `NL80211_CMD_SCHED_SCAN_RESULTS`: scheduled scan results are available.
    SchedScanResults(Nl80211EventSchedScan),
    /// `NL80211_CMD_SCHED_SCAN_STOPPED`: the scheduled scan has stopped.
    SchedScanStopped(Nl80211EventSchedScan),
    /// `NL80211_CMD_EXTERNAL_AUTH` event.
    ExternalAuth(Nl80211EventExternalAuth),
    /// `NL80211_CMD_SET_WOWLAN` wake notification.
    WowlanWakeup(Vec<Nl80211WowlanTrigger>),
    /// `NL80211_CMD_NOTIFY_CQM` event.
    CqmRssi(Nl80211EventCqmRssi),
    /// `NL80211_CMD_SET_REKEY_OFFLOAD` notification: the driver/firmware
    /// rekeyed the GTK on its own.
    RekeyOffload(Nl80211EventRekeyOffload),
    /// `NL80211_CMD_RADAR_DETECT` notification.
    RadarDetect(Nl80211EventRadarDetect),
    /// `NL80211_CMD_REG_CHANGE` notification.
    RegChange(Nl80211EventRegChange),
    /// `NL80211_CMD_WIPHY_REG_CHANGE` notification.
    WiphyRegChange(Nl80211EventWiphyRegChange),
    /// `NL80211_CMD_DEL_STATION` notification.
    StationDeleted(Nl80211EventStationDeleted),
    /// `NL80211_CMD_LINKS_REMOVED`: links removed from an MLO association.
    LinksRemoved(Nl80211EventLinksRemoved),
    /// `NL80211_CMD_ASSOC_MLO_RECONF`: links added to an MLO association.
    AssocMloReconf(Nl80211EventAssocMloReconf),
    /// An unclassified event, preserving all attributes from the message.
    Unknown(Nl80211Message),
}

impl Nl80211Event {
    /// Parse a raw netlink message received from the nl80211 multicast
    /// groups into a typed event.
    ///
    /// The `NetlinkMessage<RawGenlMessage>` values come from the
    /// `NetlinkUnsolicitedStream` returned by
    /// [`crate::new_multicast_connection`].
    /// Returns an error when the message is a netlink error or cannot be
    /// parsed as an nl80211 message.
    pub fn parse(
        msg: NetlinkMessage<RawGenlMessage>,
    ) -> Result<Self, Nl80211Error> {
        let (header, payload) = msg.into_parts();
        let msg = match payload {
            NetlinkPayload::InnerMessage(raw) => {
                raw.parse_into_genlmsg::<Nl80211Message>()?.payload
            }
            NetlinkPayload::Error(err) => {
                return Err(Nl80211Error::from_netlink_error(err, None));
            }
            payload => {
                return Err(Nl80211Error::from_unexpected_raw_message(
                    NetlinkMessage::new(header, payload),
                ));
            }
        };
        let context = parse_context(&msg);
        let kind = Nl80211EventKind::parse(msg, &context)?;
        Ok(Self { context, kind })
    }
}

fn parse_context(msg: &Nl80211Message) -> Nl80211EventContext {
    let mut context = Nl80211EventContext::default();
    for attr in &msg.attributes {
        match attr {
            Nl80211Attr::IfIndex(v) => context.if_index = Some(*v),
            Nl80211Attr::Wiphy(v) => context.wiphy = Some(*v),
            Nl80211Attr::Wdev(v) => context.wdev = Some(*v),
            _ => {}
        }
    }
    context
}

impl Nl80211EventKind {
    fn parse(
        msg: Nl80211Message,
        context: &Nl80211EventContext,
    ) -> Result<Self, Nl80211Error> {
        Ok(match msg.cmd {
            Nl80211Command::ExternalAuth => {
                Self::ExternalAuth(parse_external_auth(msg))
            }
            Nl80211Command::Connect => Self::ConnectResult(parse_connect(&msg)),
            Nl80211Command::Disconnect => {
                Self::Disconnect(parse_disconnect(&msg))
            }
            Nl80211Command::Deauthenticate => match attr_frame_reason(&msg) {
                Some(reason) => Self::Deauthenticated(reason),
                None => Self::Unknown(msg),
            },
            Nl80211Command::Disassociate => match attr_frame_reason(&msg) {
                Some(reason) => Self::Disassociated(reason),
                None => Self::Unknown(msg),
            },
            Nl80211Command::Frame => {
                let frame = attr_frame(&msg).ok_or_else(|| {
                    Nl80211Error::DecodeFailed(
                        "NL80211_CMD_FRAME event has no NL80211_ATTR_FRAME"
                            .into(),
                    )
                })?;
                Self::Frame(Ieee80211Frame::parse(&frame)?)
            }
            Nl80211Command::PortAuthorized => Self::PortAuthorized,
            Nl80211Command::TriggerScan => Self::ScanStart,
            Nl80211Command::NewScanResults => Self::NewScanResults,
            Nl80211Command::ScanAborted => Self::ScanAborted,
            Nl80211Command::StartSchedScan => {
                Self::SchedScanStart(parse_sched_scan(&msg))
            }
            Nl80211Command::SchedScanResults => {
                Self::SchedScanResults(parse_sched_scan(&msg))
            }
            Nl80211Command::SchedScanStopped => {
                Self::SchedScanStopped(parse_sched_scan(&msg))
            }
            Nl80211Command::Authenticate => {
                Self::Authenticated(parse_authenticate(&msg))
            }
            Nl80211Command::Associate => {
                Self::Associated(parse_associate(&msg))
            }
            Nl80211Command::ControlPortFrame => {
                let frame = attr_frame(&msg).ok_or_else(|| {
                    Nl80211Error::DecodeFailed(
                        "NL80211_CMD_CONTROL_PORT_FRAME event has no \
                         NL80211_ATTR_FRAME"
                            .into(),
                    )
                })?;
                Self::ControlPortFrame(Ieee80211EapolFrame::parse(&frame)?)
            }
            Nl80211Command::NotifyCqm => Self::CqmRssi(parse_cqm(&msg)),
            Nl80211Command::SetRekeyOffload => {
                match parse_rekey_offload(&msg) {
                    Some(rekey) => Self::RekeyOffload(rekey),
                    None => Self::Unknown(msg),
                }
            }
            // SET_WOWLAN can also echo a trigger configuration, not a wakeup.
            Nl80211Command::SetWowlan => match attr_wowlan_wakeup(&msg) {
                Some(reasons) => Self::WowlanWakeup(reasons),
                None => Self::Unknown(msg),
            },
            Nl80211Command::RadarDetect => match parse_radar_detect(&msg) {
                Some(event) => Self::RadarDetect(event),
                None => Self::Unknown(msg),
            },
            Nl80211Command::RegChange => {
                Self::RegChange(Nl80211EventRegChange {
                    alpha2: attr_reg_alpha2(&msg),
                })
            }
            Nl80211Command::WiphyRegChange if context.wiphy.is_some() => {
                Self::WiphyRegChange(Nl80211EventWiphyRegChange {
                    alpha2: attr_reg_alpha2(&msg),
                })
            }
            Nl80211Command::DelStation => match parse_station_deleted(&msg) {
                Some(event) => Self::StationDeleted(event),
                None => Self::Unknown(msg),
            },
            Nl80211Command::LinksRemoved => match parse_links_removed(&msg) {
                Some(event) => Self::LinksRemoved(event),
                None => Self::Unknown(msg),
            },
            Nl80211Command::AssocMloReconf => {
                match parse_assoc_mlo_reconf(&msg) {
                    Some(event) => Self::AssocMloReconf(event),
                    None => Self::Unknown(msg),
                }
            }
            _ => Self::Unknown(msg),
        })
    }
}

fn parse_disconnect(msg: &Nl80211Message) -> Nl80211EventDisconnect {
    let from_ap = msg
        .attributes
        .iter()
        .any(|attr| matches!(attr, Nl80211Attr::DisconnectedByAp));
    Nl80211EventDisconnect {
        reason: attr_reason(msg),
        from_ap,
    }
}

fn parse_sched_scan(msg: &Nl80211Message) -> Nl80211EventSchedScan {
    let cookie = msg.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::Cookie(cookie) => Some(*cookie),
        _ => None,
    });
    Nl80211EventSchedScan { cookie }
}

fn parse_radar_detect(msg: &Nl80211Message) -> Option<Nl80211EventRadarDetect> {
    let freq = msg.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::WiphyFreq(freq) => Some(*freq),
        _ => None,
    })?;
    let event = msg.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::RadarEvent(event) => Some(*event),
        _ => None,
    })?;
    Some(Nl80211EventRadarDetect { freq, event })
}

fn parse_station_deleted(
    msg: &Nl80211Message,
) -> Option<Nl80211EventStationDeleted> {
    let mac = msg.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::Mac(mac) => Some(*mac),
        _ => None,
    })?;
    Some(Nl80211EventStationDeleted { mac })
}

fn parse_links_removed(
    msg: &Nl80211Message,
) -> Option<Nl80211EventLinksRemoved> {
    let links = msg.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::MloLinks(links) => Some(links),
        _ => None,
    })?;
    if links.is_empty() {
        return None;
    }

    let mut link_ids = Vec::with_capacity(links.len());
    for link in links {
        let id = link.attributes.iter().find_map(|attr| match attr {
            Nl80211Attr::MloLinkId(id) => Some(*id),
            _ => None,
        })?;
        link_ids.push(id);
    }
    Some(Nl80211EventLinksRemoved { link_ids })
}

fn parse_assoc_mlo_reconf(
    msg: &Nl80211Message,
) -> Option<Nl80211EventAssocMloReconf> {
    let frame = attr_frame(msg)?;
    let frame = Ieee80211Frame::parse(&frame).ok()?;
    Some(Nl80211EventAssocMloReconf { frame })
}

fn attr_reg_alpha2(msg: &Nl80211Message) -> Option<[u8; 2]> {
    msg.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::RegAlpha2(alpha2) => Some(*alpha2),
        _ => None,
    })
}

fn parse_external_auth(msg: Nl80211Message) -> Nl80211EventExternalAuth {
    let action = msg.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::ExternalAuthAction(action) => Some(*action),
        _ => None,
    });
    let ssid = msg.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::Ssid(ssid) => Some(ssid.clone()),
        _ => None,
    });
    let bssid = msg.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::Bssid(bssid) => Some(*bssid),
        _ => None,
    });
    let akm_suites = msg
        .attributes
        .iter()
        .find_map(|attr| match attr {
            Nl80211Attr::AkmSuites(suites) => Some(suites.clone()),
            _ => None,
        })
        .unwrap_or_default()
        .into_iter()
        .map(|suite| match suite {
            // cfg80211 historically emitted only the SAE suite in
            // big-endian order for compatibility with older userspace.
            Ieee80211AkmSuite::Other(0x08ac_0f00) => Ieee80211AkmSuite::Sae,
            suite => suite,
        })
        .collect();
    let mld_address = msg.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::MldAddr(address) => Some(*address),
        _ => None,
    });

    Nl80211EventExternalAuth {
        action,
        ssid,
        bssid,
        akm_suites,
        mld_address,
        message: msg,
    }
}

fn attr_status(msg: &Nl80211Message) -> Ieee80211StatusCode {
    msg.attributes
        .iter()
        .find_map(|attr| match attr {
            Nl80211Attr::StatusCode(code) => Some(*code),
            _ => None,
        })
        .unwrap_or(Ieee80211StatusCode::Success)
}

/// Whether the event carries the `NL80211_ATTR_TIMED_OUT` flag.
///
/// cfg80211 uses this flag in place of `NL80211_ATTR_FRAME` on a
/// `NL80211_CMD_AUTHENTICATE`/`NL80211_CMD_ASSOCIATE` MLME timeout
/// (`nl80211_send_mlme_timeout()`); there is no status code attached.
fn attr_timed_out(msg: &Nl80211Message) -> bool {
    msg.attributes
        .iter()
        .any(|attr| matches!(attr, Nl80211Attr::TimedOut))
}

fn attr_timeout_reason(msg: &Nl80211Message) -> Option<u32> {
    msg.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::TimeoutReason(reason) => Some(u32::from(*reason)),
        _ => None,
    })
}

fn attr_reason(msg: &Nl80211Message) -> Ieee80211ReasonCode {
    msg.attributes
        .iter()
        .find_map(|attr| match attr {
            Nl80211Attr::ReasonCode(code) => Some(*code),
            _ => None,
        })
        .unwrap_or(Ieee80211ReasonCode::Other(0))
}

/// The IEEE 802.11 reason code of a deauth/disassoc event. The kernel
/// reports these events with the full management frame in
/// `NL80211_ATTR_FRAME` and no `NL80211_ATTR_REASON_CODE`; the packet
/// crate extracts the reason code from the parsed frame.
fn attr_frame_reason(msg: &Nl80211Message) -> Option<Ieee80211ReasonCode> {
    attr_frame(msg)
        .and_then(|frame| Ieee80211Frame::parse(&frame).ok())
        .and_then(|frame| frame.reason_code())
}

fn attr_frame(msg: &Nl80211Message) -> Option<Vec<u8>> {
    msg.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::Frame(frame) => Some(frame.clone()),
        _ => None,
    })
}

fn attr_wowlan_wakeup(
    msg: &Nl80211Message,
) -> Option<Vec<Nl80211WowlanTrigger>> {
    let triggers = msg.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::WowlanTriggers(triggers) => Some(
            triggers
                .iter()
                .filter_map(wowlan_wakeup_trigger)
                .collect::<Vec<_>>(),
        ),
        _ => None,
    })?;
    if triggers.is_empty() {
        None
    } else {
        Some(triggers)
    }
}

/// Convert a trigger (as parsed from `NL80211_ATTR_WOWLAN_TRIGGERS`) into
/// the wake reason it represents. Configuration-only triggers (`PktPattern`,
/// `NetDetect`, `TcpConnection`) have no wake-report equivalent and are
/// skipped.
fn wowlan_wakeup_trigger(
    trigger: &Nl80211WowlanTrigger,
) -> Option<Nl80211WowlanTrigger> {
    match trigger {
        Nl80211WowlanTrigger::PktPattern(_)
        | Nl80211WowlanTrigger::NetDetect(_)
        | Nl80211WowlanTrigger::TcpConnection(_) => None,
        trigger => Some(trigger.clone()),
    }
}

fn attr_ie(msg: &Nl80211Message) -> Option<Vec<u8>> {
    msg.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::Ie(ie) => Some(ie.clone()),
        _ => None,
    })
}

fn attr_req_ie(msg: &Nl80211Message) -> Option<Vec<u8>> {
    msg.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::ReqIe(ie) => Some(ie.clone()),
        _ => None,
    })
}

fn attr_resp_ie(msg: &Nl80211Message) -> Option<Vec<u8>> {
    msg.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::RespIe(ie) => Some(ie.clone()),
        _ => None,
    })
}

/// The BSSID and replay counter of a `NL80211_CMD_SET_REKEY_OFFLOAD`
/// notification. The kernel sends `NL80211_ATTR_MAC` for the BSSID and
/// the replay counter inside `NL80211_ATTR_REKEY_DATA`; a message
/// without either, or with a replay counter of the wrong size, carries
/// no usable rekey information.
fn parse_rekey_offload(
    msg: &Nl80211Message,
) -> Option<Nl80211EventRekeyOffload> {
    let bssid = msg.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::Mac(mac) => Some(*mac),
        _ => None,
    })?;
    let replay_ctr = msg.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::RekeyData(nlas) => nlas.iter().find_map(|nla| match nla {
            Nl80211RekeyData::ReplayCtr(ctr) => ctr.as_slice().try_into().ok(),
            _ => None,
        }),
        _ => None,
    })?;
    Some(Nl80211EventRekeyOffload { bssid, replay_ctr })
}

fn parse_cqm(msg: &Nl80211Message) -> Nl80211EventCqmRssi {
    let mut mac = None;
    let mut events = Vec::new();
    for attr in &msg.attributes {
        match attr {
            Nl80211Attr::Mac(m) => mac = Some(*m),
            Nl80211Attr::Cqm(cqm) => events.extend(cqm.iter().cloned()),
            _ => {}
        }
    }
    Nl80211EventCqmRssi { mac, events }
}

/// The result of a `NL80211_CMD_CONNECT`: the status plus the
/// (re)association request and response IEs the driver reports on
/// success.
fn parse_connect(msg: &Nl80211Message) -> Nl80211EventConnectResult {
    Nl80211EventConnectResult {
        status: attr_status(msg),
        timed_out: attr_timed_out(msg),
        timeout_reason: attr_timeout_reason(msg),
        req_ie: attr_req_ie(msg),
        resp_ie: attr_resp_ie(msg),
    }
}

fn parse_authenticate(msg: &Nl80211Message) -> Nl80211EventAuthenticated {
    let timed_out = attr_timed_out(msg);
    let mut status = attr_status(msg);
    let frame = attr_frame(msg)
        .and_then(|frame| Ieee80211AuthFrame::parse(&frame).ok());

    // The kernel may deliver the authentication result without a
    // NL80211_ATTR_STATUS_CODE, relying on the status code inside the
    // 802.11 authentication frame.
    if status == Ieee80211StatusCode::Success {
        if let Some(ref frame) = frame {
            status = frame.status_code();
        }
    }
    // A timeout carries only NL80211_ATTR_TIMED_OUT (in place of the
    // frame), so the status must not be mistaken for a success.
    if timed_out {
        status = Ieee80211StatusCode::UnspecifiedFailure;
    }

    Nl80211EventAuthenticated {
        status,
        frame,
        timed_out,
    }
}

fn parse_associate(msg: &Nl80211Message) -> Nl80211EventAssociated {
    let timed_out = attr_timed_out(msg);
    // mac80211/cfg80211 deliver the (Re)Association Response as a full
    // management frame in NL80211_ATTR_FRAME, without
    // NL80211_ATTR_STATUS_CODE. Parse the standard frame layout for the
    // status code and the response IEs.
    let assoc_frame = attr_frame(msg)
        .and_then(|frame| Ieee80211AssocRespFrame::parse(&frame).ok());

    let mut status = assoc_frame
        .as_ref()
        .map(|frame| frame.status_code)
        .or_else(|| {
            msg.attributes.iter().find_map(|attr| match attr {
                Nl80211Attr::StatusCode(code) => Some(*code),
                _ => None,
            })
        })
        .unwrap_or(Ieee80211StatusCode::Success);
    // A timeout carries only NL80211_ATTR_TIMED_OUT (in place of the
    // frame), so the status must not be mistaken for a success.
    if timed_out {
        status = Ieee80211StatusCode::UnspecifiedFailure;
    }
    // The parsed frame keeps the elements after the fixed fields; the
    // packet crate emits them back to raw octets for the event.
    let ies =
        attr_ie(msg).or_else(|| assoc_frame.as_ref()?.elements_bytes().ok());

    Nl80211EventAssociated {
        status,
        ies,
        timed_out,
    }
}
