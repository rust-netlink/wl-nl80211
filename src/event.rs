// SPDX-License-Identifier: MIT

use genetlink::RawGenlMessage;
use netlink_packet_core::{NetlinkMessage, NetlinkPayload, Nla};

use crate::{
    ETH_ALEN, Ieee80211AkmSuite, Ieee80211AssocRespFrame, Ieee80211AuthFrame,
    Ieee80211EapolFrame, Ieee80211Frame, Ieee80211ReasonCode,
    Ieee80211StatusCode, Nl80211Attr, Nl80211Command, Nl80211CqmRssiEvent,
    Nl80211Error, Nl80211ExternalAuthAction, Nl80211Message, Nl80211RadarEvent,
    Nl80211RekeyData, Nl80211Ssid, Nl80211WowlanTriggersSupport,
    Nl80211WowlanWakeup,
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

/// `NL80211_CMD_RADAR_DETECT` notification.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211EventRadarDetect {
    /// Wiphy the event applies to, when the kernel reports it.
    pub wiphy: Option<u32>,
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

/// `NL80211_CMD_WIPHY_REG_CHANGE` notification.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211EventWiphyRegChange {
    /// Wiphy whose regulatory domain changed.
    pub wiphy: u32,
    /// New regulatory country code, when present.
    pub alpha2: Option<[u8; 2]>,
}

/// `NL80211_CMD_DEL_STATION` notification.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211EventStationDeleted {
    /// Interface index, when the kernel reports it.
    pub if_index: Option<u32>,
    /// Deleted station MAC address.
    pub mac: [u8; ETH_ALEN],
}

/// A multicast nl80211 event received from the kernel, e.g. on the `mlme`,
/// `scan` or `config` groups (see [`crate::new_multicast_connection`]).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Nl80211Event {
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
    /// `NL80211_CMD_EXTERNAL_AUTH` event.
    ExternalAuth(Nl80211EventExternalAuth),
    /// `NL80211_CMD_SET_WOWLAN` wake notification.
    WowlanWakeup(Vec<Nl80211WowlanWakeup>),
    /// `NL80211_CMD_NOTIFY_CQM` event.
    CqmRssi(Nl80211CqmRssiEvent),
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
    /// Any other command, preserving all attributes from the raw message.
    Unknown(Nl80211Message),
}

impl Nl80211Event {
    /// Parse a raw netlink message received from the nl80211 multicast
    /// groups into a typed event.
    ///
    /// The `NetlinkMessage<RawGenlMessage>` values come from the
    /// `UnboundedReceiver` returned by [`crate::new_multicast_connection`].
    /// Returns an error when the message is a netlink error or cannot be
    /// parsed as an nl80211 message.
    pub fn parse(
        msg: NetlinkMessage<RawGenlMessage>,
    ) -> Result<Nl80211Event, Nl80211Error> {
        let (header, payload) = msg.into_parts();
        match payload {
            NetlinkPayload::InnerMessage(raw_genlmsg) => {
                match raw_genlmsg.parse_into_genlmsg::<Nl80211Message>() {
                    Ok(genl_msg) => {
                        let nl_msg = genl_msg.payload;
                        match nl_msg.cmd {
                            Nl80211Command::ExternalAuth => {
                                Ok(parse_external_auth(nl_msg))
                            }
                            Nl80211Command::Connect => {
                                Ok(parse_connect(&nl_msg))
                            }
                            Nl80211Command::Disconnect => {
                                Ok(parse_disconnect(nl_msg))
                            }
                            Nl80211Command::Deauthenticate => {
                                Ok(match attr_frame_reason(&nl_msg) {
                                    Some(reason) => {
                                        Nl80211Event::Deauthenticated(reason)
                                    }
                                    None => Nl80211Event::Unknown(nl_msg),
                                })
                            }
                            Nl80211Command::Disassociate => {
                                Ok(match attr_frame_reason(&nl_msg) {
                                    Some(reason) => {
                                        Nl80211Event::Disassociated(reason)
                                    }
                                    None => Nl80211Event::Unknown(nl_msg),
                                })
                            }
                            Nl80211Command::Frame => {
                                let frame =
                                    attr_frame(&nl_msg).ok_or_else(|| {
                                        Nl80211Error::DecodeFailed(
                                            "NL80211_CMD_FRAME event has no \
                                         NL80211_ATTR_FRAME"
                                                .into(),
                                        )
                                    })?;
                                Ok(Nl80211Event::Frame(
                                    Ieee80211Frame::parse(&frame)
                                        .map_err(Nl80211Error::DecodeFailed)?,
                                ))
                            }
                            Nl80211Command::PortAuthorized => {
                                Ok(Nl80211Event::PortAuthorized)
                            }
                            Nl80211Command::TriggerScan => {
                                Ok(Nl80211Event::ScanStart)
                            }
                            Nl80211Command::NewScanResults => {
                                Ok(Nl80211Event::NewScanResults)
                            }
                            Nl80211Command::Authenticate => {
                                Ok(parse_authenticate(&nl_msg))
                            }
                            Nl80211Command::Associate => {
                                Ok(parse_associate(&nl_msg))
                            }
                            Nl80211Command::ControlPortFrame => {
                                let frame =
                                    attr_frame(&nl_msg).ok_or_else(|| {
                                        Nl80211Error::DecodeFailed(
                                        "NL80211_CMD_CONTROL_PORT_FRAME event \
                                         has no NL80211_ATTR_FRAME"
                                            .into(),
                                    )
                                    })?;
                                Ok(Nl80211Event::ControlPortFrame(
                                    Ieee80211EapolFrame::parse(&frame),
                                ))
                            }
                            Nl80211Command::NotifyCqm => Ok(parse_cqm(&nl_msg)),
                            // The driver reports a GTK rekey it performed
                            // itself; without the replay counter there is
                            // nothing to sync, so it stays unmodelled.
                            Nl80211Command::SetRekeyOffload => {
                                Ok(match parse_rekey_offload(&nl_msg) {
                                    Some(rekey) => {
                                        Nl80211Event::RekeyOffload(rekey)
                                    }
                                    None => Nl80211Event::Unknown(nl_msg),
                                })
                            }
                            // The kernel also uses SET_WOWLAN as a wakeup
                            // notification; without the wakeup attribute
                            // (e.g. echoing our own trigger config) it
                            // stays an unmodelled event.
                            Nl80211Command::SetWowlan => {
                                Ok(match attr_wowlan_wakeup(&nl_msg) {
                                    Some(reasons) => {
                                        Nl80211Event::WowlanWakeup(reasons)
                                    }
                                    None => Nl80211Event::Unknown(nl_msg),
                                })
                            }
                            Nl80211Command::RadarDetect => {
                                Ok(match parse_radar_detect(&nl_msg) {
                                    Some(event) => {
                                        Nl80211Event::RadarDetect(event)
                                    }
                                    None => Nl80211Event::Unknown(nl_msg),
                                })
                            }
                            Nl80211Command::RegChange => {
                                Ok(Nl80211Event::RegChange(
                                    Nl80211EventRegChange {
                                        alpha2: attr_reg_alpha2(&nl_msg),
                                    },
                                ))
                            }
                            Nl80211Command::WiphyRegChange => {
                                Ok(match attr_wiphy(&nl_msg) {
                                    Some(wiphy) => {
                                        Nl80211Event::WiphyRegChange(
                                            Nl80211EventWiphyRegChange {
                                                wiphy,
                                                alpha2: attr_reg_alpha2(
                                                    &nl_msg,
                                                ),
                                            },
                                        )
                                    }
                                    None => Nl80211Event::Unknown(nl_msg),
                                })
                            }
                            Nl80211Command::DelStation => {
                                Ok(match parse_station_deleted(&nl_msg) {
                                    Some(event) => {
                                        Nl80211Event::StationDeleted(event)
                                    }
                                    None => Nl80211Event::Unknown(nl_msg),
                                })
                            }
                            _ => Ok(Nl80211Event::Unknown(nl_msg)),
                        }
                    }
                    Err(e) => Err(Nl80211Error::from(e)),
                }
            }
            NetlinkPayload::Error(err) => {
                Err(Nl80211Error::from_netlink_error(err))
            }
            payload => Err(Nl80211Error::unexpected_raw_message(
                NetlinkMessage::new(header, payload),
            )),
        }
    }
}

fn parse_disconnect(msg: Nl80211Message) -> Nl80211Event {
    let from_ap = msg
        .attributes
        .iter()
        .any(|attr| matches!(attr, Nl80211Attr::DisconnectedByAp));
    Nl80211Event::Disconnect(Nl80211EventDisconnect {
        reason: attr_reason(&msg).into(),
        from_ap,
    })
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
    let wiphy = attr_wiphy(msg);
    Some(Nl80211EventRadarDetect { wiphy, freq, event })
}

fn parse_station_deleted(
    msg: &Nl80211Message,
) -> Option<Nl80211EventStationDeleted> {
    let mac = msg.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::Mac(mac) => Some(*mac),
        _ => None,
    })?;
    let if_index = msg.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::IfIndex(if_index) => Some(*if_index),
        _ => None,
    });
    Some(Nl80211EventStationDeleted { if_index, mac })
}

fn attr_wiphy(msg: &Nl80211Message) -> Option<u32> {
    msg.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::Wiphy(wiphy) => Some(*wiphy),
        _ => None,
    })
}

fn attr_reg_alpha2(msg: &Nl80211Message) -> Option<[u8; 2]> {
    msg.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::RegAlpha2(alpha2) => Some(*alpha2),
        _ => None,
    })
}

fn parse_external_auth(msg: Nl80211Message) -> Nl80211Event {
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
        Nl80211Attr::Other(nla)
            if nla.kind() == crate::NL80211_ATTR_MLD_ADDR =>
        {
            nla.value().try_into().ok()
        }
        _ => None,
    });

    Nl80211Event::ExternalAuth(Nl80211EventExternalAuth {
        action,
        ssid,
        bssid,
        akm_suites,
        mld_address,
        message: msg,
    })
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
        Nl80211Attr::TimeoutReason(reason) => Some(*reason),
        _ => None,
    })
}

fn attr_reason(msg: &Nl80211Message) -> u16 {
    msg.attributes
        .iter()
        .find_map(|attr| match attr {
            Nl80211Attr::ReasonCode(code) => Some(*code),
            _ => None,
        })
        .unwrap_or(0)
}

/// The IEEE 802.11 reason code of a deauth/disassoc event. The kernel
/// reports these events with the full management frame in
/// `NL80211_ATTR_FRAME` and no `NL80211_ATTR_REASON_CODE`; the reason
/// code sits at offset 24-25 of the frame (after the 24-byte 802.11
/// header).
fn attr_frame_reason(msg: &Nl80211Message) -> Option<Ieee80211ReasonCode> {
    msg.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::Frame(frame) if frame.len() >= 26 => {
            Some(Ieee80211ReasonCode::from(u16::from_le_bytes([
                frame[24], frame[25],
            ])))
        }
        _ => None,
    })
}

fn attr_frame(msg: &Nl80211Message) -> Option<Vec<u8>> {
    msg.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::Frame(frame) => Some(frame.clone()),
        _ => None,
    })
}

fn attr_wowlan_wakeup(
    msg: &Nl80211Message,
) -> Option<Vec<Nl80211WowlanWakeup>> {
    msg.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::WowlanTriggers(triggers) => Some(
            triggers
                .iter()
                .filter_map(wowlan_wakeup_from_support)
                .collect(),
        ),
        _ => None,
    })
}

/// Convert an armed trigger (as parsed from `NL80211_ATTR_WOWLAN_TRIGGERS`)
/// into the wake reason it represents. Flag triggers map directly;
/// set/capability-side payload triggers (`PktPattern`, `NetDetect`,
/// `TcpConnection`) have no wake-report equivalent and are skipped.
fn wowlan_wakeup_from_support(
    trigger: &Nl80211WowlanTriggersSupport,
) -> Option<Nl80211WowlanWakeup> {
    match trigger {
        Nl80211WowlanTriggersSupport::Any => Some(Nl80211WowlanWakeup::Any),
        Nl80211WowlanTriggersSupport::Disconnect => {
            Some(Nl80211WowlanWakeup::Disconnect)
        }
        Nl80211WowlanTriggersSupport::MagicPkt => {
            Some(Nl80211WowlanWakeup::MagicPkt)
        }
        Nl80211WowlanTriggersSupport::GtkRekeyFailure => {
            Some(Nl80211WowlanWakeup::GtkRekeyFailure)
        }
        Nl80211WowlanTriggersSupport::EapIdentRequest => {
            Some(Nl80211WowlanWakeup::EapIdentRequest)
        }
        Nl80211WowlanTriggersSupport::FourWayHandshake => {
            Some(Nl80211WowlanWakeup::FourWayHandshake)
        }
        Nl80211WowlanTriggersSupport::RfkillRelease => {
            Some(Nl80211WowlanWakeup::RfkillRelease)
        }
        Nl80211WowlanTriggersSupport::Other(nla) => {
            Some(Nl80211WowlanWakeup::Other(nla.clone()))
        }
        Nl80211WowlanTriggersSupport::PktPattern(_)
        | Nl80211WowlanTriggersSupport::GtkRekeySupported
        | Nl80211WowlanTriggersSupport::NetDetect(_)
        | Nl80211WowlanTriggersSupport::TcpConnection(_) => None,
        _ => None,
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

fn parse_cqm(msg: &Nl80211Message) -> Nl80211Event {
    let mut wiphy = 0;
    let mut if_index = 0;
    let mut mac = None;
    let mut events = Vec::new();
    for attr in &msg.attributes {
        match attr {
            Nl80211Attr::Wiphy(w) => wiphy = *w,
            Nl80211Attr::IfIndex(i) => if_index = *i,
            Nl80211Attr::Mac(m) => mac = Some(*m),
            Nl80211Attr::Cqm(cqm) => events.extend(cqm.iter().cloned()),
            _ => {}
        }
    }
    Nl80211Event::CqmRssi(Nl80211CqmRssiEvent {
        wiphy,
        if_index,
        mac,
        events,
    })
}

/// The result of a `NL80211_CMD_CONNECT`: the status plus the
/// (re)association request and response IEs the driver reports on
/// success.
fn parse_connect(msg: &Nl80211Message) -> Nl80211Event {
    Nl80211Event::ConnectResult(Nl80211EventConnectResult {
        status: attr_status(msg),
        timed_out: attr_timed_out(msg),
        timeout_reason: attr_timeout_reason(msg),
        req_ie: attr_req_ie(msg),
        resp_ie: attr_resp_ie(msg),
    })
}

fn parse_authenticate(msg: &Nl80211Message) -> Nl80211Event {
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

    Nl80211Event::Authenticated(Nl80211EventAuthenticated {
        status,
        frame,
        timed_out,
    })
}

fn parse_associate(msg: &Nl80211Message) -> Nl80211Event {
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
    // The parsed frame body keeps AID(2) + IEs as `remains`; the event's
    // IEs start after the AID.
    let ies = attr_ie(msg).or_else(|| {
        assoc_frame
            .as_ref()
            .map(|frame| frame.remains().get(2..).unwrap_or_default().to_vec())
    });

    Nl80211Event::Associated(Nl80211EventAssociated {
        status,
        ies,
        timed_out,
    })
}
