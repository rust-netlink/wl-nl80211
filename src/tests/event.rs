// SPDX-License-Identifier: MIT

// Multicast nl80211 events captured on the `nl0` nlmon netlink monitor
// while wpa_supplicant connected to hostapd APs on mac80211_hwsim:
//
//  * `/tmp/nl80211_task1.pcap` — WPA2-PSK "Test-WIFI" connection
//  * `/tmp/nl80211_sae.pcap` — WPA3-SAE "Test-WIFI" connection
//  * `/tmp/nl80211_events.pcap` — scan (`iw dev wlan0 scan`) + WPA2-PSK
//    connection + disconnect, with hostapd in the same netns (frame events)
//
// Each `raw` blob is a full netlink message as captured (nlmsghdr with the
// dynamic nl80211 family id 0x32, genl header, then attributes). The tests
// deserialize the message and verify [`crate::Nl80211Event::parse`]
// produces the expected typed event.

use genetlink::RawGenlMessage;
use netlink_packet_core::{
    DefaultNla, Emitable, ErrorMessage, NetlinkHeader, NetlinkMessage,
    NetlinkPayload, Parseable,
};
use netlink_packet_generic::GenlMessage;

use crate::Nl80211Attr;
use crate::{
    Ieee80211AkmSuite, Ieee80211AuthFrame, Ieee80211EapolFrame, Ieee80211Frame,
    Ieee80211ReasonCode, Ieee80211StatusCode, Nl80211Command, Nl80211CqmAttr,
    Nl80211Error, Nl80211Event, Nl80211EventAssocMloReconf,
    Nl80211EventContext, Nl80211EventDisconnect, Nl80211EventKind,
    Nl80211EventLinksRemoved, Nl80211EventRadarDetect, Nl80211EventRegChange,
    Nl80211EventRekeyOffload, Nl80211EventSchedScan,
    Nl80211EventStationDeleted, Nl80211EventWiphyRegChange,
    Nl80211ExternalAuthAction, Nl80211Message, Nl80211MloLink,
    Nl80211RadarEvent, Nl80211RekeyData, Nl80211Ssid, Nl80211TimeoutReason,
    Nl80211WowlanTrigger,
};

// Ieee80211StatusCode: known IEEE 802.11 status codes map to named variants,
// anything else keeps the raw code in `Other`.
#[test]
fn test_event_status_conversion() {
    assert_eq!(Ieee80211StatusCode::Success, Ieee80211StatusCode::from(0));
    assert_eq!(
        Ieee80211StatusCode::ApUnableToHandleNewSta,
        Ieee80211StatusCode::from(17)
    );
    assert_eq!(
        Ieee80211StatusCode::SaeHashToElement,
        Ieee80211StatusCode::from(126)
    );
    assert_eq!(
        Ieee80211StatusCode::Other(1234),
        Ieee80211StatusCode::from(1234)
    );
}

#[test]
fn event_parse_returns_netlink_errors() {
    let msg = NetlinkMessage::new(
        NetlinkHeader::default(),
        NetlinkPayload::Error(ErrorMessage::default()),
    );

    assert!(matches!(
        Nl80211Event::parse(msg),
        Err(Nl80211Error::NetlinkError { .. })
    ));
}

// Display / FromStr: lowercase snake_case names round-trip; unknown strings
// fall back to numeric parsing (mapping known codes to named variants).
#[test]
fn test_event_status_display_fromstr() {
    for (status, name) in [
        (Ieee80211StatusCode::Success, "success"),
        (
            Ieee80211StatusCode::ApUnableToHandleNewSta,
            "ap_unable_to_handle_new_sta",
        ),
        (
            Ieee80211StatusCode::RejectUPidSetting,
            "reject_u_pid_setting",
        ),
        (Ieee80211StatusCode::Other(1234), "1234"),
    ] {
        assert_eq!(name, status.to_string());
        assert_eq!(status, name.parse().unwrap());
    }
    // Numeric strings map through `From<u16>`.
    assert_eq!(
        Ieee80211StatusCode::ApUnableToHandleNewSta,
        "17".parse().unwrap()
    );
    assert!("bogus".parse::<Ieee80211StatusCode>().is_err());
}

// From<Ieee80211StatusCode> for u16: the raw u16 round-trips through
// From<u16>.
#[test]
fn test_event_status_u16_roundtrip() {
    for (status, raw) in [
        (Ieee80211StatusCode::Success, 0u16),
        (Ieee80211StatusCode::ChallengeFail, 15),
        (Ieee80211StatusCode::ApUnableToHandleNewSta, 17),
        (Ieee80211StatusCode::SaeHashToElement, 126),
        (Ieee80211StatusCode::Ieee8021xAuthSuccess, 153),
        (Ieee80211StatusCode::Other(9999), 9999),
    ] {
        assert_eq!(u16::from(status), raw);
        assert_eq!(Ieee80211StatusCode::from(raw), status);
    }
}

// Ieee80211AuthFrame::parse: SAE Authentication frame (transaction 1) from
// the same capture as test_captured_authenticate_event.
#[test]
fn test_parse_auth_frame_sae() {
    let raw = vec![
        0xb0, 0x00, 0x3a, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0xe0, 0x00,
        0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x13, 0x00, 0xa4, 0x3f, 0xfd, 0x80,
        0xb3, 0x42, 0xbd, 0x16, 0xe6, 0xdb, 0x7a, 0xa6, 0x03, 0x91, 0x0e, 0x13,
        0x36, 0x1a, 0x9b, 0xa5, 0xba, 0xf0, 0x4d, 0xf7, 0xf9, 0xf6, 0x26, 0xc2,
        0x7f, 0x3e, 0x71, 0xa7, 0x8e, 0x34, 0x3e, 0xf0, 0xdb, 0xfe, 0x21, 0x8b,
        0x85, 0x65, 0x3e, 0x77, 0x64, 0x9a, 0x9b, 0x57, 0x36, 0xc0, 0xb6, 0x62,
        0xad, 0x61, 0x49, 0x4c, 0x37, 0x4f, 0x2a, 0x38, 0x85, 0x11, 0x7f, 0x70,
        0x64, 0x6b, 0x13, 0xb6, 0x95, 0x86, 0xdd, 0x3f, 0xa4, 0xbd, 0x41, 0xb1,
        0xe2, 0x95, 0x8a, 0x9d, 0xe4, 0x11, 0xcf, 0xe5, 0x06, 0xd4, 0x7e, 0x62,
        0x2f, 0xc2, 0xcb, 0x59, 0x1f, 0xa7, 0xdd, 0xe0,
    ];
    let frame =
        crate::Ieee80211AuthFrame::parse(&raw).expect("parse SAE auth frame");
    assert_eq!(crate::Ieee80211AuthAlgorithm::Sae, frame.algorithm());
    assert_eq!(1, frame.transaction());
    assert_eq!(Ieee80211StatusCode::Success, frame.status_code());
    // SAE commit body: group(2)=19, then scalar + element.
    let sae = frame.sae().expect("SAE frame");
    assert_eq!(98, sae.body().len());
    assert_eq!(&[0x13, 0x00], &sae.body()[0..2]);
}

// Ieee80211AuthFrame::parse: Open System Authentication frame (transaction 2,
// empty body) captured from the WPA2-PSK connection.
#[test]
fn test_parse_auth_frame_open() {
    let raw = vec![
        0xb0, 0x00, 0x3a, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x03,
        0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
    ];
    let frame =
        crate::Ieee80211AuthFrame::parse(&raw).expect("parse open auth frame");
    assert_eq!(crate::Ieee80211AuthAlgorithm::OpenSystem, frame.algorithm());
    assert_eq!(2, frame.transaction());
    assert_eq!(Ieee80211StatusCode::Success, frame.status_code());
    assert!(frame.body().is_empty());

    let open = crate::Ieee80211AuthFrameOpenSystem::parse(&raw)
        .expect("parse typed open auth frame");
    assert_eq!([0x02, 0x00, 0x00, 0x00, 0x00, 0x00], open.header.da);
    assert_eq!([0x02, 0x00, 0x00, 0x00, 0x01, 0x00], open.header.sa);
    assert_eq!([0x02, 0x00, 0x00, 0x00, 0x01, 0x00], open.header.bssid);
    let mut emitted = Vec::new();
    open.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
}

// Ieee80211ReasonCode: conversion, Display / FromStr round-trip.
#[test]
fn test_event_reason_conversion() {
    assert_eq!(
        Ieee80211ReasonCode::DeauthLeaving,
        Ieee80211ReasonCode::from(3)
    );
    assert_eq!(
        Ieee80211ReasonCode::FourWayHandshakeTimeout,
        Ieee80211ReasonCode::from(15)
    );
    assert_eq!(Ieee80211ReasonCode::MeshChan, Ieee80211ReasonCode::from(66));
    assert_eq!(
        Ieee80211ReasonCode::Other(999),
        Ieee80211ReasonCode::from(999)
    );

    for (reason, name) in [
        (Ieee80211ReasonCode::DeauthLeaving, "deauth_leaving"),
        (
            Ieee80211ReasonCode::FourWayHandshakeTimeout,
            "four_way_handshake_timeout",
        ),
        (Ieee80211ReasonCode::Ieee8021xFailed, "ieee8021x_failed"),
        (Ieee80211ReasonCode::Other(42), "42"),
    ] {
        assert_eq!(name, reason.to_string());
        assert_eq!(reason, name.parse().unwrap());
    }
    assert_eq!(Ieee80211ReasonCode::DeauthLeaving, "3".parse().unwrap());
    assert!("bogus".parse::<Ieee80211ReasonCode>().is_err());
}

// Too-short frames are rejected.
#[test]
fn test_parse_auth_frame_too_short() {
    assert!(crate::Ieee80211AuthFrame::parse(&[0u8; 10]).is_err());
}

fn parse_event(raw: &[u8]) -> Result<Nl80211Event, crate::Nl80211Error> {
    let msg = NetlinkMessage::<RawGenlMessage>::deserialize(raw).unwrap();
    Nl80211Event::parse(msg)
}

// NL80211_CMD_AUTHENTICATE event: the SAE commit response. No
// NL80211_ATTR_STATUS_CODE; the status (0 = success) is read from the
// 802.11 authentication frame body (auth_alg=3 SAE, transaction=1).
#[test]
fn test_captured_authenticate_event() {
    let raw = vec![
        0xa8, 0x00, 0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x25, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x12, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0xd3, 0x01, 0x00, 0x00,
        0x84, 0x00, 0x33, 0x00, 0xb0, 0x00, 0x3a, 0x01, 0x02, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x01, 0x00, 0xe0, 0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x13, 0x00,
        0xa4, 0x3f, 0xfd, 0x80, 0xb3, 0x42, 0xbd, 0x16, 0xe6, 0xdb, 0x7a, 0xa6,
        0x03, 0x91, 0x0e, 0x13, 0x36, 0x1a, 0x9b, 0xa5, 0xba, 0xf0, 0x4d, 0xf7,
        0xf9, 0xf6, 0x26, 0xc2, 0x7f, 0x3e, 0x71, 0xa7, 0x8e, 0x34, 0x3e, 0xf0,
        0xdb, 0xfe, 0x21, 0x8b, 0x85, 0x65, 0x3e, 0x77, 0x64, 0x9a, 0x9b, 0x57,
        0x36, 0xc0, 0xb6, 0x62, 0xad, 0x61, 0x49, 0x4c, 0x37, 0x4f, 0x2a, 0x38,
        0x85, 0x11, 0x7f, 0x70, 0x64, 0x6b, 0x13, 0xb6, 0x95, 0x86, 0xdd, 0x3f,
        0xa4, 0xbd, 0x41, 0xb1, 0xe2, 0x95, 0x8a, 0x9d, 0xe4, 0x11, 0xcf, 0xe5,
        0x06, 0xd4, 0x7e, 0x62, 0x2f, 0xc2, 0xcb, 0x59, 0x1f, 0xa7, 0xdd, 0xe0,
    ];
    let event = parse_event(&raw).expect("parse event");
    assert_eq!(Some(467), event.context.if_index);
    assert_eq!(Some(18), event.context.wiphy);
    assert_eq!(None, event.context.wdev);
    match event.kind {
        Nl80211EventKind::Authenticated(event) => {
            assert_eq!(Ieee80211StatusCode::Success, event.status);
            assert!(!event.timed_out);
            let Ieee80211AuthFrame::Sae(frame) =
                event.frame.expect("auth frame")
            else {
                panic!("expected SAE auth frame");
            };
            let mut emitted = Vec::new();
            frame.emit(&mut emitted).unwrap();
            assert_eq!(128, emitted.len());
            // 802.11 auth frame: management subtype auth, SAE alg (3),
            // transaction 1.
            assert_eq!(&emitted[0..2], &[0xb0, 0x00]);
            assert_eq!(&emitted[24..28], &[0x03, 0x00, 0x01, 0x00]);
        }
        other => panic!("unexpected event: {other:?}"),
    }
}

// NL80211_CMD_ASSOCIATE event: the association response. The IEs are not in
// an NL80211_ATTR_IE but inside the frame, after offset 30.
//
// The captured event has no NL80211_ATTR_STATUS_CODE; the IEEE status code
// lives at frame offset 26 (24-byte 802.11 header + capability(2)). Build the
// same event with an arbitrary status code for the success/rejection tests.
fn captured_associate_event_raw(status: u16) -> Vec<u8> {
    let mut raw = vec![
        0xcc, 0x00, 0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x26, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x12, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0xd3, 0x01, 0x00, 0x00,
        0x3c, 0x00, 0x33, 0x00, 0x10, 0x00, 0x3a, 0x01, 0x02, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x01, 0x11, 0x04, 0x00, 0x00, 0x01, 0xc0, 0x01, 0x08,
        0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24, 0x32, 0x04, 0x30, 0x48,
        0x60, 0x6c, 0x7f, 0x08, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40,
        0x60, 0x00, 0x4d, 0x00, 0x00, 0x09, 0x54, 0x65, 0x73, 0x74, 0x2d, 0x57,
        0x49, 0x46, 0x49, 0x01, 0x08, 0x02, 0x04, 0x0b, 0x16, 0x0c, 0x12, 0x18,
        0x24, 0x32, 0x04, 0x30, 0x48, 0x60, 0x6c, 0x30, 0x1a, 0x01, 0x00, 0x00,
        0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00,
        0x0f, 0xac, 0x08, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x0f, 0xac, 0x06, 0x7f,
        0x0a, 0x04, 0x00, 0x4a, 0x02, 0x01, 0x40, 0x00, 0x40, 0x00, 0x01, 0x3b,
        0x17, 0x51, 0x51, 0x52, 0x53, 0x54, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78,
        0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f, 0x80, 0x81, 0x00, 0x82, 0x80,
        0x0c, 0x00, 0x81, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    // Frame starts at byte 40 (after the netlink/genl headers and the
    // NL80211_ATTR_FRAME attribute header); the IEEE status code is at frame
    // offset 26.
    raw[40 + 26] = status as u8;
    raw[40 + 27] = (status >> 8) as u8;
    raw
}

/// The 802.11 (Re)Association Response frame from
/// [`captured_associate_event_raw`], with the netlink/genl and
/// `NL80211_ATTR_FRAME` attribute headers stripped (frame payload is 56
/// bytes: 28 fixed + AID(2) + 26 IEs).
fn captured_assoc_resp_frame(status: u16) -> Vec<u8> {
    let raw = captured_associate_event_raw(status);
    raw[40..40 + 56].to_vec()
}

#[test]
fn test_captured_associate_event() {
    let raw = captured_associate_event_raw(0);
    match parse_event(&raw).expect("parse event").kind {
        Nl80211EventKind::Associated(event) => {
            assert_eq!(Ieee80211StatusCode::Success, event.status);
            assert!(!event.timed_out);
            // Supported rates IE starts the response IEs.
            let ies = event.ies.expect("assoc IEs");
            assert_eq!(26, ies.len());
            assert_eq!(&ies[0..3], &[0x01, 0x08, 0x82]);
        }
        other => panic!("unexpected event: {other:?}"),
    }
}

// Ieee80211AssocRespFrame::parse: the fixed (Re)Association Response fields
// are read from the standard frame layout instead of relying on
// NL80211_ATTR_STATUS_CODE.
#[test]
fn test_parse_assoc_resp_frame() {
    let frame =
        crate::Ieee80211AssocRespFrame::parse(&captured_assoc_resp_frame(1))
            .expect("parse assoc resp frame");
    assert_eq!(
        crate::Ieee80211CapabilityInfo::Ess
            | crate::Ieee80211CapabilityInfo::Privacy
            | crate::Ieee80211CapabilityInfo::ShortSlotTime,
        frame.capability
    );
    assert_eq!(Ieee80211StatusCode::UnspecifiedFailure, frame.status_code);
    // The response elements are parsed after the fixed fields.
    assert_eq!(3, frame.elements.len());
    let mut ies = Vec::new();
    for element in &frame.elements {
        element.emit(&mut ies).unwrap();
    }
    assert_eq!(26, ies.len());
    assert_eq!(&ies[0..3], &[0x01, 0x08, 0x82]);
}

// NL80211_CMD_ASSOCIATE event carrying a rejected (Re)Association Response:
// status code 1 must be surfaced instead of defaulting to Success.
#[test]
fn test_captured_rejected_associate_event() {
    let raw = captured_associate_event_raw(1);
    match parse_event(&raw).expect("parse event").kind {
        Nl80211EventKind::Associated(event) => {
            assert_eq!(Ieee80211StatusCode::UnspecifiedFailure, event.status);
            let ies = event.ies.expect("rejected assoc response IEs");
            assert_eq!(26, ies.len());
            assert_eq!(&ies[0..3], &[0x01, 0x08, 0x82]);
        }
        other => panic!("unexpected event: {other:?}"),
    }
}

// NL80211_CMD_CONNECT event: status code 0 (success) plus the
// (re)association request and response IEs the driver reports.
#[test]
fn test_captured_connect_result_event() {
    let raw = vec![
        0xb8, 0x00, 0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x2e, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x12, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0xd3, 0x01, 0x00, 0x00,
        0x0a, 0x00, 0x06, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x48, 0x00, 0x00, 0x00, 0x00, 0x00, 0x60, 0x00, 0x4d, 0x00,
        0x00, 0x09, 0x54, 0x65, 0x73, 0x74, 0x2d, 0x57, 0x49, 0x46, 0x49, 0x01,
        0x08, 0x02, 0x04, 0x0b, 0x16, 0x0c, 0x12, 0x18, 0x24, 0x32, 0x04, 0x30,
        0x48, 0x60, 0x6c, 0x30, 0x1a, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01,
        0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x08, 0xc0,
        0x00, 0x00, 0x00, 0x00, 0x0f, 0xac, 0x06, 0x7f, 0x0a, 0x04, 0x00, 0x4a,
        0x02, 0x01, 0x40, 0x00, 0x40, 0x00, 0x01, 0x3b, 0x17, 0x51, 0x51, 0x52,
        0x53, 0x54, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7c,
        0x7d, 0x7e, 0x7f, 0x80, 0x81, 0x00, 0x82, 0x80, 0x1e, 0x00, 0x4e, 0x00,
        0x01, 0x08, 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24, 0x32, 0x04,
        0x30, 0x48, 0x60, 0x6c, 0x7f, 0x08, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x40, 0x00, 0x00,
    ];
    let event = parse_event(&raw).expect("parse event");
    assert_eq!(Some(467), event.context.if_index);
    assert_eq!(Some(18), event.context.wiphy);
    match event.kind {
        Nl80211EventKind::ConnectResult(event) => {
            assert_eq!(Ieee80211StatusCode::Success, event.status);
            assert!(!event.timed_out);
            assert_eq!(None, event.timeout_reason);
            // SSID "Test-WIFI", supported rates, RSN, extended
            // capabilities, extended supported rates.
            let req_ie = event.req_ie.expect("request IEs");
            assert_eq!(92, req_ie.len());
            assert_eq!(
                &req_ie[0..10],
                &[0x00, 0x09, 0x54, 0x65, 0x73, 0x74, 0x2d, 0x57, 0x49, 0x46]
            );
            assert_eq!(&req_ie[90..92], &[0x82, 0x80]);
            // Supported rates IE starts the response IEs.
            let resp_ie = event.resp_ie.expect("response IEs");
            assert_eq!(26, resp_ie.len());
            assert_eq!(&resp_ie[0..3], &[0x01, 0x08, 0x82]);
        }
        other => panic!("unexpected event: {other:?}"),
    }
}

// Synthetic counterpart for a FullMAC CONNECT failure. A real event may
// include request and response IEs even when it carries a timeout reason.
#[test]
fn test_synthetic_connect_result_timeout_with_ies() {
    let req_ie = vec![0x00, 0x03, b'T', b'E', b'S', 0x30, 0x02, 0x01, 0x00];
    let resp_ie = vec![0x01, 0x02, 0x82, 0x84];
    let message = Nl80211Message::new(
        Nl80211Command::Connect,
        vec![
            Nl80211Attr::StatusCode(Ieee80211StatusCode::UnspecifiedFailure),
            Nl80211Attr::TimedOut,
            Nl80211Attr::TimeoutReason(Nl80211TimeoutReason::Assoc),
            Nl80211Attr::ReqIe(req_ie.clone()),
            Nl80211Attr::RespIe(resp_ie.clone()),
        ],
    );

    match Nl80211Event::parse(wrap_event(message))
        .expect("parse event")
        .kind
    {
        Nl80211EventKind::ConnectResult(event) => {
            assert_eq!(Ieee80211StatusCode::UnspecifiedFailure, event.status);
            assert!(event.timed_out);
            assert_eq!(Some(3), event.timeout_reason);
            assert_eq!(Some(req_ie), event.req_ie);
            assert_eq!(Some(resp_ie), event.resp_ie);
        }
        other => panic!("unexpected event: {other:?}"),
    }
}

// NL80211_CMD_DISCONNECT event: reason code 3 (STA leaving).
#[test]
fn test_captured_disconnect_event() {
    let raw = vec![
        0x2c, 0x00, 0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x30, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x12, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0xd3, 0x01, 0x00, 0x00,
        0x06, 0x00, 0x36, 0x00, 0x03, 0x00, 0x00, 0x00,
    ];
    assert_eq!(
        Nl80211EventKind::Disconnect(Nl80211EventDisconnect {
            reason: Ieee80211ReasonCode::DeauthLeaving,
            from_ap: false,
        }),
        parse_event(&raw).expect("parse event").kind
    );
}

#[test]
fn test_captured_disconnect_by_ap_event() {
    let msg = Nl80211Message::new(
        Nl80211Command::Disconnect,
        vec![
            Nl80211Attr::Wiphy(0),
            Nl80211Attr::IfIndex(467),
            Nl80211Attr::ReasonCode(Ieee80211ReasonCode::PrevAuthNotValid),
            Nl80211Attr::DisconnectedByAp,
        ],
    );
    let event = Nl80211Event::parse(wrap_event(msg)).expect("parse event");
    assert_eq!(Some(0), event.context.wiphy);
    assert_eq!(Some(467), event.context.if_index);
    assert_eq!(
        Nl80211EventKind::Disconnect(Nl80211EventDisconnect {
            reason: Ieee80211ReasonCode::PrevAuthNotValid,
            from_ap: true,
        }),
        event.kind
    );
}

#[test]
fn test_captured_radar_detect_event() {
    let msg = Nl80211Message::new(
        Nl80211Command::RadarDetect,
        vec![
            Nl80211Attr::Wiphy(3),
            Nl80211Attr::WiphyFreq(5260),
            Nl80211Attr::RadarEvent(Nl80211RadarEvent::Detected),
        ],
    );
    let event = Nl80211Event::parse(wrap_event(msg)).expect("parse event");
    assert_eq!(Some(3), event.context.wiphy);
    assert_eq!(
        Nl80211EventKind::RadarDetect(Nl80211EventRadarDetect {
            freq: 5260,
            event: Nl80211RadarEvent::Detected,
        }),
        event.kind
    );
}

#[test]
fn test_captured_reg_change_event() {
    let msg = Nl80211Message::new(
        Nl80211Command::RegChange,
        vec![Nl80211Attr::RegAlpha2(*b"CN")],
    );
    assert_eq!(
        Nl80211EventKind::RegChange(Nl80211EventRegChange {
            alpha2: Some(*b"CN"),
        }),
        Nl80211Event::parse(wrap_event(msg))
            .expect("parse event")
            .kind
    );
}

#[test]
fn test_captured_wiphy_reg_change_event() {
    let msg = Nl80211Message::new(
        Nl80211Command::WiphyRegChange,
        vec![Nl80211Attr::Wiphy(3), Nl80211Attr::RegAlpha2(*b"US")],
    );
    let event = Nl80211Event::parse(wrap_event(msg)).expect("parse event");
    assert_eq!(Some(3), event.context.wiphy);
    assert_eq!(
        Nl80211EventKind::WiphyRegChange(Nl80211EventWiphyRegChange {
            alpha2: Some(*b"US"),
        }),
        event.kind
    );
}

#[test]
fn test_wiphy_reg_change_without_wiphy_is_unknown() {
    let msg = Nl80211Message::new(
        Nl80211Command::WiphyRegChange,
        vec![Nl80211Attr::IfIndex(7), Nl80211Attr::RegAlpha2(*b"US")],
    );
    let event =
        Nl80211Event::parse(wrap_event(msg.clone())).expect("parse event");
    assert_eq!(None, event.context.wiphy);
    assert_eq!(Some(7), event.context.if_index);
    assert_eq!(Nl80211EventKind::Unknown(msg), event.kind);
}

#[test]
fn test_cqm_without_interface_identifiers() {
    let msg = Nl80211Message::new(
        Nl80211Command::NotifyCqm,
        vec![Nl80211Attr::Cqm(vec![Nl80211CqmAttr::RssiLevel(-60)])],
    );
    let event = Nl80211Event::parse(wrap_event(msg)).expect("parse event");
    assert_eq!(None, event.context.if_index);
    assert_eq!(None, event.context.wiphy);
    assert!(matches!(event.kind, Nl80211EventKind::CqmRssi(_)));
}

#[test]
fn test_captured_station_deleted_event() {
    let mac = [0x02, 0x00, 0x00, 0x00, 0x01, 0x00];
    let msg = Nl80211Message::new(
        Nl80211Command::DelStation,
        vec![Nl80211Attr::IfIndex(7), Nl80211Attr::Mac(mac)],
    );
    let event = Nl80211Event::parse(wrap_event(msg)).expect("parse event");
    assert_eq!(Some(7), event.context.if_index);
    assert_eq!(
        Nl80211EventKind::StationDeleted(Nl80211EventStationDeleted { mac }),
        event.kind
    );
}

#[test]
fn test_mlo_links_removed() {
    let msg = Nl80211Message::new(
        Nl80211Command::LinksRemoved,
        vec![
            Nl80211Attr::IfIndex(7),
            Nl80211Attr::Wiphy(1),
            Nl80211Attr::MloLinks(vec![
                Nl80211MloLink::new(1, vec![Nl80211Attr::MloLinkId(0)]),
                Nl80211MloLink::new(4, vec![Nl80211Attr::MloLinkId(3)]),
            ]),
        ],
    );
    let event = Nl80211Event::parse(wrap_event(msg)).expect("parse event");
    assert_eq!(Some(7), event.context.if_index);
    assert_eq!(
        Nl80211EventKind::LinksRemoved(Nl80211EventLinksRemoved {
            link_ids: vec![0, 3],
        }),
        event.kind
    );
}

#[test]
fn test_incomplete_mlo_links_removed_is_unknown() {
    for attrs in [
        vec![],
        vec![Nl80211Attr::MloLinks(vec![])],
        vec![Nl80211Attr::MloLinks(vec![
            Nl80211MloLink::new(1, vec![Nl80211Attr::MloLinkId(0)]),
            Nl80211MloLink::new(4, vec![Nl80211Attr::Mac([0x02; 6])]),
        ])],
    ] {
        let msg = Nl80211Message::new(Nl80211Command::LinksRemoved, attrs);
        let event =
            Nl80211Event::parse(wrap_event(msg.clone())).expect("parse event");
        assert_eq!(Nl80211EventKind::Unknown(msg), event.kind);
    }
}

#[test]
fn test_assoc_mlo_reconf_event() {
    // Frame header, Protected EHT Action category (37) and MLO
    // reconfiguration response action code (12) from a captured event.
    let frame = vec![
        0xd0, 0x40, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x60, 0x00,
        0x25, 0x0c, 0x02, 0x01, 0x01, 0x00, 0x00, 0x5b,
    ];
    let msg = Nl80211Message::new(
        Nl80211Command::AssocMloReconf,
        vec![
            Nl80211Attr::Wiphy(21),
            Nl80211Attr::IfIndex(41),
            Nl80211Attr::Frame(frame.clone()),
        ],
    );
    let event = Nl80211Event::parse(wrap_event(msg)).expect("parse event");
    assert_eq!(Some(41), event.context.if_index);
    assert_eq!(Some(21), event.context.wiphy);
    assert_eq!(
        Nl80211EventKind::AssocMloReconf(Nl80211EventAssocMloReconf {
            frame: Ieee80211Frame::parse(&frame).expect("parse frame"),
        }),
        event.kind
    );
}

#[test]
fn test_assoc_mlo_reconf_without_valid_frame_is_unknown() {
    for attrs in [
        vec![Nl80211Attr::IfIndex(41)],
        vec![
            Nl80211Attr::IfIndex(41),
            Nl80211Attr::Frame(vec![0xd0, 0x40]),
        ],
    ] {
        let msg = Nl80211Message::new(Nl80211Command::AssocMloReconf, attrs);
        let event =
            Nl80211Event::parse(wrap_event(msg.clone())).expect("parse event");
        assert_eq!(Nl80211EventKind::Unknown(msg), event.kind);
    }
}

// NL80211_CMD_DEAUTHENTICATE (39) event: the AP deauthenticated the STA
// (`hostapd_cli deauthenticate`, reason 2 = PREV_AUTH_NOT_VALID). The
// reason rides inside NL80211_ATTR_FRAME (802.11 deauth frame, offset
// 24-25) -- the event has no NL80211_ATTR_REASON_CODE. Captured on the
// `nl0` nlmon netlink monitor (mac80211_hwsim + hostapd, WPA3-SAE).
#[test]
fn test_captured_deauthenticated_event() {
    let raw = vec![
        0x44, 0x00, 0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x27, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0xe2, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0x0a, 0x03, 0x00, 0x00,
        0x1e, 0x00, 0x33, 0x00, 0xc0, 0x40, 0x3a, 0x01, 0x02, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00,
    ];
    assert_eq!(
        Nl80211EventKind::Deauthenticated(
            Ieee80211ReasonCode::PrevAuthNotValid
        ),
        parse_event(&raw).expect("parse event").kind
    );
}

// NL80211_CMD_DISASSOCIATE (40) event: the AP disassociated the STA
// (`hostapd_cli disassociate`, reason 2), same shape as the deauth
// event; the disassoc frame subtype is 0xA.
#[test]
fn test_captured_disassociated_event() {
    let raw = vec![
        0x44, 0x00, 0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x28, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0xe2, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0x0a, 0x03, 0x00, 0x00,
        0x1e, 0x00, 0x33, 0x00, 0xa0, 0x40, 0x3a, 0x01, 0x02, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x90, 0x01, 0x02, 0x00, 0x00, 0x00,
    ];
    assert_eq!(
        Nl80211EventKind::Disassociated(Ieee80211ReasonCode::PrevAuthNotValid),
        parse_event(&raw).expect("parse event").kind
    );
}

// A CMD_DEAUTHENTICATE event without the management frame (and thus no
// reason code to extract) stays an unmodelled event.
#[test]
fn test_deauthenticated_without_frame_is_unknown() {
    let raw = vec![
        0x24, 0x00, 0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x27, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0xe2, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0x0a, 0x03, 0x00, 0x00,
    ];
    match parse_event(&raw).expect("parse event").kind {
        Nl80211EventKind::Unknown(message) => {
            assert_eq!(Nl80211Command::Deauthenticate, message.cmd);
            assert_eq!(2, message.attributes.len());
        }
        other => panic!("unexpected event: {other:?}"),
    }
}

// NL80211_CMD_SET_WOWLAN (74) wake notification in the shape emitted by
// cfg80211_report_wowlan_wakeup(): the reasons ride inside
// NL80211_ATTR_WOWLAN_TRIGGERS (117) with the trigger kinds. Hand-built
// (no capture; WoWLAN wake needs real hardware + suspend). Here the
// device woke because the GTK rekey failed (kind 6).
#[test]
fn test_set_wowlan_wakeup_event() {
    let raw = vec![
        0x2c, 0x00, 0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x4a, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x12, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0xd3, 0x01, 0x00, 0x00,
        0x08, 0x00, 0x75, 0x00, 0x04, 0x00, 0x06, 0x00,
    ];
    assert_eq!(
        Nl80211EventKind::WowlanWakeup(vec![
            Nl80211WowlanTrigger::GtkRekeyFailure
        ]),
        parse_event(&raw).expect("parse event").kind
    );
}

// A wake notification carrying both triggers shuli arms: Disconnect (2)
// and GtkRekeyFailure (6).
#[test]
fn test_set_wowlan_wakeup_multi_reason_event() {
    let raw = vec![
        0x30, 0x00, 0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x4a, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x12, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0xd3, 0x01, 0x00, 0x00,
        0x0c, 0x00, 0x75, 0x00, 0x04, 0x00, 0x02, 0x00, 0x04, 0x00, 0x06, 0x00,
    ];
    assert_eq!(
        Nl80211EventKind::WowlanWakeup(vec![
            Nl80211WowlanTrigger::Disconnect,
            Nl80211WowlanTrigger::GtkRekeyFailure,
        ]),
        parse_event(&raw).expect("parse event").kind
    );
}

// A wake notification whose reason is a packet pattern index (the kernel
// sends a u32 pattern index for PKT_PATTERN) delivers the typed variant.
#[test]
fn test_set_wowlan_wakeup_pattern_reason_event() {
    let raw = vec![
        0x30, 0x00, 0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x4a, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x12, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0xd3, 0x01, 0x00, 0x00,
        0x0c, 0x00, 0x75, 0x00, 0x08, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00,
    ];
    match parse_event(&raw).expect("parse event").kind {
        Nl80211EventKind::WowlanWakeup(reasons) => {
            assert_eq!(vec![Nl80211WowlanTrigger::PktPatternIndex(1)], reasons);
        }
        other => panic!("unexpected event: {other:?}"),
    }
}

// A CMD_SET_WOWLAN event without the triggers attribute (e.g. echoing
// our own trigger config) stays an unmodelled event.
#[test]
fn test_set_wowlan_without_triggers_is_unknown() {
    let raw = vec![
        0x24, 0x00, 0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x4a, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x12, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0xd3, 0x01, 0x00, 0x00,
    ];
    match parse_event(&raw).expect("parse event").kind {
        Nl80211EventKind::Unknown(message) => {
            assert_eq!(Nl80211Command::SetWowlan, message.cmd);
            assert_eq!(2, message.attributes.len());
        }
        other => panic!("unexpected event: {other:?}"),
    }
}

// NL80211_CMD_FRAME event: a probe request received by hostapd while the
// station scanned.
#[test]
fn test_captured_frame_event() {
    let raw = vec![
        0xcc, 0x00, 0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x3b, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x15, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0xd7, 0x01, 0x00, 0x00,
        0x0c, 0x00, 0x99, 0x00, 0x01, 0x00, 0x00, 0x00, 0x15, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x26, 0x00, 0x6c, 0x09, 0x00, 0x00, 0x08, 0x00, 0x22, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x97, 0x00, 0xce, 0xff, 0xff, 0xff,
        0x81, 0x00, 0x33, 0x00, 0x40, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x04, 0x0b, 0x16,
        0x0c, 0x12, 0x18, 0x24, 0x32, 0x04, 0x30, 0x48, 0x60, 0x6c, 0x03, 0x01,
        0x01, 0x2d, 0x1a, 0x7e, 0x10, 0x1b, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0x16, 0x23, 0x01, 0x78, 0xc8, 0x1a,
        0x40, 0x00, 0x02, 0xbf, 0xce, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0xfa, 0xff, 0xfa, 0xff, 0xff, 0x11, 0x6c, 0x07, 0x00, 0x7c, 0x00,
        0x00, 0xfe, 0xff, 0xff, 0x7f, 0x01, 0x00, 0x88, 0x88, 0x88, 0x00, 0x00,
        0xff, 0x07, 0x98, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00,
    ];
    match parse_event(&raw).expect("parse event").kind {
        Nl80211EventKind::Frame(Ieee80211Frame::Other(frame)) => {
            // Probe request: management subtype 4, broadcast DA.
            assert_eq!(
                crate::Ieee80211FrameTypeMgmt::ProbeReq,
                frame.header.subtype
            );
            assert_eq!([0xff; 6], frame.header.da);
            assert_eq!(101, frame.body().len());
            // Empty SSID(0,0) followed by supported rates(1,8).
            assert_eq!(&frame.body()[0..4], &[0x00, 0x00, 0x01, 0x08]);
            let mut emitted = Vec::new();
            frame.emit(&mut emitted).unwrap();
            assert_eq!(125, emitted.len());
            assert_eq!(&emitted[26..28], &[0x01, 0x08]);
        }
        other => panic!("unexpected event: {other:?}"),
    }
}

// NL80211_CMD_CONTROL_PORT_FRAME event: EAPOL-Key message 1 of the 4-way
// handshake delivered over nl80211.
#[test]
fn test_captured_control_port_frame_event() {
    let raw = vec![
        0xb0, 0x00, 0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x81, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x10, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0xd0, 0x01, 0x00, 0x00,
        0x0c, 0x00, 0x99, 0x00, 0x01, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00,
        0x0a, 0x00, 0x06, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x06, 0x00, 0x66, 0x00, 0x8e, 0x88, 0x00, 0x00, 0x04, 0x00, 0x67, 0x00,
        0x67, 0x00, 0x33, 0x00, 0x02, 0x03, 0x00, 0x5f, 0x02, 0x00, 0x8a, 0x00,
        0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xe7, 0x24, 0x8b,
        0x2e, 0x9a, 0xfa, 0xad, 0x33, 0xa7, 0x04, 0xe6, 0x1e, 0x7e, 0xc1, 0x4a,
        0xf5, 0x10, 0x7d, 0x69, 0x8b, 0x17, 0xa5, 0x24, 0x8d, 0x68, 0xd0, 0x2d,
        0x1c, 0x2a, 0x36, 0xe1, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    match parse_event(&raw).expect("parse event").kind {
        Nl80211EventKind::ControlPortFrame(Ieee80211EapolFrame::Key(frame)) => {
            assert_eq!(2, frame.protocol_version);
            let mut emitted = Vec::new();
            frame.emit(&mut emitted).unwrap();
            // Message 1 carries a zero-filled 16-octet Key MIC, which is
            // preserved instead of being treated as driver padding.
            assert_eq!(99, emitted.len());
            // EAPOL version 2, type 3 (EAPOL-Key).
            assert_eq!(&emitted[0..2], &[0x02, 0x03]);
        }
        other => panic!("unexpected event: {other:?}"),
    }
}

// NL80211_CMD_TRIGGER_SCAN event: the kernel announced a scan start.
#[test]
fn test_captured_scan_start_event() {
    let raw = vec![
        0x10, 0x02, 0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x21, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x12, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0xd3, 0x01, 0x00, 0x00,
        0x0c, 0x00, 0x99, 0x00, 0x01, 0x00, 0x00, 0x00, 0x12, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x2d, 0x00, 0x04, 0x00, 0x00, 0x00, 0x34, 0x01, 0x2c, 0x00,
        0x08, 0x00, 0x00, 0x00, 0x6c, 0x09, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x71, 0x09, 0x00, 0x00, 0x08, 0x00, 0x02, 0x00, 0x76, 0x09, 0x00, 0x00,
        0x08, 0x00, 0x03, 0x00, 0x7b, 0x09, 0x00, 0x00, 0x08, 0x00, 0x04, 0x00,
        0x80, 0x09, 0x00, 0x00, 0x08, 0x00, 0x05, 0x00, 0x85, 0x09, 0x00, 0x00,
        0x08, 0x00, 0x06, 0x00, 0x8a, 0x09, 0x00, 0x00, 0x08, 0x00, 0x07, 0x00,
        0x8f, 0x09, 0x00, 0x00, 0x08, 0x00, 0x08, 0x00, 0x94, 0x09, 0x00, 0x00,
        0x08, 0x00, 0x09, 0x00, 0x99, 0x09, 0x00, 0x00, 0x08, 0x00, 0x0a, 0x00,
        0x9e, 0x09, 0x00, 0x00, 0x08, 0x00, 0x0b, 0x00, 0xa3, 0x09, 0x00, 0x00,
        0x08, 0x00, 0x0c, 0x00, 0xa8, 0x09, 0x00, 0x00, 0x08, 0x00, 0x0d, 0x00,
        0xb4, 0x09, 0x00, 0x00, 0x08, 0x00, 0x0e, 0x00, 0x3c, 0x14, 0x00, 0x00,
        0x08, 0x00, 0x0f, 0x00, 0x50, 0x14, 0x00, 0x00, 0x08, 0x00, 0x10, 0x00,
        0x64, 0x14, 0x00, 0x00, 0x08, 0x00, 0x11, 0x00, 0x78, 0x14, 0x00, 0x00,
        0x08, 0x00, 0x12, 0x00, 0x8c, 0x14, 0x00, 0x00, 0x08, 0x00, 0x13, 0x00,
        0xa0, 0x14, 0x00, 0x00, 0x08, 0x00, 0x14, 0x00, 0xb4, 0x14, 0x00, 0x00,
        0x08, 0x00, 0x15, 0x00, 0xc8, 0x14, 0x00, 0x00, 0x08, 0x00, 0x16, 0x00,
        0x7c, 0x15, 0x00, 0x00, 0x08, 0x00, 0x17, 0x00, 0x90, 0x15, 0x00, 0x00,
        0x08, 0x00, 0x18, 0x00, 0xa4, 0x15, 0x00, 0x00, 0x08, 0x00, 0x19, 0x00,
        0xb8, 0x15, 0x00, 0x00, 0x08, 0x00, 0x1a, 0x00, 0xcc, 0x15, 0x00, 0x00,
        0x08, 0x00, 0x1b, 0x00, 0xe0, 0x15, 0x00, 0x00, 0x08, 0x00, 0x1c, 0x00,
        0xf4, 0x15, 0x00, 0x00, 0x08, 0x00, 0x1d, 0x00, 0x08, 0x16, 0x00, 0x00,
        0x08, 0x00, 0x1e, 0x00, 0x1c, 0x16, 0x00, 0x00, 0x08, 0x00, 0x1f, 0x00,
        0x30, 0x16, 0x00, 0x00, 0x08, 0x00, 0x20, 0x00, 0x44, 0x16, 0x00, 0x00,
        0x08, 0x00, 0x21, 0x00, 0x71, 0x16, 0x00, 0x00, 0x08, 0x00, 0x22, 0x00,
        0x85, 0x16, 0x00, 0x00, 0x08, 0x00, 0x23, 0x00, 0x99, 0x16, 0x00, 0x00,
        0x08, 0x00, 0x24, 0x00, 0xad, 0x16, 0x00, 0x00, 0x08, 0x00, 0x25, 0x00,
        0xc1, 0x16, 0x00, 0x00, 0x9a, 0x00, 0x2a, 0x00, 0x7f, 0x0b, 0x04, 0x00,
        0x4a, 0x02, 0x01, 0x40, 0x40, 0x40, 0x00, 0x01, 0x20, 0xdd, 0x69, 0x00,
        0x50, 0xf2, 0x04, 0x10, 0x4a, 0x00, 0x01, 0x10, 0x10, 0x3a, 0x00, 0x01,
        0x00, 0x10, 0x08, 0x00, 0x02, 0x31, 0x48, 0x10, 0x47, 0x00, 0x10, 0x36,
        0x2d, 0xb4, 0x7b, 0xa5, 0x3a, 0x51, 0x91, 0x88, 0xfb, 0x54, 0x58, 0xb9,
        0x86, 0xb2, 0xe4, 0x10, 0x54, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x10, 0x3c, 0x00, 0x01, 0x03, 0x10, 0x02, 0x00, 0x02,
        0x00, 0x00, 0x10, 0x09, 0x00, 0x02, 0x00, 0x00, 0x10, 0x12, 0x00, 0x02,
        0x00, 0x00, 0x10, 0x21, 0x00, 0x01, 0x20, 0x10, 0x23, 0x00, 0x01, 0x20,
        0x10, 0x24, 0x00, 0x01, 0x20, 0x10, 0x11, 0x00, 0x01, 0x20, 0x10, 0x49,
        0x00, 0x06, 0x00, 0x37, 0x2a, 0x00, 0x01, 0x20, 0xdd, 0x11, 0x50, 0x6f,
        0x9a, 0x09, 0x02, 0x02, 0x00, 0x25, 0x00, 0x06, 0x05, 0x00, 0x58, 0x58,
        0x04, 0x51, 0x06, 0x72, 0x00, 0xdd, 0x07, 0x50, 0x6f, 0x9a, 0x16, 0x03,
        0x01, 0x03, 0x00, 0x00, 0x08, 0x00, 0x9e, 0x00, 0x00, 0x40, 0x00, 0x00,
    ];
    let event = parse_event(&raw).expect("parse event");
    assert_eq!(Nl80211EventKind::ScanStart, event.kind);
    assert_eq!(
        Nl80211EventContext {
            if_index: Some(467),
            wiphy: Some(18),
            wdev: Some(0x12_0000_0001),
        },
        event.context
    );
}

// NL80211_CMD_NEW_SCAN_RESULTS event: a scan finished.
#[test]
fn test_captured_new_scan_results_event() {
    let raw = vec![
        0x3c, 0x01, 0x00, 0x00, 0x32, 0x00, 0x02, 0x00, 0x9c, 0x74, 0x8e, 0x95,
        0x7c, 0x9d, 0xc0, 0x3f, 0x22, 0x01, 0x00, 0x00, 0x08, 0x00, 0x2e, 0x00,
        0x32, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0xd3, 0x01, 0x00, 0x00,
        0x0c, 0x00, 0x99, 0x00, 0x01, 0x00, 0x00, 0x00, 0x12, 0x00, 0x00, 0x00,
        0x0c, 0x01, 0x2f, 0x00, 0x0a, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x04, 0x00, 0x0e, 0x00, 0x0c, 0x00, 0x03, 0x00,
        0xe4, 0xbb, 0xc6, 0x0b, 0x33, 0x58, 0x06, 0x00, 0x49, 0x00, 0x06, 0x00,
        0x00, 0x09, 0x54, 0x65, 0x73, 0x74, 0x2d, 0x57, 0x49, 0x46, 0x49, 0x01,
        0x08, 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24, 0x03, 0x01, 0x01,
        0x2a, 0x01, 0x04, 0x32, 0x04, 0x30, 0x48, 0x60, 0x6c, 0x30, 0x14, 0x01,
        0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01,
        0x00, 0x00, 0x0f, 0xac, 0x08, 0xc0, 0x00, 0x3b, 0x02, 0x51, 0x00, 0x7f,
        0x08, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x0d, 0x00, 0x01, 0x81, 0x46, 0x0c, 0x33, 0x58, 0x06, 0x00,
        0x4f, 0x00, 0x0b, 0x00, 0x00, 0x09, 0x54, 0x65, 0x73, 0x74, 0x2d, 0x57,
        0x49, 0x46, 0x49, 0x01, 0x08, 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18,
        0x24, 0x03, 0x01, 0x01, 0x05, 0x04, 0x00, 0x02, 0x00, 0x00, 0x2a, 0x01,
        0x04, 0x32, 0x04, 0x30, 0x48, 0x60, 0x6c, 0x30, 0x14, 0x01, 0x00, 0x00,
        0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00,
        0x0f, 0xac, 0x08, 0xc0, 0x00, 0x3b, 0x02, 0x51, 0x00, 0x7f, 0x08, 0x04,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x06, 0x00, 0x04, 0x00,
        0x64, 0x00, 0x00, 0x00, 0x06, 0x00, 0x05, 0x00, 0x11, 0x04, 0x00, 0x00,
        0x08, 0x00, 0x02, 0x00, 0x6c, 0x09, 0x00, 0x00, 0x08, 0x00, 0x14, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0a, 0x00, 0x47, 0x3e, 0x00, 0x00,
        0x0c, 0x00, 0x0f, 0x00, 0xfc, 0xa6, 0xd0, 0xad, 0xb1, 0x13, 0x00, 0x00,
        0x08, 0x00, 0x07, 0x00, 0x48, 0xf4, 0xff, 0xff, 0x08, 0x00, 0x17, 0x00,
        0x03, 0x00, 0x00, 0x00,
    ];
    let event = parse_event(&raw).expect("parse event");
    assert_eq!(Nl80211EventKind::NewScanResults, event.kind);
    assert_eq!(
        Nl80211EventContext {
            if_index: Some(467),
            wiphy: None,
            wdev: Some(0x12_0000_0001),
        },
        event.context
    );
}

#[test]
fn test_scan_aborted_without_netdev() {
    let msg = Nl80211Message::new(
        Nl80211Command::ScanAborted,
        vec![Nl80211Attr::Wiphy(3), Nl80211Attr::Wdev(0x03_0000_0001)],
    );
    let event = Nl80211Event::parse(wrap_event(msg)).expect("parse event");
    assert_eq!(Nl80211EventKind::ScanAborted, event.kind);
    assert_eq!(None, event.context.if_index);
    assert_eq!(Some(3), event.context.wiphy);
    assert_eq!(Some(0x03_0000_0001), event.context.wdev);
}

#[test]
fn test_scheduled_scan_events() {
    let cookie = 0x01_0000_0002;
    let scan = Nl80211EventSchedScan {
        cookie: Some(cookie),
    };
    for (cmd, kind) in [
        (
            Nl80211Command::StartSchedScan,
            Nl80211EventKind::SchedScanStart(scan.clone()),
        ),
        (
            Nl80211Command::SchedScanResults,
            Nl80211EventKind::SchedScanResults(scan.clone()),
        ),
        (
            Nl80211Command::SchedScanStopped,
            Nl80211EventKind::SchedScanStopped(scan),
        ),
    ] {
        let msg = Nl80211Message::new(
            cmd,
            vec![
                Nl80211Attr::Wiphy(3),
                Nl80211Attr::IfIndex(7),
                Nl80211Attr::Cookie(cookie),
            ],
        );
        let event = Nl80211Event::parse(wrap_event(msg)).expect("parse event");
        assert_eq!(kind, event.kind);
        assert_eq!(Some(7), event.context.if_index);
        assert_eq!(Some(3), event.context.wiphy);
    }
}

#[test]
fn test_sched_scan_stopped_distinguishes_missing_and_zero_cookie() {
    for cookie in [None, Some(0)] {
        let mut attrs = vec![Nl80211Attr::IfIndex(7)];
        attrs.extend(cookie.map(Nl80211Attr::Cookie));
        let msg = Nl80211Message::new(Nl80211Command::SchedScanStopped, attrs);
        let event = Nl80211Event::parse(wrap_event(msg)).expect("parse event");
        assert_eq!(
            Nl80211EventKind::SchedScanStopped(Nl80211EventSchedScan {
                cookie
            }),
            event.kind
        );
    }
}

// An event command the enum does not model (NL80211_CMD_FRAME_TX_STATUS)
// falls back to `Unknown`.
#[test]
fn test_captured_unknown_event() {
    let raw = vec![
        0x64, 0x00, 0x00, 0x00, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x3c, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x15, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0xd7, 0x01, 0x00, 0x00,
        0x0c, 0x00, 0x99, 0x00, 0x01, 0x00, 0x00, 0x00, 0x15, 0x00, 0x00, 0x00,
        0x22, 0x00, 0x33, 0x00, 0xb0, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x58, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x04, 0x00, 0x5c, 0x00,
    ];
    let event = parse_event(&raw).expect("parse event");
    assert_eq!(Some(471), event.context.if_index);
    assert_eq!(Some(21), event.context.wiphy);
    assert_eq!(Some(0x15_0000_0001), event.context.wdev);
    match event.kind {
        Nl80211EventKind::Unknown(message) => {
            assert_eq!(Nl80211Command::FrameTxStatus, message.cmd);
            assert_eq!(6, message.attributes.len());
        }
        other => panic!("unexpected event: {other:?}"),
    }
}

// Synthetic EXTERNAL_AUTH events cover both actions. This validates the
// event model without asserting a specific real firmware wire encoding.
#[test]
fn test_synthetic_external_auth_event_retains_typed_and_raw_data() {
    let ssid = Nl80211Ssid::new("Test-WIFI").unwrap();
    let bssid = [0x02, 0x00, 0x00, 0x00, 0x01, 0x00];
    let mld_address = [0x02, 0x00, 0x00, 0x00, 0x02, 0x00];

    for action in [
        Nl80211ExternalAuthAction::Start,
        Nl80211ExternalAuthAction::Abort,
    ] {
        let message = Nl80211Message::new(
            Nl80211Command::ExternalAuth,
            vec![
                Nl80211Attr::ExternalAuthAction(action),
                Nl80211Attr::Ssid(ssid.clone()),
                Nl80211Attr::Bssid(bssid),
                Nl80211Attr::AkmSuites(vec![Ieee80211AkmSuite::Sae]),
                Nl80211Attr::MldAddr(mld_address),
                Nl80211Attr::Other(DefaultNla::new(9999, vec![0xaa])),
            ],
        );

        match Nl80211Event::parse(wrap_event(message.clone()))
            .expect("parse event")
            .kind
        {
            Nl80211EventKind::ExternalAuth(event) => {
                assert_eq!(Some(action), event.action);
                assert_eq!(Some(ssid.clone()), event.ssid);
                assert_eq!(Some(bssid), event.bssid);
                assert_eq!(vec![Ieee80211AkmSuite::Sae], event.akm_suites);
                assert_eq!(Some(mld_address), event.mld_address);
                assert_eq!(message, event.message);
            }
            other => panic!("unexpected event for {action:?}: {other:?}"),
        }
    }
}

// cfg80211 sends the SAE AKM in `NL80211_ATTR_AKM_SUITES` in big-endian
// order for compatibility with older wpa_supplicant versions. The generic
// attribute parser decodes AKM suites in host byte order, so this event
// parser must normalize that one historical encoding.
#[test]
fn test_external_auth_event_normalizes_big_endian_sae_akm() {
    let message = Nl80211Message::new(
        Nl80211Command::ExternalAuth,
        vec![
            Nl80211Attr::ExternalAuthAction(Nl80211ExternalAuthAction::Start),
            Nl80211Attr::AkmSuites(vec![Ieee80211AkmSuite::Other(0x08ac_0f00)]),
        ],
    );

    match Nl80211Event::parse(wrap_event(message))
        .expect("parse event")
        .kind
    {
        Nl80211EventKind::ExternalAuth(event) => {
            assert_eq!(vec![Ieee80211AkmSuite::Sae], event.akm_suites);
        }
        other => panic!("unexpected event: {other:?}"),
    }
}

/// Wrap an `Nl80211Message` the way the kernel sends it: a genl header
/// carrying the command in front of the attribute list.
fn wrap_event(msg: Nl80211Message) -> NetlinkMessage<RawGenlMessage> {
    let mut genl_msg = GenlMessage::from_payload(msg);
    genl_msg.set_resolved_family_id(0x32);
    let raw = RawGenlMessage::from_genlmsg(genl_msg).unwrap();
    NetlinkMessage::new(
        NetlinkHeader::default(),
        NetlinkPayload::InnerMessage(raw),
    )
}

// NL80211_CMD_SET_REKEY_OFFLOAD notification: the driver/firmware
// rekeyed the GTK on its own while the host was suspended and reports
// the BSSID and the replay counter it used. mac80211 only sends this on
// the WoWLAN path, so the message is built with the crate's own
// attribute emitters instead of a capture.
#[test]
fn test_rekey_offload_event() {
    let bssid = [0x02, 0x00, 0x00, 0x00, 0x01, 0x00];
    let replay_ctr = [1, 2, 3, 4, 5, 6, 7, 8];
    let msg = Nl80211Message::new(
        Nl80211Command::SetRekeyOffload,
        vec![
            Nl80211Attr::IfIndex(7),
            Nl80211Attr::Mac(bssid),
            Nl80211Attr::RekeyData(vec![Nl80211RekeyData::ReplayCtr(
                replay_ctr.to_vec(),
            )]),
        ],
    );

    assert_eq!(
        Nl80211EventKind::RekeyOffload(Nl80211EventRekeyOffload {
            bssid,
            replay_ctr,
        }),
        Nl80211Event::parse(wrap_event(msg))
            .expect("parse event")
            .kind
    );
}

// Without the replay counter (or with one of the wrong size) there is
// no rekey information to sync: the event stays unmodelled.
#[test]
fn test_rekey_offload_without_replay_counter() {
    let msg = Nl80211Message::new(
        Nl80211Command::SetRekeyOffload,
        vec![
            Nl80211Attr::IfIndex(7),
            Nl80211Attr::Mac([0x02, 0x00, 0x00, 0x00, 0x01, 0x00]),
        ],
    );
    let expected = msg.clone();
    assert_eq!(
        Nl80211EventKind::Unknown(expected),
        Nl80211Event::parse(wrap_event(msg))
            .expect("parse event")
            .kind
    );

    let msg = Nl80211Message::new(
        Nl80211Command::SetRekeyOffload,
        vec![
            Nl80211Attr::Mac([0x02, 0x00, 0x00, 0x00, 0x01, 0x00]),
            Nl80211Attr::RekeyData(vec![Nl80211RekeyData::ReplayCtr(vec![
                1, 2, 3, 4,
            ])]),
        ],
    );
    let expected = msg.clone();
    assert_eq!(
        Nl80211EventKind::Unknown(expected),
        Nl80211Event::parse(wrap_event(msg))
            .expect("parse event")
            .kind
    );

    // No BSSID either.
    let msg = Nl80211Message::new(
        Nl80211Command::SetRekeyOffload,
        vec![Nl80211Attr::IfIndex(7)],
    );
    let expected = msg.clone();
    assert_eq!(
        Nl80211EventKind::Unknown(expected),
        Nl80211Event::parse(wrap_event(msg))
            .expect("parse event")
            .kind
    );
}

// NL80211_CMD_ASSOCIATE event reporting an association timeout: cfg80211
// sends NL80211_CMD_ASSOCIATE with NL80211_ATTR_TIMED_OUT in place of the
// association response frame (`nl80211_send_mlme_timeout()`).
//
// Captured on the `nl0` nlmon monitor (mac80211_hwsim + hostapd) by stopping
// hostapd after the authentication response and then associating: the AP
// never answers the association request.
#[test]
fn test_captured_associate_timeout_event() {
    let raw = vec![
        0x34, 0x00, 0x00, 0x00, 0x33, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x26, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0xea, 0x01, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0xdc, 0x02, 0x00, 0x00,
        0x04, 0x00, 0x41, 0x00, 0x0a, 0x00, 0x06, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x00,
    ];
    match parse_event(&raw).expect("parse event").kind {
        Nl80211EventKind::Associated(event) => {
            assert!(event.timed_out);
            assert_eq!(Ieee80211StatusCode::UnspecifiedFailure, event.status);
            assert_eq!(None, event.ies);
        }
        other => panic!("unexpected event: {other:?}"),
    }
}

// NL80211_CMD_AUTHENTICATE event reporting an authentication timeout: same
// NL80211_ATTR_TIMED_OUT encoding, captured on `nl0` by stopping hostapd
// before the station authenticates.
#[test]
fn test_captured_authenticate_timeout_event() {
    let raw = vec![
        0x34, 0x00, 0x00, 0x00, 0x33, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x25, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0xea, 0x01, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0xdc, 0x02, 0x00, 0x00,
        0x04, 0x00, 0x41, 0x00, 0x0a, 0x00, 0x06, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x00,
    ];
    match parse_event(&raw).expect("parse event").kind {
        Nl80211EventKind::Authenticated(event) => {
            assert!(event.timed_out);
            assert_eq!(Ieee80211StatusCode::UnspecifiedFailure, event.status);
            assert!(event.frame.is_none());
        }
        other => panic!("unexpected event: {other:?}"),
    }
}
