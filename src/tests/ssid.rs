// SPDX-License-Identifier: MIT

// IEEE 802.11 SSIDs contain 0..32 arbitrary octets. The parser must retain
// those octets verbatim while exposing a UTF-8 view only when one exists.

use netlink_packet_core::{Emitable, Nla, Parseable, ParseableParametrized};
use netlink_packet_generic::GenlHeader;

use crate::{
    Ieee80211Element, Ieee80211Elements, Nl80211Attr, Nl80211Message,
    Nl80211SchedScanMatch, Nl80211SchedScanMatchAttr, Nl80211Ssid,
};

const NL80211_CMD_GET_SCAN: u8 = 32;

// GBK encoded '无线', invalid UTF-8.
const NON_UTF8_SSID: [u8; 4] = [0xce, 0xde, 0xcf, 0xdf];

fn emit(attrs: &[Nl80211Attr]) -> Vec<u8> {
    let mut raw = Vec::new();
    for attr in attrs {
        attr.emit(&mut raw).unwrap();
    }
    raw
}

fn emit_elements(elements: &[Ieee80211Element]) -> Vec<u8> {
    let elements = Ieee80211Elements(elements.to_vec());
    let mut raw = Vec::new();
    elements.emit(&mut raw).unwrap();
    raw
}

fn parse(raw: &[u8]) -> Nl80211Message {
    Nl80211Message::parse_with_param(
        raw,
        GenlHeader {
            cmd: NL80211_CMD_GET_SCAN,
            version: 1,
        },
    )
    .unwrap()
}

#[test]
fn ssid_exposes_bytes_and_utf8_view() {
    let ssid = Nl80211Ssid::from(b"Test\0WIFI".as_slice());
    assert_eq!(b"Test\0WIFI", ssid.as_bytes());
    assert_eq!(Some("Test\0WIFI"), ssid.as_str());
}

#[test]
fn ssid_without_utf8_has_no_string_view() {
    let ssid = Nl80211Ssid::from(NON_UTF8_SSID.as_slice());
    assert_eq!(NON_UTF8_SSID, ssid.as_bytes());
    assert_eq!(None, ssid.as_str());
}

#[test]
fn attr_ssid_roundtrips_as_one_attribute() {
    for ssid in [
        Nl80211Ssid::from("Test-WIFI"),
        Nl80211Ssid::from(b"Test\0WIFI".as_slice()),
        Nl80211Ssid::from(NON_UTF8_SSID.as_slice()),
    ] {
        let raw = emit(&[Nl80211Attr::Ssid(ssid.clone())]);
        assert_eq!(parse(&raw).attributes, vec![Nl80211Attr::Ssid(ssid)]);
    }
}

#[test]
fn scan_ssids_roundtrip_without_derived_attributes() {
    let ssids = vec![
        Nl80211Ssid::from("Test-WIFI"),
        Nl80211Ssid::default(),
        Nl80211Ssid::from(NON_UTF8_SSID.as_slice()),
    ];
    let raw = emit(&[Nl80211Attr::ScanSsids(ssids.clone())]);
    assert_eq!(parse(&raw).attributes, vec![Nl80211Attr::ScanSsids(ssids)]);
}

#[test]
fn information_element_ssid_roundtrips_without_derived_elements() {
    for ssid in [
        Nl80211Ssid::from("Test-WIFI"),
        Nl80211Ssid::from(NON_UTF8_SSID.as_slice()),
    ] {
        let elements = vec![Ieee80211Element::Ssid(ssid)];
        let raw = emit_elements(&elements);
        assert_eq!(Ieee80211Elements::parse(&raw).unwrap().0, elements);
    }
}

#[test]
fn sched_scan_match_ssid_roundtrips_without_derived_attributes() {
    let attrs = vec![Nl80211Attr::SchedScanMatch(vec![Nl80211SchedScanMatch(
        vec![Nl80211SchedScanMatchAttr::Ssid(Nl80211Ssid::from(
            NON_UTF8_SSID.as_slice(),
        ))],
    )])];
    let raw = emit(&attrs);
    assert_eq!(parse(&raw).attributes, attrs);
}
