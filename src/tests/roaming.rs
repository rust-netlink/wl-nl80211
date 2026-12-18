// SPDX-License-Identifier: MIT

use netlink_packet_core::{Emitable, NlasIterator, Parseable};

use crate::{
    Ieee80211Pmkid, Nl80211Associate, Nl80211Attr, Nl80211Command,
    Nl80211Message, Nl80211Pmk, Nl80211Pmksa,
};

fn emit_message_attributes(
    cmd: Nl80211Command,
    attributes: Vec<Nl80211Attr>,
) -> Vec<u8> {
    let msg = Nl80211Message::new(cmd, attributes);
    let mut buf = Vec::new();
    msg.emit(&mut buf).unwrap();
    buf
}

fn parse_message_attributes(raw: &[u8]) -> Vec<Nl80211Attr> {
    NlasIterator::new(raw)
        .unwrap()
        .map(|nla| Nl80211Attr::parse(&nla).unwrap())
        .collect()
}

// The association request of a reassociation carries the new BSSID in
// NL80211_ATTR_MAC and the current one in NL80211_ATTR_PREV_BSSID.
#[test]
fn test_associate_prev_bssid() {
    let buf = emit_message_attributes(
        Nl80211Command::Associate,
        Nl80211Associate::new(3)
            .mac([0x02, 0x00, 0x00, 0x00, 0x02, 0x00])
            .prev_bssid([0x02, 0x00, 0x00, 0x00, 0x01, 0x00])
            .build(),
    );
    assert_eq!(
        vec![
            Nl80211Attr::IfIndex(3),
            Nl80211Attr::Mac([0x02, 0x00, 0x00, 0x00, 0x02, 0x00]),
            Nl80211Attr::PrevBssid([0x02, 0x00, 0x00, 0x00, 0x01, 0x00]),
        ],
        parse_message_attributes(&buf)
    );
}

// NL80211_CMD_SET_PMKSA carries PMKID + MAC (BSSID) + PMK (the kernel's
// nl80211_set_pmksa requires PMKID and MAC; PMK is the cache content).
#[test]
fn test_set_pmksa_builder() {
    let buf = emit_message_attributes(
        Nl80211Command::SetPmksa,
        Nl80211Pmksa::new(3)
            .pmkid(Ieee80211Pmkid([0x11; 16]))
            .mac([0x02, 0x00, 0x00, 0x00, 0x01, 0x00])
            .pmk(vec![0x22; 32])
            .pmk_lifetime(43200)
            .pmk_reauth_threshold(70)
            .build(),
    );
    // The builder emits attributes sorted by their netlink kind.
    assert_eq!(
        vec![
            Nl80211Attr::IfIndex(3),
            Nl80211Attr::Mac([0x02, 0x00, 0x00, 0x00, 0x01, 0x00]),
            Nl80211Attr::Pmkid(Ieee80211Pmkid([0x11; 16])),
            Nl80211Attr::Pmk(vec![0x22; 32]),
            Nl80211Attr::PmkLifetime(43200),
            Nl80211Attr::PmkReauthThreshold(70),
        ],
        parse_message_attributes(&buf)
    );
}

// NL80211_CMD_DEL_PMKSA only needs PMKID + MAC.
#[test]
fn test_del_pmksa_builder() {
    let buf = emit_message_attributes(
        Nl80211Command::DelPmksa,
        Nl80211Pmksa::new(3)
            .pmkid(Ieee80211Pmkid([0x11; 16]))
            .mac([0x02, 0x00, 0x00, 0x00, 0x01, 0x00])
            .build(),
    );
    assert_eq!(
        vec![
            Nl80211Attr::IfIndex(3),
            Nl80211Attr::Mac([0x02, 0x00, 0x00, 0x00, 0x01, 0x00]),
            Nl80211Attr::Pmkid(Ieee80211Pmkid([0x11; 16])),
        ],
        parse_message_attributes(&buf)
    );
}

// NL80211_CMD_SET_PMK carries just the PMK material.
#[test]
fn test_set_pmk_builder() {
    let buf = emit_message_attributes(
        Nl80211Command::SetPmk,
        Nl80211Pmk::new(3).pmk(vec![0x33; 32]).build(),
    );
    assert_eq!(
        vec![Nl80211Attr::IfIndex(3), Nl80211Attr::Pmk(vec![0x33; 32])],
        parse_message_attributes(&buf)
    );
}
