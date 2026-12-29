// SPDX-License-Identifier: MIT

use netlink_packet_core::{NlasIterator, Parseable};

use crate::{
    Nl80211Attr, Nl80211Command, Nl80211Iftype, Nl80211InterfaceParsed,
};

fn parse_attrs(raw: &[u8]) -> Vec<Nl80211Attr> {
    NlasIterator::new(raw)
        .unwrap()
        .map(|nla| Nl80211Attr::parse(&nla).unwrap())
        .collect()
}

// Captured `NL80211_CMD_SET_INTERFACE` request from hostapd switching an
// interface to AP mode, addressed by wdev id.
#[test]
fn test_captured_set_interface_parsed() {
    let raw = vec![
        0x28, 0x00, 0x00, 0x00, 0x2b, 0x00, 0x05, 0x00, 0x52, 0x71, 0xdc, 0x94,
        0xcc, 0xe4, 0x44, 0x61, 0x06, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x99, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x17, 0x00, 0x00, 0x00, 0x08, 0x00, 0x05, 0x00,
        0x03, 0x00, 0x00, 0x00,
    ];
    let attrs = parse_attrs(&raw[20..]);
    let parsed = Nl80211InterfaceParsed::from(attrs.clone());
    assert_eq!(parsed.wdev, Some(0x17_0000_0001));
    assert_eq!(parsed.iftype, Some(Nl80211Iftype::Ap));

    let msg = parsed.build(Nl80211Command::SetInterface).unwrap();
    let mut expected = attrs;
    expected.sort_unstable_by_key(|attr| {
        use netlink_packet_core::Nla;
        attr.kind_bare()
    });
    assert_eq!(msg.attributes, expected);
}
