// SPDX-License-Identifier: MIT

use netlink_packet_core::{Emitable, NlasIterator, Parseable};

use crate::{
    Ieee80211CipherSuite, Nl80211Attr, Nl80211Command, Nl80211Key,
    Nl80211KeyAttr, Nl80211KeyDefaultType, Nl80211KeyParsed, Nl80211KeyType,
    Nl80211Message,
};

fn emit_new_key_attributes(attributes: Vec<Nl80211Attr>) -> Vec<u8> {
    let msg = Nl80211Message::new(Nl80211Command::NewKey, attributes);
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

// Installing the pairwise (CCMP-128) key: NL80211_ATTR_IFINDEX,
// NL80211_ATTR_MAC, then NL80211_ATTR_KEY with KEY_DATA, KEY_CIPHER
// (00-0f-ac:4), KEY_SEQ (6-byte RSC) and KEY_IDX (0).
#[test]
fn test_captured_new_key_message_pairwise() {
    // nlmsghdr(16) + genl header(4), attributes start at offset 20.
    let raw = vec![
        0x5c, 0x00, 0x00, 0x00, 0x32, 0x00, 0x05, 0x00, 0xca, 0x75, 0x8e, 0x95,
        0xa7, 0x9b, 0xc0, 0xf4, 0x0b, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00,
        0xd0, 0x01, 0x00, 0x00, 0x0a, 0x00, 0x06, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x34, 0x00, 0x50, 0x00, 0x14, 0x00, 0x01, 0x00,
        0x7d, 0x94, 0x07, 0x6d, 0x81, 0x6d, 0x04, 0x86, 0xbf, 0x22, 0x80, 0xa9,
        0x56, 0xa7, 0xe6, 0x51, 0x08, 0x00, 0x03, 0x00, 0x04, 0xac, 0x0f, 0x00,
        0x0a, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    assert_eq!(92, raw.len());
    let attributes = Nl80211Key::new(464)
        .mac([0x02, 0x00, 0x00, 0x00, 0x01, 0x00])
        .key_data(vec![
            0x7d, 0x94, 0x07, 0x6d, 0x81, 0x6d, 0x04, 0x86, 0xbf, 0x22, 0x80,
            0xa9, 0x56, 0xa7, 0xe6, 0x51,
        ])
        .key_index(0)
        .cipher(Ieee80211CipherSuite::Ccmp128)
        .seq(vec![0u8; 6])
        .build();
    assert_eq!(&raw[20..], emit_new_key_attributes(attributes));
}

// Installing the group key (CCMP-128) at index 1: same shape but no
// NL80211_ATTR_MAC and KEY_IDX (1).
#[test]
fn test_captured_new_key_message_group() {
    let raw = vec![
        0x50, 0x00, 0x00, 0x00, 0x32, 0x00, 0x05, 0x00, 0xcb, 0x75, 0x8e, 0x95,
        0xa7, 0x9b, 0xc0, 0xf4, 0x0b, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00,
        0xd0, 0x01, 0x00, 0x00, 0x34, 0x00, 0x50, 0x00, 0x14, 0x00, 0x01, 0x00,
        0xb6, 0x29, 0xc4, 0x84, 0x95, 0x0e, 0x72, 0x3e, 0x1e, 0xfc, 0xe5, 0x31,
        0x1e, 0x68, 0x2d, 0xf8, 0x08, 0x00, 0x03, 0x00, 0x04, 0xac, 0x0f, 0x00,
        0x0a, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00,
    ];
    assert_eq!(80, raw.len());
    let attributes = Nl80211Key::new(464)
        .key_data(vec![
            0xb6, 0x29, 0xc4, 0x84, 0x95, 0x0e, 0x72, 0x3e, 0x1e, 0xfc, 0xe5,
            0x31, 0x1e, 0x68, 0x2d, 0xf8,
        ])
        .key_index(1)
        .cipher(Ieee80211CipherSuite::Ccmp128)
        .seq(vec![0u8; 6])
        .build();
    assert_eq!(&raw[20..], emit_new_key_attributes(attributes));
}

// The convenience constructors add what wpa_supplicant leaves off the wire:
// NL80211_KEY_TYPE, and for the GTK the default-multicast
// NL80211_KEY_DEFAULT_TYPES (the SET_KEY form of which is validated against
// a capture above).
#[test]
fn test_new_key_conveniences() {
    let ptk = emit_new_key_attributes(
        Nl80211Key::new_ptk(
            464,
            [0x02, 0x00, 0x00, 0x00, 0x01, 0x00],
            vec![0xaa; 16],
        )
        .build(),
    );
    assert_eq!(
        vec![
            Nl80211Attr::IfIndex(464),
            Nl80211Attr::Mac([0x02, 0x00, 0x00, 0x00, 0x01, 0x00]),
            Nl80211Attr::Key(vec![
                Nl80211KeyAttr::Data(vec![0xaa; 16]),
                Nl80211KeyAttr::Cipher(0x000F_AC04),
                Nl80211KeyAttr::Idx(0),
                Nl80211KeyAttr::Type(Nl80211KeyType::Pairwise),
            ]),
        ],
        parse_message_attributes(&ptk)
    );

    let gtk = emit_new_key_attributes(
        Nl80211Key::new_gtk(464, vec![0xbb; 16], 1).build(),
    );
    assert_eq!(
        vec![
            Nl80211Attr::IfIndex(464),
            Nl80211Attr::Key(vec![
                Nl80211KeyAttr::Data(vec![0xbb; 16]),
                Nl80211KeyAttr::Cipher(0x000F_AC04),
                Nl80211KeyAttr::Idx(1),
                Nl80211KeyAttr::Type(Nl80211KeyType::Group),
                Nl80211KeyAttr::DefaultTypes(vec![
                    Nl80211KeyDefaultType::Multicast
                ]),
            ]),
        ],
        parse_message_attributes(&gtk)
    );
}

// The IGTK convenience installs BIP-CMAC-128 (00-0f-ac:6) at the AP-assigned
// index (4-5) with the IPN as KEY_SEQ and the NL80211_KEY_DEFAULT_MGMT flag.
#[test]
fn test_new_key_igtk_convenience() {
    let igtk = emit_new_key_attributes(
        Nl80211Key::new_igtk(464, vec![0xcc; 16], 4, vec![0x01; 6]).build(),
    );
    assert_eq!(
        vec![
            Nl80211Attr::IfIndex(464),
            Nl80211Attr::Key(vec![
                Nl80211KeyAttr::Data(vec![0xcc; 16]),
                Nl80211KeyAttr::Cipher(0x000F_AC06),
                Nl80211KeyAttr::Seq(vec![0x01; 6]),
                Nl80211KeyAttr::Idx(4),
                Nl80211KeyAttr::Type(Nl80211KeyType::Group),
                Nl80211KeyAttr::DefaultMgmt,
            ]),
        ],
        parse_message_attributes(&igtk)
    );
}

// The BIGTK convenience installs BIP-CMAC-128 at index 6-7 without the
// default-management flag (beacon protection is RX-only).
#[test]
fn test_new_key_bigtk_convenience() {
    let bigtk = emit_new_key_attributes(
        Nl80211Key::new_bigtk(464, vec![0xdd; 16], 6, vec![0x02; 6]).build(),
    );
    assert_eq!(
        vec![
            Nl80211Attr::IfIndex(464),
            Nl80211Attr::Key(vec![
                Nl80211KeyAttr::Data(vec![0xdd; 16]),
                Nl80211KeyAttr::Cipher(0x000F_AC06),
                Nl80211KeyAttr::Seq(vec![0x02; 6]),
                Nl80211KeyAttr::Idx(6),
                Nl80211KeyAttr::Type(Nl80211KeyType::Group),
            ]),
        ],
        parse_message_attributes(&bigtk)
    );
}

#[test]
fn test_new_key_default_beacon() {
    let bigtk = emit_new_key_attributes(
        Nl80211Key::new_bigtk(464, vec![0xdd; 16], 6, vec![0x02; 6])
            .default_beacon(true)
            .build(),
    );
    assert_eq!(
        vec![
            Nl80211Attr::IfIndex(464),
            Nl80211Attr::Key(vec![
                Nl80211KeyAttr::Data(vec![0xdd; 16]),
                Nl80211KeyAttr::Cipher(0x000F_AC06),
                Nl80211KeyAttr::Seq(vec![0x02; 6]),
                Nl80211KeyAttr::Idx(6),
                Nl80211KeyAttr::Type(Nl80211KeyType::Group),
                Nl80211KeyAttr::DefaultBeacon,
            ]),
        ],
        parse_message_attributes(&bigtk)
    );
}

// The two captured `NL80211_CMD_NEW_KEY` requests parse into
// `Nl80211KeyParsed` and build the same attributes back.
#[test]
fn test_captured_new_key_parsed_pairwise() {
    let raw = vec![
        0x5c, 0x00, 0x00, 0x00, 0x32, 0x00, 0x05, 0x00, 0xca, 0x75, 0x8e, 0x95,
        0xa7, 0x9b, 0xc0, 0xf4, 0x0b, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00,
        0xd0, 0x01, 0x00, 0x00, 0x0a, 0x00, 0x06, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x34, 0x00, 0x50, 0x00, 0x14, 0x00, 0x01, 0x00,
        0x7d, 0x94, 0x07, 0x6d, 0x81, 0x6d, 0x04, 0x86, 0xbf, 0x22, 0x80, 0xa9,
        0x56, 0xa7, 0xe6, 0x51, 0x08, 0x00, 0x03, 0x00, 0x04, 0xac, 0x0f, 0x00,
        0x0a, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let attrs = parse_message_attributes(&raw[20..]);
    let parsed = Nl80211KeyParsed::from(attrs.as_slice());
    assert_eq!(parsed.if_index, Some(464));
    assert_eq!(parsed.mac, Some([0x02, 0x00, 0x00, 0x00, 0x01, 0x00]));
    assert_eq!(parsed.key_index, Some(0));
    assert_eq!(parsed.cipher, Some(Ieee80211CipherSuite::Ccmp128));
    assert_eq!(parsed.seq, Some(vec![0u8; 6]));
    assert_eq!(parsed.key_data.as_ref().map(Vec::len), Some(16));

    let rebuilt = parsed.build(Nl80211Command::NewKey).unwrap();
    assert_eq!(rebuilt.attributes, attrs);
}

#[test]
fn test_captured_new_key_parsed_group() {
    let raw = vec![
        0x50, 0x00, 0x00, 0x00, 0x32, 0x00, 0x05, 0x00, 0xcb, 0x75, 0x8e, 0x95,
        0xa7, 0x9b, 0xc0, 0xf4, 0x0b, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00,
        0xd0, 0x01, 0x00, 0x00, 0x34, 0x00, 0x50, 0x00, 0x14, 0x00, 0x01, 0x00,
        0xb6, 0x29, 0xc4, 0x84, 0x95, 0x0e, 0x72, 0x3e, 0x1e, 0xfc, 0xe5, 0x31,
        0x1e, 0x68, 0x2d, 0xf8, 0x08, 0x00, 0x03, 0x00, 0x04, 0xac, 0x0f, 0x00,
        0x0a, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x05, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00,
    ];
    let attrs = parse_message_attributes(&raw[20..]);
    let parsed = Nl80211KeyParsed::from(attrs.as_slice());
    assert_eq!(parsed.if_index, Some(464));
    assert_eq!(parsed.key_index, Some(1));
    assert_eq!(parsed.cipher, Some(Ieee80211CipherSuite::Ccmp128));
    assert_eq!(parsed.key_data.as_ref().map(Vec::len), Some(16));

    let rebuilt = parsed.build(Nl80211Command::NewKey).unwrap();
    assert_eq!(rebuilt.attributes, attrs);
}

#[test]
fn test_new_key_default_and_mode_builder() {
    let attrs = Nl80211Key::new(464)
        .key_data(vec![0xee; 16])
        .key_index(1)
        .key_type(Nl80211KeyType::Group)
        .default(true)
        .key_mode(1)
        .build();

    assert_eq!(
        vec![
            Nl80211Attr::IfIndex(464),
            Nl80211Attr::Key(vec![
                Nl80211KeyAttr::Data(vec![0xee; 16]),
                Nl80211KeyAttr::Cipher(0x000F_AC04),
                Nl80211KeyAttr::Idx(1),
                Nl80211KeyAttr::Type(Nl80211KeyType::Group),
                Nl80211KeyAttr::Default,
                Nl80211KeyAttr::Mode(1),
            ]),
        ],
        attrs
    );
}
