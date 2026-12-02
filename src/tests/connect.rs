// SPDX-License-Identifier: MIT

// On-wire `NL80211_ATTR_*` bytes captured on the `nl0` netlink monitor while
// associating to a WPA3-Personal AP (hostapd + mac80211_hwsim) driven by
// wpa_supplicant. Each `raw` blob is a single netlink attribute (length, type,
// value), padded to the netlink 4-byte alignment, taken from the
// `NL80211_CMD_AUTHENTICATE` / `NL80211_CMD_ASSOCIATE` messages. They validate
// our parsing and emitting against what the kernel and userspace exchange.
//
// One full `NL80211_CMD_CONNECT` message was captured from a FullMAC device.
// Environment-specific interface, BSSID, and SSID values are normalized.

use netlink_packet_core::{
    Emitable, EthernetProtocol, Nla, NlaBuffer, Parseable,
    ParseableParametrized,
};
use netlink_packet_generic::GenlHeader;

use crate::{
    Ieee80211AkmSuite, Ieee80211CipherSuite, Ieee80211Element,
    Ieee80211ElementRsn, Ieee80211Elements, Ieee80211RsnCapabilities,
    Ieee80211StatusCode, Nl80211Attr, Nl80211AuthType, Nl80211Command,
    Nl80211Connect, Nl80211ExternalAuth, Nl80211Message, Nl80211Ssid,
    Nl80211UseMfp, Nl80211WpaVersions,
};

// NL80211_ATTR_AUTH_TYPE = NL80211_AUTHTYPE_SAE (from CMD_AUTHENTICATE).
#[test]
fn test_captured_auth_type_sae() {
    let raw = vec![0x08, 0x00, 0x35, 0x00, 0x04, 0x00, 0x00, 0x00];
    let expected = Nl80211Attr::AuthType(Nl80211AuthType::Sae);
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_WPA_VERSIONS = NL80211_WPA_VERSION_3.
#[test]
fn test_captured_wpa_versions() {
    let raw = vec![0x08, 0x00, 0x4b, 0x00, 0x04, 0x00, 0x00, 0x00];
    let expected = Nl80211Attr::WpaVersions(Nl80211WpaVersions::WPA3);
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_CIPHER_SUITES_PAIRWISE = 00-0f-ac:4 (CCMP-128).
#[test]
fn test_captured_ciphers_pairwise() {
    let raw = vec![0x08, 0x00, 0x49, 0x00, 0x04, 0xac, 0x0f, 0x00];
    let expected =
        Nl80211Attr::CiphersPairwise(vec![Ieee80211CipherSuite::Ccmp128]);
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_CIPHER_SUITE_GROUP = 00-0f-ac:4 (CCMP-128).
#[test]
fn test_captured_cipher_group() {
    let raw = vec![0x08, 0x00, 0x4a, 0x00, 0x04, 0xac, 0x0f, 0x00];
    let expected = Nl80211Attr::CipherGroup(Ieee80211CipherSuite::Ccmp128);
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_AKM_SUITES = 00-0f-ac:8 (SAE).
#[test]
fn test_captured_akm_suites() {
    let raw = vec![0x08, 0x00, 0x4c, 0x00, 0x08, 0xac, 0x0f, 0x00];
    let expected = Nl80211Attr::AkmSuites(vec![Ieee80211AkmSuite::Sae]);
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_USE_MFP = NL80211_MFP_REQUIRED.
#[test]
fn test_captured_use_mfp() {
    let raw = vec![0x08, 0x00, 0x42, 0x00, 0x01, 0x00, 0x00, 0x00];
    let expected = Nl80211Attr::UseMfp(Nl80211UseMfp::Required);
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_SOCKET_OWNER (flag).
#[test]
fn test_captured_socket_owner() {
    let raw = vec![0x04, 0x00, 0xcc, 0x00];
    let expected = Nl80211Attr::SocketOwner;
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_CONTROL_PORT_OVER_NL80211 (flag) from the association request.
#[test]
fn test_captured_control_port_over_nl80211() {
    let raw = vec![0x04, 0x00, 0x08, 0x01];
    let expected = Nl80211Attr::ControlPortOverNl80211;
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_STATUS_CODE = 0 (success) from the CMD_CONNECT event.
#[test]
fn test_captured_status_code() {
    let raw = vec![0x06, 0x00, 0x48, 0x00, 0x00, 0x00, 0x00, 0x00];
    let expected = Nl80211Attr::StatusCode(Ieee80211StatusCode::Success);
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_REQ_IE (77) from the successful CMD_CONNECT event captured
// in `tests/event.rs` (`test_captured_connect_result_event`): the
// (re)association request IEs as sent out by the card (SSID, rates, RSN,
// extended capabilities).
#[test]
fn test_captured_req_ie() {
    let raw = vec![
        0x60, 0x00, 0x4d, 0x00, 0x00, 0x09, 0x54, 0x65, 0x73, 0x74, 0x2d, 0x57,
        0x49, 0x46, 0x49, 0x01, 0x08, 0x02, 0x04, 0x0b, 0x16, 0x0c, 0x12, 0x18,
        0x24, 0x32, 0x04, 0x30, 0x48, 0x60, 0x6c, 0x30, 0x1a, 0x01, 0x00, 0x00,
        0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00,
        0x0f, 0xac, 0x08, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x0f, 0xac, 0x06, 0x7f,
        0x0a, 0x04, 0x00, 0x4a, 0x02, 0x01, 0x40, 0x00, 0x40, 0x00, 0x01, 0x3b,
        0x17, 0x51, 0x51, 0x52, 0x53, 0x54, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78,
        0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f, 0x80, 0x81, 0x00, 0x82, 0x80,
    ];
    let expected = Nl80211Attr::ReqIe(raw[4..].to_vec());
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_RESP_IE (78) from the same captured CMD_CONNECT event: the
// (re)association response IEs as sent by the peer (rates, extended
// capabilities). The attribute is followed by two bytes of netlink padding.
#[test]
fn test_captured_resp_ie() {
    let raw = vec![
        0x1e, 0x00, 0x4e, 0x00, 0x01, 0x08, 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12,
        0x18, 0x24, 0x32, 0x04, 0x30, 0x48, 0x60, 0x6c, 0x7f, 0x08, 0x04, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00,
    ];
    let expected = Nl80211Attr::RespIe(raw[4..30].to_vec());
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_IE value from the association request: the RSN information
// element (plus extended capabilities and supported operating classes) that
// wpa_supplicant inserts. Parsed with `Ieee80211Elements::parse()`.
#[test]
fn test_captured_ie_rsn() {
    let raw = vec![
        0x30, 0x1a, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f,
        0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x08, 0xc0, 0x00, 0x00, 0x00,
        0x00, 0x0f, 0xac, 0x06, 0x7f, 0x0a, 0x04, 0x00, 0x4a, 0x02, 0x01, 0x40,
        0x00, 0x40, 0x00, 0x01, 0x3b, 0x17, 0x51, 0x51, 0x52, 0x53, 0x54, 0x73,
        0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f,
        0x80, 0x81, 0x00, 0x82, 0x80,
    ];
    let expected = Ieee80211Elements(vec![
        Ieee80211Element::Rsn(Ieee80211ElementRsn {
            version: 1,
            group_cipher: Some(Ieee80211CipherSuite::Ccmp128),
            pairwise_ciphers: vec![Ieee80211CipherSuite::Ccmp128],
            akm_suites: vec![Ieee80211AkmSuite::Sae],
            rsn_capabilities: Some(
                Ieee80211RsnCapabilities::Mfpr | Ieee80211RsnCapabilities::Mfpc,
            ),
            pmkids: vec![],
            group_mgmt_cipher: Some(Ieee80211CipherSuite::BipCmac128),
        }),
        Ieee80211Element::Other(127, vec![4, 0, 74, 2, 1, 64, 0, 64, 0, 1]),
        Ieee80211Element::Other(
            59,
            vec![
                81, 81, 82, 83, 84, 115, 116, 117, 118, 119, 120, 121, 122,
                123, 124, 125, 126, 127, 128, 129, 0, 130, 128,
            ],
        ),
    ]);
    assert_eq!(expected, Ieee80211Elements::parse(&raw).unwrap());
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// NL80211_ATTR_FRAME: the (re)association response management frame
// delivered to userspace in the CMD_ASSOCIATE event.
#[test]
fn test_captured_frame() {
    let raw = vec![
        0x3c, 0x00, 0x33, 0x00, 0x10, 0x00, 0x3a, 0x01, 0x02, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x01, 0x00, 0xb0, 0x01, 0x11, 0x04, 0x00, 0x00, 0x01, 0xc0, 0x01, 0x08,
        0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24, 0x32, 0x04, 0x30, 0x48,
        0x60, 0x6c, 0x7f, 0x08, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40,
    ];
    let expected = Nl80211Attr::Frame(vec![
        0x10, 0x00, 0x3a, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0xb0, 0x01,
        0x11, 0x04, 0x00, 0x00, 0x01, 0xc0, 0x01, 0x08, 0x82, 0x84, 0x8b, 0x96,
        0x0c, 0x12, 0x18, 0x24, 0x32, 0x04, 0x30, 0x48, 0x60, 0x6c, 0x7f, 0x08,
        0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40,
    ]);
    assert_eq!(
        expected,
        Nl80211Attr::parse(&NlaBuffer::new(&raw).unwrap()).unwrap()
    );
    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();
    assert_eq!(buf, raw);
}

// Captured FullMAC `NL80211_CMD_CONNECT` request with environment-specific
// values normalized. Selector 00-0f-ac:24 is called SAE-EXT-KEY by
// wpa_supplicant; this crate currently names it `SaeGroupDependentHash`.
#[test]
fn test_captured_fullmac_connect_sae_ext_key_request() {
    let raw = vec![
        0x2e, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x04, 0x00, 0xcc, 0x00, 0x0a, 0x00, 0x06, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x0a, 0x00, 0xc8, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x26, 0x00, 0x6c, 0x09, 0x00, 0x00,
        0x08, 0x00, 0xc9, 0x00, 0x6c, 0x09, 0x00, 0x00, 0x13, 0x00, 0x34, 0x00,
        0x66, 0x75, 0x6c, 0x6c, 0x6d, 0x61, 0x63, 0x2d, 0x74, 0x65, 0x73, 0x74,
        0x2d, 0x30, 0x31, 0x00, 0x2e, 0x00, 0x2a, 0x00, 0x30, 0x1a, 0x01, 0x00,
        0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00,
        0x00, 0x0f, 0xac, 0x18, 0xcc, 0x00, 0x00, 0x00, 0x00, 0x0f, 0xac, 0x06,
        0x7f, 0x04, 0x00, 0x00, 0x0a, 0x02, 0x3b, 0x03, 0x51, 0x51, 0x52, 0xf4,
        0x01, 0x20, 0x00, 0x00, 0x08, 0x00, 0x4b, 0x00, 0x04, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x49, 0x00, 0x04, 0xac, 0x0f, 0x00, 0x08, 0x00, 0x4a, 0x00,
        0x04, 0xac, 0x0f, 0x00, 0x08, 0x00, 0x4c, 0x00, 0x18, 0xac, 0x0f, 0x00,
        0x04, 0x00, 0x44, 0x00, 0x06, 0x00, 0x66, 0x00, 0x8e, 0x88, 0x00, 0x00,
        0x04, 0x00, 0x05, 0x01, 0x04, 0x00, 0x3b, 0x01, 0x08, 0x00, 0x42, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x2a, 0x01, 0x03, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x35, 0x00, 0x04, 0x00, 0x00, 0x00, 0x04, 0x00, 0x46, 0x00,
        0x04, 0x00, 0xcc, 0x00,
    ];
    let header = GenlHeader::parse(&raw[..4]).unwrap();
    let message = Nl80211Message::parse_with_param(&raw[4..], header).unwrap();

    assert_eq!(Nl80211Command::Connect, message.cmd);
    assert_eq!(21, message.attributes.len());
    assert!(message.attributes.contains(&Nl80211Attr::IfIndex(2)));
    assert!(
        message
            .attributes
            .contains(&Nl80211Attr::Mac([0x02, 0x00, 0x00, 0x00, 0x01, 0x00,]))
    );
    assert!(message.attributes.contains(&Nl80211Attr::WiphyFreq(2412)));
    assert!(
        message
            .attributes
            .contains(&Nl80211Attr::Ssid(Nl80211Ssid::from("fullmac-test-01")))
    );
    assert!(
        message
            .attributes
            .contains(&Nl80211Attr::AuthType(Nl80211AuthType::Sae))
    );
    assert!(
        message
            .attributes
            .contains(&Nl80211Attr::WpaVersions(Nl80211WpaVersions::WPA3))
    );
    assert!(
        message
            .attributes
            .contains(&Nl80211Attr::CiphersPairwise(vec![
                Ieee80211CipherSuite::Ccmp128
            ],))
    );
    assert!(
        message.attributes.contains(&Nl80211Attr::CipherGroup(
            Ieee80211CipherSuite::Ccmp128,
        ))
    );
    assert!(message.attributes.contains(&Nl80211Attr::AkmSuites(vec![
        Ieee80211AkmSuite::SaeGroupDependentHash,
    ])));
    assert!(
        message
            .attributes
            .contains(&Nl80211Attr::UseMfp(Nl80211UseMfp::Required,))
    );
    assert!(message.attributes.contains(&Nl80211Attr::Privacy));
    assert!(message.attributes.contains(&Nl80211Attr::ControlPort));
    assert!(
        message
            .attributes
            .contains(&Nl80211Attr::ControlPortEthertype(
                EthernetProtocol::Pae
            ))
    );
    assert!(
        message
            .attributes
            .contains(&Nl80211Attr::ExternalAuthSupport)
    );
    assert!(message.attributes.contains(&Nl80211Attr::SocketOwner));
}

// `Nl80211ExternalAuth::pmkid()` adds the optional PMKID used to cache a
// PMKSA after a successful externally performed SAE authentication.
#[test]
fn test_external_auth_builder_pmkid() {
    let pmkid = vec![0x42; 16];
    let attrs = Nl80211ExternalAuth::new(7)
        .ssid("Test-WIFI")
        .bssid([0x02, 0x00, 0x00, 0x00, 0x01, 0x00])
        .status_code(Ieee80211StatusCode::Success)
        .pmkid(pmkid.clone())
        .build();

    assert_eq!(
        vec![
            Nl80211Attr::IfIndex(7),
            Nl80211Attr::Ssid(Nl80211Ssid::from("Test-WIFI")),
            Nl80211Attr::StatusCode(Ieee80211StatusCode::Success),
            Nl80211Attr::Pmkid(pmkid),
            Nl80211Attr::Bssid([0x02, 0x00, 0x00, 0x00, 0x01, 0x00]),
        ],
        attrs
    );
}

fn assert_fullmac_connect_attrs(
    attrs: &[Nl80211Attr],
    akm: Ieee80211AkmSuite,
    mfp: Option<Nl80211UseMfp>,
) {
    assert!(attrs.contains(&Nl80211Attr::IfIndex(7)));
    assert!(attrs.contains(&Nl80211Attr::Ssid(Nl80211Ssid::from("Test-WIFI"))));
    assert!(attrs.contains(&Nl80211Attr::Privacy));
    assert!(
        attrs.contains(&Nl80211Attr::WpaVersions(Nl80211WpaVersions::WPA2))
    );
    assert!(attrs.contains(&Nl80211Attr::CiphersPairwise(vec![
        Ieee80211CipherSuite::Ccmp128,
    ])));
    assert!(
        attrs
            .contains(&Nl80211Attr::CipherGroup(Ieee80211CipherSuite::Ccmp128))
    );
    assert!(attrs.contains(&Nl80211Attr::AkmSuites(vec![akm])));
    assert!(attrs.contains(&Nl80211Attr::ControlPort));
    assert!(
        attrs.contains(&Nl80211Attr::ControlPortEthertype(
            EthernetProtocol::Pae
        ))
    );
    assert!(attrs.contains(&Nl80211Attr::ControlPortOverNl80211));
    assert!(attrs.contains(&Nl80211Attr::SocketOwner));
    if let Some(mfp) = mfp {
        assert!(attrs.contains(&Nl80211Attr::UseMfp(mfp)));
    }
}

#[test]
fn test_connect_builder_fullmac_psk() {
    let attrs = Nl80211Connect::new(7)
        .ssid("Test-WIFI")
        .wpa_versions(Nl80211WpaVersions::WPA2)
        .ciphers_pairwise(vec![Ieee80211CipherSuite::Ccmp128])
        .cipher_group(Ieee80211CipherSuite::Ccmp128)
        .akm_suites(vec![Ieee80211AkmSuite::Psk])
        .privacy(true)
        .control_port(true)
        .control_port_ethertype(EthernetProtocol::Pae)
        .control_port_over_nl80211(true)
        .socket_owner(true)
        .build();

    assert_eq!(11, attrs.len());
    assert_fullmac_connect_attrs(&attrs, Ieee80211AkmSuite::Psk, None);
}

#[test]
fn test_connect_builder_fullmac_1x() {
    let attrs = Nl80211Connect::new(7)
        .ssid("Test-WIFI")
        .wpa_versions(Nl80211WpaVersions::WPA2)
        .ciphers_pairwise(vec![Ieee80211CipherSuite::Ccmp128])
        .cipher_group(Ieee80211CipherSuite::Ccmp128)
        .akm_suites(vec![Ieee80211AkmSuite::Ieee8021x])
        .privacy(true)
        .control_port(true)
        .control_port_ethertype(EthernetProtocol::Pae)
        .control_port_over_nl80211(true)
        .socket_owner(true)
        .build();

    assert_eq!(11, attrs.len());
    assert_fullmac_connect_attrs(&attrs, Ieee80211AkmSuite::Ieee8021x, None);
}

#[test]
fn test_connect_builder_fullmac_owe() {
    let attrs = Nl80211Connect::new(7)
        .ssid("Test-WIFI")
        .wpa_versions(Nl80211WpaVersions::WPA2)
        .ciphers_pairwise(vec![Ieee80211CipherSuite::Ccmp128])
        .cipher_group(Ieee80211CipherSuite::Ccmp128)
        .akm_suites(vec![Ieee80211AkmSuite::Owe])
        .privacy(true)
        .use_mfp(Nl80211UseMfp::Required)
        .control_port(true)
        .control_port_ethertype(EthernetProtocol::Pae)
        .control_port_over_nl80211(true)
        .socket_owner(true)
        .build();

    assert_eq!(12, attrs.len());
    assert_fullmac_connect_attrs(
        &attrs,
        Ieee80211AkmSuite::Owe,
        Some(Nl80211UseMfp::Required),
    );
}
