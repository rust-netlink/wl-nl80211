// SPDX-License-Identifier: MIT

use netlink_packet_core::{EthernetProtocol, ParseableParametrized};
use netlink_packet_generic::GenlHeader;

use crate::{
    Ieee80211AkmSuite, Ieee80211CipherSuite, Ieee80211Pmkid,
    Ieee80211StatusCode, Nl80211Attr, Nl80211AuthType, Nl80211Command,
    Nl80211Connect, Nl80211ConnectParsed, Nl80211ExternalAuth, Nl80211Message,
    Nl80211Ssid, Nl80211UseMfp, Nl80211WpaVersions,
};

// `Nl80211ExternalAuth::pmkid()` adds the optional PMKID used to cache a
// PMKSA after a successful externally performed SAE authentication.
#[test]
fn test_external_auth_builder_pmkid() {
    let pmkid = Ieee80211Pmkid([0x42; 16]);
    let attrs = Nl80211ExternalAuth::new(7)
        .ssid(Nl80211Ssid::new("Test-WIFI").unwrap())
        .bssid([0x02, 0x00, 0x00, 0x00, 0x01, 0x00])
        .status_code(Ieee80211StatusCode::Success)
        .pmkid(pmkid)
        .build();

    assert_eq!(
        vec![
            Nl80211Attr::IfIndex(7),
            Nl80211Attr::Ssid(Nl80211Ssid::new("Test-WIFI").unwrap()),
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
    assert!(
        attrs.contains(&Nl80211Attr::Ssid(
            Nl80211Ssid::new("Test-WIFI").unwrap()
        ))
    );
    assert!(attrs.contains(&Nl80211Attr::Privacy));
    assert!(
        attrs.contains(&Nl80211Attr::WpaVersions(Nl80211WpaVersions::Wpa2))
    );
    assert!(attrs.contains(&Nl80211Attr::CipherSuitesPairwise(vec![
        Ieee80211CipherSuite::Ccmp128,
    ])));
    assert!(attrs.contains(&Nl80211Attr::CipherSuiteGroup(
        Ieee80211CipherSuite::Ccmp128
    )));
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
        .ssid(Nl80211Ssid::new("Test-WIFI").unwrap())
        .wpa_versions(Nl80211WpaVersions::Wpa2)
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
        .ssid(Nl80211Ssid::new("Test-WIFI").unwrap())
        .wpa_versions(Nl80211WpaVersions::Wpa2)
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
        .ssid(Nl80211Ssid::new("Test-WIFI").unwrap())
        .wpa_versions(Nl80211WpaVersions::Wpa2)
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

#[test]
fn test_connect_builder_prev_bssid_and_control_port_no_encrypt() {
    let prev_bssid = [0x02, 0x00, 0x00, 0x00, 0x01, 0x00];
    let attrs = Nl80211Connect::new(7)
        .mac([0x02, 0x00, 0x00, 0x00, 0x02, 0x00])
        .prev_bssid(prev_bssid)
        .control_port_ethertype(EthernetProtocol::Pae)
        .control_port_no_encrypt(true)
        .build();

    assert!(attrs.contains(&Nl80211Attr::PrevBssid(prev_bssid)));
    assert!(attrs.contains(&Nl80211Attr::ControlPortNoEncrypt));

    let attrs = Nl80211Connect::new(7)
        .control_port_no_encrypt(false)
        .build();
    assert!(!attrs.contains(&Nl80211Attr::ControlPortNoEncrypt));
}

// Captured FullMAC `NL80211_CMD_CONNECT` request with environment-specific
// values normalized. Parsing it into `Nl80211ConnectParsed` and building it
// again keeps the modeled attributes and drops the unmodeled hints.
#[test]
fn test_captured_fullmac_connect_parsed() {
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
        0x04, 0x00, 0x2c, 0x00,
    ];
    let header = GenlHeader::parse(&raw[..4]).unwrap();
    let message = Nl80211Message::parse_with_param(&raw[4..], header).unwrap();
    let ie = match message.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::Ie(ie) => Some(ie.clone()),
        _ => None,
    }) {
        Some(ie) => ie,
        None => panic!("captured connect request has no IE"),
    };

    let parsed = Nl80211ConnectParsed::from(&message);

    assert_eq!(parsed.if_index, Some(2));
    assert_eq!(
        parsed.ssid,
        Some(Nl80211Ssid::new("fullmac-test-01").unwrap())
    );
    assert_eq!(parsed.mac, Some([0x02, 0x00, 0x00, 0x00, 0x01, 0x00]));
    assert_eq!(parsed.frequency, Some(2412));
    assert_eq!(parsed.auth_type, Some(Nl80211AuthType::Sae));
    assert_eq!(parsed.wpa_versions, Some(Nl80211WpaVersions::Wpa3));
    assert_eq!(
        parsed.ciphers_pairwise,
        Some(vec![Ieee80211CipherSuite::Ccmp128])
    );
    assert_eq!(parsed.cipher_group, Some(Ieee80211CipherSuite::Ccmp128));
    assert_eq!(
        parsed.akm_suites,
        Some(vec![Ieee80211AkmSuite::SaeGroupDependentHash])
    );
    assert_eq!(parsed.use_mfp, Some(Nl80211UseMfp::Required));
    assert_eq!(parsed.privacy, Some(true));
    assert_eq!(parsed.control_port, Some(true));
    assert_eq!(parsed.control_port_ethertype, Some(EthernetProtocol::Pae));
    assert_eq!(parsed.external_auth_support, Some(true));
    assert_eq!(parsed.socket_owner, Some(true));
    assert_eq!(parsed.ie, Some(ie.clone()));

    let rebuilt = parsed.build(Nl80211Command::Connect).unwrap();
    assert_eq!(rebuilt.attributes.len(), 16);
    for attr in [
        Nl80211Attr::IfIndex(2),
        Nl80211Attr::Ssid(Nl80211Ssid::new("fullmac-test-01").unwrap()),
        Nl80211Attr::Mac([0x02, 0x00, 0x00, 0x00, 0x01, 0x00]),
        Nl80211Attr::WiphyFreq(2412),
        Nl80211Attr::AuthType(Nl80211AuthType::Sae),
        Nl80211Attr::WpaVersions(Nl80211WpaVersions::Wpa3),
        Nl80211Attr::CipherSuitesPairwise(vec![Ieee80211CipherSuite::Ccmp128]),
        Nl80211Attr::CipherSuiteGroup(Ieee80211CipherSuite::Ccmp128),
        Nl80211Attr::AkmSuites(vec![Ieee80211AkmSuite::SaeGroupDependentHash]),
        Nl80211Attr::UseMfp(Nl80211UseMfp::Required),
        Nl80211Attr::Privacy,
        Nl80211Attr::ControlPort,
        Nl80211Attr::ControlPortEthertype(EthernetProtocol::Pae),
        Nl80211Attr::ExternalAuthSupport,
        Nl80211Attr::SocketOwner,
        Nl80211Attr::Ie(ie),
    ] {
        assert!(rebuilt.attributes.contains(&attr), "missing {attr:?}");
    }
}
