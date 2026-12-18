// SPDX-License-Identifier: MIT

use netlink_packet_core::EthernetProtocol;

use crate::{
    Ieee80211AkmSuite, Ieee80211CipherSuite, Ieee80211Pmkid,
    Ieee80211StatusCode, Nl80211Attr, Nl80211Connect, Nl80211ExternalAuth,
    Nl80211Ssid, Nl80211UseMfp, Nl80211WpaVersions,
};

// `Nl80211ExternalAuth::pmkid()` adds the optional PMKID used to cache a
// PMKSA after a successful externally performed SAE authentication.
#[test]
fn test_external_auth_builder_pmkid() {
    let pmkid = Ieee80211Pmkid([0x42; 16]);
    let attrs = Nl80211ExternalAuth::new(7)
        .ssid("Test-WIFI")
        .bssid([0x02, 0x00, 0x00, 0x00, 0x01, 0x00])
        .status_code(Ieee80211StatusCode::Success)
        .pmkid(pmkid)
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
        .ssid("Test-WIFI")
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
        .ssid("Test-WIFI")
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
        .ssid("Test-WIFI")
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
