// SPDX-License-Identifier: MIT

use netlink_packet_core::EthernetProtocol;

use crate::{
    Ieee80211AkmSuite, Ieee80211CipherSuite, Nl80211Associate, Nl80211Attr,
    Nl80211AuthType, Nl80211Authenticate, Nl80211Ssid, Nl80211UseMfp,
    Nl80211WpaVersions,
};

const AP_BSSID: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x01, 0x00];
const FREQ_MHZ: u32 = 2412;
const TEST_SSID: &str = "Test-WIFI";

#[test]
fn test_authenticate_open_builder() {
    let attrs = Nl80211Authenticate::new(464)
        .mac(AP_BSSID)
        .frequency(FREQ_MHZ)
        .ssid(Nl80211Ssid::new(TEST_SSID).unwrap())
        .auth_type(Nl80211AuthType::OpenSystem)
        .build();

    assert_eq!(5, attrs.len());
    assert!(attrs.contains(&Nl80211Attr::IfIndex(464)));
    assert!(attrs.contains(&Nl80211Attr::Mac(AP_BSSID)));
    assert!(attrs.contains(&Nl80211Attr::WiphyFreq(FREQ_MHZ)));
    assert!(
        attrs
            .contains(&Nl80211Attr::Ssid(Nl80211Ssid::new(TEST_SSID).unwrap()))
    );
    assert!(
        attrs.contains(&Nl80211Attr::AuthType(Nl80211AuthType::OpenSystem))
    );
}

#[test]
fn test_authenticate_sae_commit_builder() {
    let auth_data = vec![0x11; 102];
    let attrs = Nl80211Authenticate::new(467)
        .mac(AP_BSSID)
        .frequency(FREQ_MHZ)
        .ssid(Nl80211Ssid::new(TEST_SSID).unwrap())
        .auth_type(Nl80211AuthType::Sae)
        .auth_data(auth_data.clone())
        .build();

    assert_eq!(6, attrs.len());
    assert!(attrs.contains(&Nl80211Attr::IfIndex(467)));
    assert!(attrs.contains(&Nl80211Attr::Mac(AP_BSSID)));
    assert!(attrs.contains(&Nl80211Attr::WiphyFreq(FREQ_MHZ)));
    assert!(
        attrs
            .contains(&Nl80211Attr::Ssid(Nl80211Ssid::new(TEST_SSID).unwrap()))
    );
    assert!(attrs.contains(&Nl80211Attr::AuthType(Nl80211AuthType::Sae)));
    assert!(attrs.contains(&Nl80211Attr::AuthData(auth_data)));
}

#[test]
fn test_authenticate_sae_confirm_builder() {
    let auth_data = vec![0x22; 38];
    let attrs = Nl80211Authenticate::new(467)
        .mac(AP_BSSID)
        .frequency(FREQ_MHZ)
        .ssid(Nl80211Ssid::new(TEST_SSID).unwrap())
        .auth_type(Nl80211AuthType::Sae)
        .auth_data(auth_data.clone())
        .build();

    assert_eq!(6, attrs.len());
    assert!(attrs.contains(&Nl80211Attr::AuthData(auth_data)));
}

#[test]
fn test_associate_wpa2_builder() {
    let ie = vec![0x30, 0x00];
    let attrs = Nl80211Associate::new(464)
        .mac(AP_BSSID)
        .frequency(FREQ_MHZ)
        .ssid(Nl80211Ssid::new(TEST_SSID).unwrap())
        .ie(ie.clone())
        .wpa_versions(Nl80211WpaVersions::Wpa2)
        .ciphers_pairwise(vec![Ieee80211CipherSuite::Ccmp128])
        .cipher_group(Ieee80211CipherSuite::Ccmp128)
        .akm_suites(vec![Ieee80211AkmSuite::Psk])
        .control_port_ethertype(EthernetProtocol::Pae)
        .control_port_over_nl80211(true)
        .socket_owner(true)
        .build();

    assert!(attrs.contains(&Nl80211Attr::IfIndex(464)));
    assert!(attrs.contains(&Nl80211Attr::Mac(AP_BSSID)));
    assert!(attrs.contains(&Nl80211Attr::WiphyFreq(FREQ_MHZ)));
    assert!(
        attrs
            .contains(&Nl80211Attr::Ssid(Nl80211Ssid::new(TEST_SSID).unwrap()))
    );
    assert!(attrs.contains(&Nl80211Attr::Ie(ie)));
    assert!(
        attrs.contains(&Nl80211Attr::WpaVersions(Nl80211WpaVersions::Wpa2))
    );
    assert!(attrs.contains(&Nl80211Attr::CipherSuitesPairwise(vec![
        Ieee80211CipherSuite::Ccmp128
    ])));
    assert!(attrs.contains(&Nl80211Attr::CipherSuiteGroup(
        Ieee80211CipherSuite::Ccmp128
    )));
    assert!(
        attrs.contains(&Nl80211Attr::AkmSuites(vec![Ieee80211AkmSuite::Psk]))
    );
    assert!(
        attrs.contains(&Nl80211Attr::ControlPortEthertype(
            EthernetProtocol::Pae
        ))
    );
    assert!(attrs.contains(&Nl80211Attr::ControlPortOverNl80211));
    assert!(attrs.contains(&Nl80211Attr::SocketOwner));
}

#[test]
fn test_associate_control_port_builder() {
    let attrs = Nl80211Associate::new(464)
        .mac(AP_BSSID)
        .frequency(FREQ_MHZ)
        .ssid(Nl80211Ssid::new(TEST_SSID).unwrap())
        .control_port(true)
        .control_port_ethertype(EthernetProtocol::Pae)
        .control_port_no_encrypt(true)
        .build();

    assert!(attrs.contains(&Nl80211Attr::ControlPort));
    assert!(attrs.contains(&Nl80211Attr::ControlPortNoEncrypt));

    let attrs = Nl80211Associate::new(464)
        .control_port(false)
        .control_port_no_encrypt(false)
        .build();

    assert!(!attrs.contains(&Nl80211Attr::ControlPort));
    assert!(!attrs.contains(&Nl80211Attr::ControlPortNoEncrypt));
}

#[test]
fn test_associate_sae_builder() {
    let ie = vec![0x30, 0x00];
    let attrs = Nl80211Associate::new(467)
        .mac(AP_BSSID)
        .frequency(FREQ_MHZ)
        .ssid(Nl80211Ssid::new(TEST_SSID).unwrap())
        .ie(ie.clone())
        .wpa_versions(Nl80211WpaVersions::Wpa3)
        .ciphers_pairwise(vec![Ieee80211CipherSuite::Ccmp128])
        .cipher_group(Ieee80211CipherSuite::Ccmp128)
        .akm_suites(vec![Ieee80211AkmSuite::Sae])
        .control_port_ethertype(EthernetProtocol::Pae)
        .control_port_over_nl80211(true)
        .use_mfp(Nl80211UseMfp::Required)
        .socket_owner(true)
        .build();

    assert!(attrs.contains(&Nl80211Attr::IfIndex(467)));
    assert!(attrs.contains(&Nl80211Attr::Ie(ie)));
    assert!(
        attrs.contains(&Nl80211Attr::WpaVersions(Nl80211WpaVersions::Wpa3))
    );
    assert!(
        attrs.contains(&Nl80211Attr::AkmSuites(vec![Ieee80211AkmSuite::Sae]))
    );
    assert!(attrs.contains(&Nl80211Attr::UseMfp(Nl80211UseMfp::Required)));
    assert!(attrs.contains(&Nl80211Attr::ControlPortOverNl80211));
    assert!(attrs.contains(&Nl80211Attr::SocketOwner));
}
