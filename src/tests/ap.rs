// SPDX-License-Identifier: MIT

use netlink_packet_core::{EthernetProtocol, Parseable};

use crate::{
    Ieee80211CapabilityInfo, Ieee80211ElementHeCap, Ieee80211ElementHtCap,
    Nl80211AclPolicy, Nl80211ApSettingsFlags, Nl80211Attr, Nl80211AuthType,
    Nl80211ChannelWidth, Nl80211Command, Nl80211HiddenSsid, Nl80211MacAcl,
    Nl80211RadarDetect, Nl80211Ssid, Nl80211StaFlagUpdate, Nl80211StaFlags,
    Nl80211StartAp, Nl80211StationAdd, Nl80211StationDel, Nl80211StationSet,
    Nl80211StopAp,
};

#[test]
fn test_start_ap_builder() {
    let beacon_head = vec![0x11; 60];
    let beacon_tail = vec![0x22; 23];
    let ie_probe_resp = vec![0x33; 10];
    let ie_assoc_resp = vec![0x44; 10];
    let attrs = Nl80211StartAp::new(571)
        .ssid(Nl80211Ssid::new("Test-WIFI").unwrap())
        .beacon_head(beacon_head.clone())
        .beacon_tail(beacon_tail.clone())
        .beacon_interval(100)
        .dtim_period(2)
        .hidden_ssid(Nl80211HiddenSsid::NotInUse)
        .auth_type(Nl80211AuthType::OpenSystem)
        .control_port(true)
        .control_port_ethertype(EthernetProtocol::Pae)
        .ap_settings_flags(Nl80211ApSettingsFlags::ExternalAuthSupport)
        .ap_isolate(true)
        .ie_probe_resp(ie_probe_resp.clone())
        .ie_assoc_resp(ie_assoc_resp.clone())
        .frequency(2412)
        .build();

    assert!(attrs.contains(&Nl80211Attr::IfIndex(571)));
    assert!(
        attrs.contains(&Nl80211Attr::Ssid(
            Nl80211Ssid::new("Test-WIFI").unwrap()
        ))
    );
    assert!(attrs.contains(&Nl80211Attr::BeaconHead(beacon_head)));
    assert!(attrs.contains(&Nl80211Attr::BeaconTail(beacon_tail)));
    assert!(attrs.contains(&Nl80211Attr::BeaconInterval(100)));
    assert!(attrs.contains(&Nl80211Attr::DtimPeriod(2)));
    assert!(
        attrs.contains(&Nl80211Attr::HiddenSsid(Nl80211HiddenSsid::NotInUse))
    );
    assert!(
        attrs.contains(&Nl80211Attr::AuthType(Nl80211AuthType::OpenSystem))
    );
    assert!(attrs.contains(&Nl80211Attr::ControlPort));
    assert!(attrs.contains(&Nl80211Attr::ApIsolate(true)));
    assert!(
        attrs.contains(&Nl80211Attr::ControlPortEthertype(
            EthernetProtocol::Pae
        ))
    );
    assert!(attrs.contains(&Nl80211Attr::ApSettingsFlags(
        Nl80211ApSettingsFlags::ExternalAuthSupport
    )));
    assert!(attrs.contains(&Nl80211Attr::IeProbeResp(ie_probe_resp)));
    assert!(attrs.contains(&Nl80211Attr::IeAssocResp(ie_assoc_resp)));
    assert!(attrs.contains(&Nl80211Attr::WiphyFreq(2412)));
}

#[test]
fn test_start_ap_builder_control_port_disable() {
    let attrs = Nl80211StartAp::new(571)
        .control_port(true)
        .control_port_ethertype(EthernetProtocol::Pae)
        .control_port(false)
        .build();

    assert!(!attrs.contains(&Nl80211Attr::ControlPort));
    assert!(
        attrs.contains(&Nl80211Attr::ControlPortEthertype(
            EthernetProtocol::Pae
        ))
    );
}

#[test]
fn test_stop_ap_builder() {
    assert_eq!(
        vec![Nl80211Attr::IfIndex(571)],
        Nl80211StopAp::new(571).build()
    );
}

#[test]
fn test_new_station_builder() {
    let mac = [0x02, 0x00, 0x00, 0x00, 0x01, 0x00];
    let update = Nl80211StaFlagUpdate {
        mask: Nl80211StaFlags::Authenticated | Nl80211StaFlags::Associated,
        set: Nl80211StaFlags::empty(),
    };
    let ht_cap = Ieee80211ElementHtCap::parse(&[0x11; 26]).unwrap();
    let he_cap = Ieee80211ElementHeCap::parse(&[0x22; 21]).unwrap();
    let attrs = Nl80211StationAdd::new(571, mac)
        .supported_rates(vec![0x02, 0x04, 0x0b, 0x16])
        .capability(Ieee80211CapabilityInfo::empty())
        .aid(1)
        .listen_interval(0)
        .flags2(update.clone())
        .ht_capability(ht_cap.clone())
        .he_capability(he_cap.clone())
        .build();
    assert_eq!(9, attrs.len());
    assert!(attrs.contains(&Nl80211Attr::Mac(mac)));
    assert!(attrs.contains(&Nl80211Attr::IfIndex(571)));
    assert!(attrs.contains(&Nl80211Attr::StaSupportedRates(vec![
        0x02, 0x04, 0x0b, 0x16
    ])));
    assert!(attrs.contains(&Nl80211Attr::StaCapability(
        Ieee80211CapabilityInfo::empty()
    )));
    assert!(attrs.contains(&Nl80211Attr::StaAid(1)));
    assert!(attrs.contains(&Nl80211Attr::StaListenInterval(0)));
    assert!(attrs.contains(&Nl80211Attr::StaFlags2(update)));
    assert!(attrs.contains(&Nl80211Attr::HtCapability(ht_cap)));
    assert!(attrs.contains(&Nl80211Attr::HeCapability(he_cap)));
}

#[test]
fn test_set_station_builder() {
    let mac = [0x02, 0x00, 0x00, 0x00, 0x01, 0x00];
    let rates = vec![
        0x02, 0x04, 0x0b, 0x16, 0x0c, 0x12, 0x18, 0x24, 0x30, 0x48, 0x60, 0x6c,
    ];
    let flags = Nl80211StaFlags::ShortPreamble
        | Nl80211StaFlags::Authenticated
        | Nl80211StaFlags::Associated;
    let update = Nl80211StaFlagUpdate {
        mask: flags,
        set: flags,
    };
    let attrs = Nl80211StationSet::new(571, mac)
        .supported_rates(rates.clone())
        .capability(Ieee80211CapabilityInfo::from_bits_retain(0x0420))
        .aid(1)
        .listen_interval(5)
        .flags2(update.clone())
        .build();

    assert!(attrs.contains(&Nl80211Attr::Mac(mac)));
    assert!(attrs.contains(&Nl80211Attr::StaAid(1)));
    assert!(attrs.contains(&Nl80211Attr::StaListenInterval(5)));
    assert!(attrs.contains(&Nl80211Attr::StaCapability(
        Ieee80211CapabilityInfo::from_bits_retain(0x0420)
    )));
    assert!(attrs.contains(&Nl80211Attr::StaSupportedRates(rates)));
    assert!(attrs.contains(&Nl80211Attr::StaFlags2(update)));
}

#[test]
fn test_del_station_builder() {
    let mac = [0x02, 0x00, 0x00, 0x00, 0x01, 0x00];
    let attrs = Nl80211StationDel::new(571, mac).build();
    assert_eq!(
        vec![Nl80211Attr::IfIndex(571), Nl80211Attr::Mac(mac)],
        attrs
    );
}

#[test]
fn test_radar_detect_builder() {
    let attrs = Nl80211RadarDetect::new(7)
        .frequency(5260)
        .channel_width(Nl80211ChannelWidth::Mhz80)
        .center_frequency(5290)
        .build();
    assert_eq!(
        vec![
            Nl80211Attr::IfIndex(7),
            Nl80211Attr::WiphyFreq(5260),
            Nl80211Attr::ChannelWidth(Nl80211ChannelWidth::Mhz80),
            Nl80211Attr::CenterFreq1(5290),
        ],
        attrs
    );
}

#[test]
fn test_mac_acl_builder() {
    let mac = [0x02, 0x00, 0x00, 0x00, 0x01, 0x00];
    let attrs = Nl80211MacAcl::new(7)
        .policy(Nl80211AclPolicy::DenyUnlessListed)
        .macs(vec![mac])
        .build();
    assert_eq!(
        vec![
            Nl80211Attr::IfIndex(7),
            Nl80211Attr::AclPolicy(Nl80211AclPolicy::DenyUnlessListed),
            Nl80211Attr::MacAddrs(vec![mac]),
        ],
        attrs
    );
}

#[test]
fn test_ap_commands() {
    assert_eq!(u8::from(Nl80211Command::StartAp), 15);
    assert_eq!(u8::from(Nl80211Command::StopAp), 16);
    assert_eq!(u8::from(Nl80211Command::NewStation), 19);
    assert_eq!(u8::from(Nl80211Command::SetStation), 18);
    assert_eq!(u8::from(Nl80211Command::DelStation), 20);
}
