// SPDX-License-Identifier: MIT

use netlink_packet_core::{Nla, NlaBuffer, Parseable};

use crate::{
    Ieee80211OperatingClass, Nl80211BandIftypeAttr, Nl80211BandInfo,
    Nl80211InterfaceType,
};

#[test]
fn interface_type_values_match_kernel() {
    assert_eq!(13, u32::from(Nl80211InterfaceType::NanData));
    assert_eq!(14, u32::from(Nl80211InterfaceType::Pd));
    assert_eq!(
        Nl80211InterfaceType::NanData,
        Nl80211InterfaceType::from(13)
    );
    assert_eq!(Nl80211InterfaceType::Pd, Nl80211InterfaceType::from(14));
}

#[test]
fn nested_interface_type_is_a_zero_length_flag() {
    let mut raw = Vec::new();
    Nl80211InterfaceType::Station.emit(&mut raw).unwrap();

    assert_eq!(4, raw.len());
    assert_eq!(
        u16::from_ne_bytes([raw[2], raw[3]]),
        u32::from(Nl80211InterfaceType::Station) as u16
    );
}

// Captured NL80211_BAND_ATTR_IFTYPE_DATA for the 5 GHz band of an Intel AX
// card from https://github.com/rust-netlink/wl-nl80211/issues/112.
#[cfg(not(target_endian = "big"))]
#[test]
fn parse_band_iftype_data_array() {
    let raw = hex::decode(concat!(
        "c8000900680001000c00010004000200040008000a0002000178208ac0ab0000",
        "0f0003000c3f0e09fd098c160ff0010010000400fafffafffafffaffffffffff",
        "1d000500611cc771000000000000000000000000000000000000000000000000",
        "0c000700dd060017350801005c0002000c00010004000300040009000a000200",
        "0170000a000000000f0003000c200e090009800401c0000010000400fafffaff",
        "fafffaffffffffff1d000500611cc77100000000000000000000000000000000",
        "0000000000000000",
    ))
    .unwrap();

    let parsed =
        Nl80211BandInfo::parse(&NlaBuffer::new(&raw).unwrap()).unwrap();
    let Nl80211BandInfo::IftypeData(entries) = &parsed else {
        panic!("expected NL80211_BAND_ATTR_IFTYPE_DATA, got {parsed:?}");
    };

    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].index, 1);
    assert_eq!(entries[1].index, 2);
    assert_eq!(entries[0].attributes.len(), 6);
    assert_eq!(entries[1].attributes.len(), 5);
    assert_eq!(
        entries[0].attributes[0],
        Nl80211BandIftypeAttr::IfTypes(vec![
            Nl80211InterfaceType::Station,
            Nl80211InterfaceType::P2pClient,
        ])
    );
    assert_eq!(
        entries[1].attributes[0],
        Nl80211BandIftypeAttr::IfTypes(vec![
            Nl80211InterfaceType::Ap,
            Nl80211InterfaceType::P2pGo,
        ])
    );
    assert!(matches!(
        entries[0].attributes[1],
        Nl80211BandIftypeAttr::HeCapMac(_)
    ));
    assert!(matches!(
        entries[0].attributes[2],
        Nl80211BandIftypeAttr::HeCapPhy(_)
    ));
    assert!(matches!(
        entries[0].attributes[3],
        Nl80211BandIftypeAttr::HeCapMcsSet(_)
    ));
    assert!(matches!(
        entries[0].attributes[4],
        Nl80211BandIftypeAttr::HeCapPpeThreshold(_)
    ));
    assert_eq!(
        entries[0].attributes[5],
        Nl80211BandIftypeAttr::VendorElems(vec![
            0xdd, 0x06, 0x00, 0x17, 0x35, 0x08, 0x01, 0x00,
        ])
    );
    assert!(matches!(
        entries[1].attributes[1],
        Nl80211BandIftypeAttr::HeCapMac(_)
    ));
    assert!(matches!(
        entries[1].attributes[2],
        Nl80211BandIftypeAttr::HeCapPhy(_)
    ));
    assert!(matches!(
        entries[1].attributes[3],
        Nl80211BandIftypeAttr::HeCapMcsSet(_)
    ));
    assert!(matches!(
        entries[1].attributes[4],
        Nl80211BandIftypeAttr::HeCapPpeThreshold(_)
    ));

    let Nl80211BandIftypeAttr::HeCapPhy(phy) = &entries[0].attributes[2] else {
        unreachable!()
    };
    assert_eq!(
        phy.0,
        [
            0x0c, 0x3f, 0x0e, 0x09, 0xfd, 0x09, 0x8c, 0x16, 0x0f, 0xf0, 0x01,
        ]
    );
    assert_eq!(phy.supported_channel_width_set(), 0b110);

    let mut emitted = Vec::new();
    parsed.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
}

#[test]
fn operating_class_channel_to_freq_2ghz() {
    assert_eq!(
        Ieee80211OperatingClass::from(81).channel_to_freq(1),
        Some(2412)
    );
    assert_eq!(
        Ieee80211OperatingClass::from(81).channel_to_freq(6),
        Some(2437)
    );
    assert_eq!(
        Ieee80211OperatingClass::from(81).channel_to_freq(13),
        Some(2472)
    );
    assert_eq!(
        Ieee80211OperatingClass::from(82).channel_to_freq(14),
        Some(2484)
    );
    assert_eq!(Ieee80211OperatingClass::from(81).channel_to_freq(14), None);
}

#[test]
fn operating_class_channel_to_freq_5ghz() {
    assert_eq!(
        Ieee80211OperatingClass::from(115).channel_to_freq(36),
        Some(5180)
    );
    assert_eq!(
        Ieee80211OperatingClass::from(124).channel_to_freq(149),
        Some(5745)
    );
    assert_eq!(
        Ieee80211OperatingClass::from(128).channel_to_freq(177),
        Some(5885)
    );
    assert_eq!(Ieee80211OperatingClass::from(115).channel_to_freq(20), None);
}

#[test]
fn operating_class_channel_to_freq_6ghz() {
    assert_eq!(
        Ieee80211OperatingClass::from(131).channel_to_freq(1),
        Some(5955)
    );
    assert_eq!(
        Ieee80211OperatingClass::from(131).channel_to_freq(5),
        Some(5975)
    );
    assert_eq!(
        Ieee80211OperatingClass::from(155).channel_to_freq(233),
        Some(7115)
    );
    assert_eq!(Ieee80211OperatingClass::from(131).channel_to_freq(2), None);
}

#[test]
fn operating_class_channel_to_freq_unknown() {
    assert_eq!(Ieee80211OperatingClass::from(200).channel_to_freq(1), None);
    assert_eq!(Ieee80211OperatingClass::from(0).channel_to_freq(6), None);
}
