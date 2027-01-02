// SPDX-License-Identifier: MIT

use genetlink::RawGenlMessage;
use netlink_packet_core::{
    Emitable, NetlinkDeserializable, NetlinkHeader, NetlinkMessage,
    NetlinkPayload, Nla, ParseableParametrized,
};
use netlink_packet_generic::{GenlHeader, GenlMessage};

use crate::{
    Ieee80211AkmSuite, Ieee80211CapabilityInfo, Ieee80211CipherSuite,
    Ieee80211RsnCapabilities, Nl80211Attr, Nl80211BssParsed, Nl80211BssUseFor,
    Nl80211Command, Nl80211Message, Nl80211Scan, Nl80211ScanFlags,
    Nl80211ScanParsed, Nl80211SchedScanMatch, Nl80211SchedScanMatchAttr,
    Nl80211SchedScanPlan, Nl80211SchedScanPlanAttr, Nl80211Ssid,
};

const NL80211_CMD_START_SCHED_SCAN: u8 = 75;

// `Nl80211Scan::socket_owner(true)` adds `NL80211_ATTR_SOCKET_OWNER` to a
// scheduled scan request. The captured flag bytes are the
// `NL80211_ATTR_SOCKET_OWNER` from the `NL80211_CMD_ASSOCIATE` request in
// `tests/connect.rs` (`04 00 cc 00`); the kernel accepts the same flag on
// `NL80211_CMD_START_SCHED_SCAN`.
#[test]
fn test_sched_scan_builder_socket_owner() {
    let attrs = Nl80211Scan::new(4)
        .ssids(vec![
            Nl80211Ssid::default(),
            Nl80211Ssid::new("WifiRefTest").unwrap(),
        ])
        .socket_owner(true)
        .schedule_scan_match(vec![Nl80211SchedScanMatch(vec![
            Nl80211SchedScanMatchAttr::Ssid(
                Nl80211Ssid::new("WifiRefTest").unwrap(),
            ),
        ])])
        .schedule_scan_plan(vec![Nl80211SchedScanPlan(vec![
            Nl80211SchedScanPlanAttr::Interval(10),
        ])])
        .build();

    assert_eq!(
        attrs,
        vec![
            Nl80211Attr::IfIndex(4),
            Nl80211Attr::ScanSsids(vec![
                Nl80211Ssid::default(),
                Nl80211Ssid::new("WifiRefTest").unwrap(),
            ]),
            Nl80211Attr::SchedScanMatch(vec![Nl80211SchedScanMatch(vec![
                Nl80211SchedScanMatchAttr::Ssid(
                    Nl80211Ssid::new("WifiRefTest").unwrap(),
                ),
            ])]),
            Nl80211Attr::SocketOwner,
            Nl80211Attr::SchedScanPlans(vec![Nl80211SchedScanPlan(vec![
                Nl80211SchedScanPlanAttr::Interval(10),
            ])]),
        ]
    );

    let mut buf = Vec::new();
    Nl80211Attr::SocketOwner.emit(&mut buf).unwrap();
    assert_eq!(buf, vec![0x04, 0x00, 0xcc, 0x00]);
}

#[test]
fn test_sched_scan_builder_socket_owner_false() {
    let attrs = Nl80211Scan::new(4)
        .socket_owner(true)
        .socket_owner(false)
        .build();

    assert!(!attrs.contains(&Nl80211Attr::SocketOwner));
}

// Passive scanning removes the nested `NL80211_ATTR_SCAN_SSIDS` attribute;
// active scanning restores the wildcard SSID.
#[test]
fn test_passive_scan_ssids() {
    assert_eq!(
        vec![Nl80211Attr::IfIndex(4)],
        Nl80211Scan::new(4).passive(true).build()
    );
    assert_eq!(
        vec![
            Nl80211Attr::IfIndex(4),
            Nl80211Attr::ScanSsids(vec![Nl80211Ssid::default()]),
        ],
        Nl80211Scan::new(4).passive(false).build()
    );
}

// Emit and re-parse a `NL80211_CMD_START_SCHED_SCAN` built with
// `socket_owner(true)` to validate the generated message round-trips.
#[test]
fn test_sched_scan_builder_message_round_trip() {
    let attributes = Nl80211Scan::new(4)
        .socket_owner(true)
        .schedule_scan_plan(vec![Nl80211SchedScanPlan(vec![
            Nl80211SchedScanPlanAttr::Interval(10),
        ])])
        .build();

    let family_id = 0x2a;

    let expected = GenlMessage::new(
        GenlHeader {
            cmd: NL80211_CMD_START_SCHED_SCAN,
            version: 0,
        },
        Nl80211Message::new(Nl80211Command::StartSchedScan, attributes),
        family_id,
    );

    let mut buf = Vec::new();
    expected.emit(&mut buf).unwrap();

    let mut netlink_header = NetlinkHeader::default();
    netlink_header.message_type = family_id;

    let parsed =
        GenlMessage::<Nl80211Message>::deserialize(&netlink_header, &buf)
            .unwrap();

    assert!(
        parsed
            .payload
            .attributes
            .contains(&Nl80211Attr::SocketOwner)
    );

    let mut re_emitted = Vec::new();
    parsed.emit(&mut re_emitted).unwrap();
    assert_eq!(buf, re_emitted);
}

// Captured `NL80211_CMD_NEW_SCAN_RESULTS` dump reply for a WPA3-SAE AP. The
// BSS information elements are parsed into the SSID and RSN fields and the
// parsed model builds the original attribute list back.
#[test]
fn test_captured_scan_reply_bss_parsed() {
    let raw = vec![
        0x3c, 0x01, 0x00, 0x00, 0x32, 0x00, 0x02, 0x00, 0x9c, 0x74, 0x8e, 0x95,
        0x7c, 0x9d, 0xc0, 0x3f, 0x22, 0x01, 0x00, 0x00, 0x08, 0x00, 0x2e, 0x00,
        0x32, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0xd3, 0x01, 0x00, 0x00,
        0x0c, 0x00, 0x99, 0x00, 0x01, 0x00, 0x00, 0x00, 0x12, 0x00, 0x00, 0x00,
        0x0c, 0x01, 0x2f, 0x00, 0x0a, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x04, 0x00, 0x0e, 0x00, 0x0c, 0x00, 0x03, 0x00,
        0xe4, 0xbb, 0xc6, 0x0b, 0x33, 0x58, 0x06, 0x00, 0x49, 0x00, 0x06, 0x00,
        0x00, 0x09, 0x54, 0x65, 0x73, 0x74, 0x2d, 0x57, 0x49, 0x46, 0x49, 0x01,
        0x08, 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24, 0x03, 0x01, 0x01,
        0x2a, 0x01, 0x04, 0x32, 0x04, 0x30, 0x48, 0x60, 0x6c, 0x30, 0x14, 0x01,
        0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01,
        0x00, 0x00, 0x0f, 0xac, 0x08, 0xc0, 0x00, 0x3b, 0x02, 0x51, 0x00, 0x7f,
        0x08, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x0d, 0x00, 0x01, 0x81, 0x46, 0x0c, 0x33, 0x58, 0x06, 0x00,
        0x4f, 0x00, 0x0b, 0x00, 0x00, 0x09, 0x54, 0x65, 0x73, 0x74, 0x2d, 0x57,
        0x49, 0x46, 0x49, 0x01, 0x08, 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18,
        0x24, 0x03, 0x01, 0x01, 0x05, 0x04, 0x00, 0x02, 0x00, 0x00, 0x2a, 0x01,
        0x04, 0x32, 0x04, 0x30, 0x48, 0x60, 0x6c, 0x30, 0x14, 0x01, 0x00, 0x00,
        0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00,
        0x0f, 0xac, 0x08, 0xc0, 0x00, 0x3b, 0x02, 0x51, 0x00, 0x7f, 0x08, 0x04,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x06, 0x00, 0x04, 0x00,
        0x64, 0x00, 0x00, 0x00, 0x06, 0x00, 0x05, 0x00, 0x11, 0x04, 0x00, 0x00,
        0x08, 0x00, 0x02, 0x00, 0x6c, 0x09, 0x00, 0x00, 0x08, 0x00, 0x14, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x0a, 0x00, 0x47, 0x3e, 0x00, 0x00,
        0x0c, 0x00, 0x0f, 0x00, 0xfc, 0xa6, 0xd0, 0xad, 0xb1, 0x13, 0x00, 0x00,
        0x08, 0x00, 0x07, 0x00, 0x48, 0xf4, 0xff, 0xff, 0x08, 0x00, 0x17, 0x00,
        0x03, 0x00, 0x00, 0x00,
    ];
    let msg = NetlinkMessage::<RawGenlMessage>::deserialize(&raw).unwrap();
    let NetlinkPayload::InnerMessage(raw_genl) = msg.payload else {
        panic!("unexpected payload")
    };
    let genl = raw_genl.parse_into_genlmsg::<Nl80211Message>().unwrap();
    let infos = genl
        .payload
        .attributes
        .iter()
        .find_map(|attr| match attr {
            Nl80211Attr::Bss(infos) => Some(infos.clone()),
            _ => None,
        })
        .expect("no BSS in captured scan reply");

    let parsed = Nl80211BssParsed::from(infos.as_slice());
    assert_eq!(parsed.bssid, Some([0x02, 0x00, 0x00, 0x00, 0x01, 0x00]));
    assert_eq!(parsed.frequency, Some(2412));
    assert_eq!(parsed.signal_mbm, Some(-3000));
    assert_eq!(parsed.beacon_interval, Some(100));
    assert_eq!(parsed.ssid, Some(Nl80211Ssid::new("Test-WIFI").unwrap()));
    assert_eq!(
        parsed.capability,
        Some(
            Ieee80211CapabilityInfo::Ess
                | Ieee80211CapabilityInfo::Privacy
                | Ieee80211CapabilityInfo::ShortSlotTime
        )
    );
    assert_eq!(
        parsed.use_for,
        Some(Nl80211BssUseFor::Normal | Nl80211BssUseFor::MldLink)
    );
    let rsn = parsed.rsn.as_ref().expect("no RSN parsed");
    assert_eq!(rsn.group_cipher, Some(Ieee80211CipherSuite::Ccmp128));
    assert_eq!(rsn.pairwise_ciphers, vec![Ieee80211CipherSuite::Ccmp128]);
    assert_eq!(rsn.akm_suites, vec![Ieee80211AkmSuite::Sae]);
    assert_eq!(
        rsn.rsn_capabilities,
        Some(Ieee80211RsnCapabilities::Mfpc | Ieee80211RsnCapabilities::Mfpr)
    );

    let mut original = infos;
    original.sort_unstable_by_key(|a| a.kind_bare());
    let rebuilt = parsed.build().unwrap();
    assert_eq!(rebuilt, vec![Nl80211Attr::Bss(original)]);
}

// Captured `iw wlan0 scan` request: `NL80211_ATTR_IFINDEX`, a wildcard
// `NL80211_ATTR_SCAN_SSIDS` and `NL80211_ATTR_SCAN_FLAGS`
// (`NL80211_SCAN_FLAG_COLOCATED_6GHZ`).
#[test]
fn test_captured_trigger_scan_parsed() {
    let raw = vec![
        0x21, 0x00, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x2d, 0x00, 0x04, 0x00, 0x01, 0x00, 0x08, 0x00, 0x9e, 0x00,
        0x00, 0x40, 0x00, 0x00,
    ];
    let header = GenlHeader::parse(&raw[..4]).unwrap();
    let msg = Nl80211Message::parse_with_param(&raw[4..], header).unwrap();
    let parsed = Nl80211ScanParsed::from(&msg);
    assert_eq!(parsed.if_index, Some(2));
    assert_eq!(parsed.ssids, Some(vec![Nl80211Ssid::default()]));
    assert_eq!(parsed.scan_flags, Some(Nl80211ScanFlags::Colocated6Ghz));

    let rebuilt = parsed.build(Nl80211Command::TriggerScan).unwrap();
    assert_eq!(rebuilt.attributes, msg.attributes);
}
