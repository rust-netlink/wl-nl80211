// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    Emitable, NetlinkDeserializable, NetlinkHeader, Nla,
};
use netlink_packet_generic::{GenlHeader, GenlMessage};

use crate::{
    Nl80211Attr, Nl80211Command, Nl80211Message, Nl80211Scan,
    Nl80211SchedScanMatch, Nl80211SchedScanMatchAttr, Nl80211SchedScanPlan,
    Nl80211SchedScanPlanAttr, Nl80211Ssid,
};

const NL80211_CMD_START_SCHED_SCAN: u8 = 75;

// `Nl80211Scan::socket_owner()` adds `NL80211_ATTR_SOCKET_OWNER` to a
// scheduled scan request. The captured flag bytes are the
// `NL80211_ATTR_SOCKET_OWNER` from the `NL80211_CMD_ASSOCIATE` request in
// `tests/connect.rs` (`04 00 cc 00`); the kernel accepts the same flag on
// `NL80211_CMD_START_SCHED_SCAN`.
#[test]
fn test_sched_scan_builder_socket_owner() {
    let attrs = Nl80211Scan::new(4)
        .ssids(vec!["".to_string(), "WifiRefTest".to_string()])
        .socket_owner()
        .schedule_scan_match(vec![Nl80211SchedScanMatch(vec![
            Nl80211SchedScanMatchAttr::Ssid(Nl80211Ssid::from("WifiRefTest")),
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
                Nl80211Ssid::from("WifiRefTest"),
            ]),
            Nl80211Attr::SchedScanMatch(vec![Nl80211SchedScanMatch(vec![
                Nl80211SchedScanMatchAttr::Ssid(Nl80211Ssid::from(
                    "WifiRefTest"
                )),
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
// `socket_owner()` to validate the generated message round-trips.
#[test]
fn test_sched_scan_builder_message_round_trip() {
    let attributes = Nl80211Scan::new(4)
        .socket_owner()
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
