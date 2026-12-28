// SPDX-License-Identifier: MIT

use genetlink::RawGenlMessage;
use netlink_packet_core::{Emitable, NetlinkMessage, NetlinkPayload};
use netlink_packet_generic::GenlMessage;

use crate::{
    Nl80211Attr, Nl80211Command, Nl80211Cqm, Nl80211CqmAttr,
    Nl80211CqmRssiThresholdEvent, Nl80211Event, Nl80211EventKind,
    Nl80211Message,
};

// The SET_CQM request builder must attach the CQM attribute to the
// interface.
#[test]
fn test_cqm_request_builder() {
    let attrs = Nl80211Cqm::new(7).rssi_thold(-70).rssi_hyst(5).build();
    assert_eq!(
        attrs,
        vec![
            Nl80211Attr::IfIndex(7),
            Nl80211Attr::Cqm(vec![
                Nl80211CqmAttr::RssiThold(-70),
                Nl80211CqmAttr::RssiHyst(5),
            ]),
        ]
    );
}

// `NL80211_CMD_SET_CQM` (63) request captured on the `nl0` nlmon netlink
// monitor while shulid connected to a mac80211_hwsim hostapd AP (fixed
// -30 dBm signal) and armed the connection quality monitor at
// -10 dBm / 5 dBm hysteresis: nl80211 family id 0x2c, ifindex 574.
// Deserialize the full message and verify the command + attributes; the
// builder must reproduce exactly the captured attribute bytes.
#[test]
fn test_captured_set_cqm_message() {
    let raw = vec![
        0x30, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x05, 0x00, 0x10, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x3f, 0x01, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00,
        0x3e, 0x02, 0x00, 0x00, 0x14, 0x00, 0x5e, 0x80, 0x08, 0x00, 0x01, 0x00,
        0xf6, 0xff, 0xff, 0xff, 0x08, 0x00, 0x02, 0x00, 0x05, 0x00, 0x00, 0x00,
    ];
    let msg = parse_request(&raw);
    assert_eq!(Nl80211Command::SetCqm, msg.cmd);
    assert_eq!(
        vec![
            Nl80211Attr::IfIndex(574),
            Nl80211Attr::Cqm(vec![
                Nl80211CqmAttr::RssiThold(-10),
                Nl80211CqmAttr::RssiHyst(5),
            ]),
        ],
        msg.attributes
    );
    let attributes = Nl80211Cqm::new(574).rssi_thold(-10).rssi_hyst(5).build();
    assert_eq!(&raw[20..], emit_attributes(attributes));
}

// `NL80211_CMD_NOTIFY_CQM` (64) event captured on the same run: the
// kernel reported the -30 dBm signal dropped below the -10 dBm roam
// threshold (LOW crossing, `NL80211_ATTR_CQM_RSSI_LEVEL` = -30). The
// event rides the `config` multicast group with the WIPHY (315) /
// IFINDEX (574) of the capture; the peer MAC is not included.
#[test]
fn test_captured_notify_cqm_event() {
    let raw = vec![
        0x38, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x40, 0x01, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x3b, 0x01, 0x00, 0x00, 0x08, 0x00, 0x03, 0x00, 0x3e, 0x02, 0x00, 0x00,
        0x14, 0x00, 0x5e, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x09, 0x00, 0xe2, 0xff, 0xff, 0xff,
    ];
    let event = parse_event(&raw).expect("parse event");
    assert_eq!(Some(315), event.context.wiphy);
    assert_eq!(Some(574), event.context.if_index);
    match event.kind {
        Nl80211EventKind::CqmRssi(ev) => {
            assert_eq!(None, ev.mac);
            assert_eq!(
                vec![
                    Nl80211CqmAttr::RssiThresholdEvent(
                        Nl80211CqmRssiThresholdEvent::Low,
                    ),
                    Nl80211CqmAttr::RssiLevel(-30),
                ],
                ev.events
            );
        }
        other => panic!("unexpected event: {other:?}"),
    }
}

fn parse_request(raw: &[u8]) -> Nl80211Message {
    let msg = NetlinkMessage::<GenlMessage<Nl80211Message>>::deserialize(raw)
        .expect("deserialize SET_CQM request");
    match msg.payload {
        NetlinkPayload::InnerMessage(m) => m.payload,
        other => panic!("unexpected payload: {other:?}"),
    }
}

fn parse_event(raw: &[u8]) -> Result<Nl80211Event, crate::Nl80211Error> {
    let msg =
        NetlinkMessage::<RawGenlMessage>::deserialize(raw).expect("event");
    Nl80211Event::parse(msg)
}

fn emit_attributes(attributes: Vec<Nl80211Attr>) -> Vec<u8> {
    let msg = Nl80211Message::new(Nl80211Command::SetCqm, attributes);
    let mut buf = Vec::new();
    msg.emit(&mut buf).unwrap();
    buf
}
