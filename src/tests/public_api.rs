// SPDX-License-Identifier: MIT

use std::any::type_name;

use crate::{
    ErrorKind, Ieee80211EhtMcsNssSuppBw, Ieee80211ElementCountry,
    Ieee80211ElementOperating, Ieee80211ElementSubBand, Ieee80211FrameTypeCtl,
    Ieee80211FrameTypeData, Ieee80211FrameTypeExt, Ieee80211FrameTypeMgmt,
    Nl80211AttrsBuilder, Nl80211BssParsed, Nl80211ConnectParsed, Nl80211Cqm,
    Nl80211DfsState, Nl80211Error, Nl80211EventDisconnect,
    Nl80211EventRadarDetect, Nl80211EventRegChange, Nl80211EventStationDeleted,
    Nl80211EventWiphyRegChange, Nl80211InterfaceParsed, Nl80211Key,
    Nl80211KeyParsed, Nl80211MacAclRequest, Nl80211RadarDetectRequest,
    Nl80211RegGetRequest, Nl80211RegSetRequest, Nl80211RekeyOffload,
    Nl80211ScanParsed, Nl80211SetKeyRequest, Nl80211Ssid,
    Nl80211StationDumpRequest, Nl80211StationGetRequest, Nl80211TxPowerSetting,
    Nl80211WiphyParsed, Nl80211WmmRule, Nl80211Wowlan, genl, packet_nl80211,
    proto, sys,
};

#[test]
fn handles_are_clone_and_debug() {
    fn assert_traits<T: Clone + std::fmt::Debug>() {}

    assert_traits::<crate::Nl80211Handle>();
    assert_traits::<crate::Nl80211ApHandle>();
    assert_traits::<crate::Nl80211ConnectionHandle>();
    assert_traits::<crate::Nl80211InterfaceHandle>();
    assert_traits::<crate::Nl80211RegHandle>();
    assert_traits::<crate::Nl80211ScanHandle>();
    assert_traits::<crate::Nl80211StationHandle>();
    assert_traits::<crate::Nl80211SurveyHandle>();
    assert_traits::<crate::Nl80211WiphyHandle>();
}

#[test]
fn nl80211_handle_wraps_existing_connections() {
    let _: fn(genl::GenetlinkHandle) -> crate::Nl80211Handle =
        crate::Nl80211Handle::from;
    let _: fn(
        proto::ConnectionHandle<genl::RawGenlMessage>,
    ) -> crate::Nl80211Handle = crate::Nl80211Handle::from;
}

#[test]
fn public_dependency_paths_are_reexported() {
    let _ = type_name::<genl::RawGenlMessage>();
    let _ = type_name::<packet_nl80211::Nl80211Message>();
    let _ = type_name::<proto::Connection<genl::RawGenlMessage>>();
    let _ = type_name::<sys::SocketAddr>();
}

#[cfg(feature = "tokio_socket")]
#[test]
fn connection_constructors_use_nl80211_error() {
    let _: fn() -> Result<_, crate::Nl80211Error> = crate::new_connection;
    std::mem::drop(async {
        let _: Result<_, crate::Nl80211Error> =
            crate::new_multicast_connection(&[]).await;
    });
}

#[test]
fn parsed_config_constructors_set_required_fields() {
    let connect =
        Nl80211ConnectParsed::new(2, Nl80211Ssid::new("Test-WIFI").unwrap());
    assert_eq!(connect.if_index, Some(2));
    assert_eq!(connect.ssid, Some(Nl80211Ssid::new("Test-WIFI").unwrap()));

    let scan = Nl80211ScanParsed::new(3);
    assert_eq!(scan.if_index, Some(3));

    let key = Nl80211KeyParsed::new(4);
    assert_eq!(key.if_index, Some(4));

    let iface = Nl80211InterfaceParsed::new(5);
    assert_eq!(iface.if_index, Some(5));
    assert_eq!(iface.wdev, None);

    let iface = Nl80211InterfaceParsed::new_wdev(0x17_0000_0001);
    assert_eq!(iface.if_index, None);
    assert_eq!(iface.wdev, Some(0x17_0000_0001));
}

#[test]
fn reachable_public_types_are_nameable() {
    let _ = type_name::<Option<Nl80211AttrsBuilder<Nl80211Key>>>();
    let _ = type_name::<Option<Nl80211SetKeyRequest>>();
    let _ = type_name::<Option<Nl80211AttrsBuilder<Nl80211Cqm>>>();
    let _ = type_name::<Option<Nl80211AttrsBuilder<Nl80211RekeyOffload>>>();
    let _ = type_name::<Option<Nl80211StationDumpRequest>>();
    let _ = type_name::<Option<Nl80211StationGetRequest>>();
    let _ = type_name::<Option<Nl80211AttrsBuilder<Nl80211Wowlan>>>();
    let _ = type_name::<Option<Nl80211RegGetRequest>>();
    let _ = type_name::<Option<Nl80211RegSetRequest>>();
    let _ = type_name::<Option<Nl80211MacAclRequest>>();
    let _ = type_name::<Option<Nl80211RadarDetectRequest>>();
    let _ = type_name::<Option<Nl80211EventDisconnect>>();
    let _ = type_name::<Option<Nl80211EventRadarDetect>>();
    let _ = type_name::<Option<Nl80211EventRegChange>>();
    let _ = type_name::<Option<Nl80211EventWiphyRegChange>>();
    let _ = type_name::<Option<Nl80211EventStationDeleted>>();
    let _ = type_name::<Option<Ieee80211FrameTypeMgmt>>();
    let _ = type_name::<Option<Ieee80211FrameTypeCtl>>();
    let _ = type_name::<Option<Ieee80211FrameTypeData>>();
    let _ = type_name::<Option<Ieee80211FrameTypeExt>>();
    let _ = type_name::<Option<Ieee80211ElementCountry>>();
    let _ = type_name::<Option<Ieee80211ElementSubBand>>();
    let _ = type_name::<Option<Ieee80211ElementOperating>>();
    let _ = type_name::<Option<Ieee80211EhtMcsNssSuppBw>>();
    let _ = type_name::<Option<crate::Ieee80211SenderRole>>();
    let _ = type_name::<Option<crate::Nl80211IftypeFrameTypeAttr>>();
    let _ = type_name::<Option<Nl80211DfsState>>();
    let _ = type_name::<Option<Nl80211WmmRule>>();
    let _ = type_name::<Option<Nl80211TxPowerSetting>>();
    let _ = type_name::<Option<ErrorKind>>();
    let _ = type_name::<Option<Nl80211Error>>();
    let _ = type_name::<Option<Nl80211BssParsed>>();
    let _ = type_name::<Option<Nl80211ConnectParsed>>();
    let _ = type_name::<Option<Nl80211InterfaceParsed>>();
    let _ = type_name::<Option<Nl80211KeyParsed>>();
    let _ = type_name::<Option<Nl80211ScanParsed>>();
    let _ = type_name::<Option<Nl80211WiphyParsed>>();
}
