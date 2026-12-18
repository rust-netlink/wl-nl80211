// SPDX-License-Identifier: MIT

use std::any::type_name;

use crate::{
    ErrorKind, Ieee80211EhtMcsNssSuppBw, Ieee80211ElementCountry,
    Ieee80211ElementOperating, Ieee80211ElementSubBand, Ieee80211FrameTypeCtl,
    Ieee80211FrameTypeData, Ieee80211FrameTypeExt, Ieee80211FrameTypeMgmt,
    Nl80211BssParsed, Nl80211ConnectParsed, Nl80211CqmRequestBuilder,
    Nl80211DfsState, Nl80211Error, Nl80211EventDisconnect,
    Nl80211EventRadarDetect, Nl80211EventRegChange, Nl80211EventStationDeleted,
    Nl80211EventWiphyRegChange, Nl80211IfaceParsed, Nl80211KeyParsed,
    Nl80211KeyRequestBuilder, Nl80211MacAclRequest, Nl80211RadarDetectRequest,
    Nl80211RegGetRequest, Nl80211RegSetRequest,
    Nl80211RekeyOffloadRequestBuilder, Nl80211ScanParsed, Nl80211SetKeyRequest,
    Nl80211StationDumpRequest, Nl80211StationGetRequest, Nl80211TxPowerSetting,
    Nl80211WiphyParsed, Nl80211WmmRule, Nl80211WowlanRequestBuilder, genl,
    packet_nl80211, proto, sys,
};

#[test]
fn handles_are_clone_and_debug() {
    fn assert_traits<T: Clone + std::fmt::Debug>() {}

    assert_traits::<crate::Nl80211Handle>();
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
fn reachable_public_types_are_nameable() {
    let _ = type_name::<Option<Nl80211KeyRequestBuilder>>();
    let _ = type_name::<Option<Nl80211SetKeyRequest>>();
    let _ = type_name::<Option<Nl80211CqmRequestBuilder>>();
    let _ = type_name::<Option<Nl80211RekeyOffloadRequestBuilder>>();
    let _ = type_name::<Option<Nl80211StationDumpRequest>>();
    let _ = type_name::<Option<Nl80211StationGetRequest>>();
    let _ = type_name::<Option<Nl80211WowlanRequestBuilder>>();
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
    let _ = type_name::<Option<Nl80211DfsState>>();
    let _ = type_name::<Option<Nl80211WmmRule>>();
    let _ = type_name::<Option<Nl80211TxPowerSetting>>();
    let _ = type_name::<Option<ErrorKind>>();
    let _ = type_name::<Option<Nl80211Error>>();
    let _ = type_name::<Option<Nl80211BssParsed>>();
    let _ = type_name::<Option<Nl80211ConnectParsed>>();
    let _ = type_name::<Option<Nl80211IfaceParsed>>();
    let _ = type_name::<Option<Nl80211KeyParsed>>();
    let _ = type_name::<Option<Nl80211ScanParsed>>();
    let _ = type_name::<Option<Nl80211WiphyParsed>>();
}
