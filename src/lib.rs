// SPDX-License-Identifier: MIT

#![warn(missing_docs)]

//! High-level API for the Linux kernel nl80211 generic-netlink family.
//!
//! # Dump consistency
//!
//! Dump request streams check every reply header for `NLM_F_DUMP_INTR` and
//! report `NLMSG_OVERRUN` replies as [`Nl80211Error::IncompleteDump`]. Because
//! the kernel may set `NLM_F_DUMP_INTR` only on the final `NLMSG_DONE`
//! message, entries can be yielded before the error. Discard entries from a
//! stream that yields [`Nl80211Error::IncompleteDump`] and retry the dump.

#[macro_use]
mod macros;

mod ap;
mod builder;
mod connect;
mod connection;
mod cqm;
mod error;
mod event;
mod handle;
mod iface;
mod key_request;
mod parsed;
mod reg;
mod rekey_request;
mod scan;
mod station;
mod survey;
mod wiphy;
mod wowlan_request;

// test data are using hard coded little endian byte order, not for big-endian
#[cfg(not(target_endian = "big"))]
#[cfg(test)]
mod tests;

// Re-export upstream crates whose types are part of this crate's public API.
pub use genetlink as genl;
pub use netlink_packet_core as packet_core;
pub use netlink_packet_generic as packet_generic;
pub use netlink_packet_nl80211 as packet_nl80211;
pub use netlink_proto as proto;
pub use netlink_proto::sys;

pub use self::ap::{
    NL80211_HIDDEN_SSID_NOT_IN_USE, NL80211_HIDDEN_SSID_ZERO_CONTENTS,
    NL80211_HIDDEN_SSID_ZERO_LEN, Nl80211MacAcl, Nl80211MacAclRequest,
    Nl80211RadarDetect, Nl80211RadarDetectRequest, Nl80211StartAp,
    Nl80211StartApRequest, Nl80211StationAdd, Nl80211StationAddRequest,
    Nl80211StationDel, Nl80211StationDelRequest, Nl80211StationSet,
    Nl80211StationSetRequest, Nl80211StopAp, Nl80211StopApRequest,
};
pub use self::builder::Nl80211AttrsBuilder;
pub use self::connect::{
    Nl80211Associate, Nl80211AssociateRequest, Nl80211Authenticate,
    Nl80211AuthenticateRequest, Nl80211Connect, Nl80211ConnectRequest,
    Nl80211ConnectionHandle, Nl80211ControlPortFrame,
    Nl80211ControlPortFrameRequest, Nl80211DelPmkRequest,
    Nl80211DelPmksaRequest, Nl80211Disconnect, Nl80211DisconnectRequest,
    Nl80211ExternalAuth, Nl80211ExternalAuthRequest, Nl80211FlushPmksaRequest,
    Nl80211Frame, Nl80211FrameRequest, Nl80211Pmk, Nl80211Pmksa,
    Nl80211RegisterFrame, Nl80211RegisterFrameRequest, Nl80211SetPmkRequest,
    Nl80211SetPmksaRequest,
};
pub use self::connection::Nl80211MulticastGroup;
#[cfg(feature = "tokio_socket")]
pub use self::connection::new_connection;
pub use self::connection::new_connection_with_socket;
#[cfg(feature = "tokio_socket")]
pub use self::connection::new_multicast_connection;
pub use self::connection::new_multicast_connection_with_socket;
pub use self::cqm::{Nl80211Cqm, Nl80211CqmRequest, Nl80211CqmRequestBuilder};
pub use self::error::{ErrorKind, Nl80211Error};
pub use self::event::{
    Nl80211Event, Nl80211EventAssociated, Nl80211EventAuthenticated,
    Nl80211EventConnectResult, Nl80211EventContext, Nl80211EventCqmRssi,
    Nl80211EventDisconnect, Nl80211EventExternalAuth, Nl80211EventKind,
    Nl80211EventLinksRemoved, Nl80211EventRadarDetect, Nl80211EventRegChange,
    Nl80211EventRekeyOffload, Nl80211EventSchedScan,
    Nl80211EventStationDeleted, Nl80211EventWiphyRegChange,
};
pub use self::handle::Nl80211Handle;
pub use self::iface::{
    Nl80211Interface, Nl80211InterfaceDeleteRequest,
    Nl80211InterfaceGetRequest, Nl80211InterfaceHandle,
    Nl80211InterfaceNewRequest, Nl80211InterfaceSetRequest,
    Nl80211InterfaceVendorRequest, Nl80211NewInterface, Nl80211Vendor,
};
pub use self::key_request::{
    Nl80211Key, Nl80211KeyRequest, Nl80211KeyRequestBuilder,
    Nl80211SetKeyRequest,
};
pub use self::parsed::{
    Nl80211BssParsed, Nl80211ConnectParsed, Nl80211IfaceParsed,
    Nl80211KeyParsed, Nl80211ScanParsed, Nl80211WiphyParsed,
};
pub use self::reg::{
    Nl80211Reg, Nl80211RegGetRequest, Nl80211RegHandle, Nl80211RegSetRequest,
};
pub use self::rekey_request::{
    Nl80211RekeyOffload, Nl80211RekeyOffloadRequest,
    Nl80211RekeyOffloadRequestBuilder,
};
pub use self::scan::{
    Nl80211Scan, Nl80211ScanGetRequest, Nl80211ScanHandle,
    Nl80211ScanScheduleRequest, Nl80211ScanScheduleStopRequest,
    Nl80211ScanTriggerRequest,
};
pub use self::station::{
    Nl80211StationDumpRequest, Nl80211StationGetRequest, Nl80211StationHandle,
};
pub use self::survey::{
    Nl80211Survey, Nl80211SurveyGetRequest, Nl80211SurveyHandle,
};
pub use self::wiphy::{
    Nl80211Channel, Nl80211WiphyGetRequest, Nl80211WiphyHandle,
    Nl80211WiphySetRequest,
};
pub use self::wowlan_request::{
    Nl80211Wowlan, Nl80211WowlanRequest, Nl80211WowlanRequestBuilder,
};

/// Length of an IEEE 802 MAC address in octets.
pub const ETH_ALEN: usize = 6;

pub use netlink_packet_nl80211::{
    Ieee80211ActionFrame, Ieee80211ActionFrameBtmRequest,
    Ieee80211ActionFrameBtmResponse, Ieee80211ActionFrameNeighborReportRequest,
    Ieee80211ActionFrameNeighborReportResponse, Ieee80211ActionFrameOther,
    Ieee80211AkmSuite, Ieee80211ApReachability, Ieee80211AssocRespFrame,
    Ieee80211AuthAlgorithm, Ieee80211AuthFrame, Ieee80211AuthFrameEppke,
    Ieee80211AuthFrameFastBssTransition, Ieee80211AuthFrameFilsPublicKey,
    Ieee80211AuthFrameFilsSharedKey, Ieee80211AuthFrameFilsSharedKeyPfs,
    Ieee80211AuthFrameIeee8021x, Ieee80211AuthFrameLeap,
    Ieee80211AuthFrameOpenSystem, Ieee80211AuthFrameOther,
    Ieee80211AuthFramePasn, Ieee80211AuthFrameSae, Ieee80211AuthFrameSharedKey,
    Ieee80211AuthFrameVendorSpecific, Ieee80211BssTerminationDuration,
    Ieee80211BssidInfo, Ieee80211BtmRequest, Ieee80211BtmRequestMode,
    Ieee80211BtmResponse, Ieee80211BtmStatusCode, Ieee80211CapabilityInfo,
    Ieee80211CipherSuite, Ieee80211EapolEapFrame, Ieee80211EapolFrame,
    Ieee80211EapolKeyDescriptorVersion, Ieee80211EapolKeyFrame,
    Ieee80211EapolKeyInfoFlags, Ieee80211EhtMacCapInfo, Ieee80211EhtMcsNssSupp,
    Ieee80211EhtMcsNssSuppBw, Ieee80211EhtMcsNssSuppMoreThan20Mhz,
    Ieee80211EhtMcsNssSuppOnly20Mhz, Ieee80211EhtPhyCapInfo,
    Ieee80211EhtPpeThres, Ieee80211Element, Ieee80211ElementCountry,
    Ieee80211ElementCountryEnvironment, Ieee80211ElementCountryTriplet,
    Ieee80211ElementFastBssTransition, Ieee80211ElementHeCap,
    Ieee80211ElementHtCap, Ieee80211ElementMobilityDomain,
    Ieee80211ElementNeighborReport, Ieee80211ElementOperating,
    Ieee80211ElementRsn, Ieee80211ElementRsnExt, Ieee80211ElementSubBand,
    Ieee80211ElementVhtCap, Ieee80211Elements, Ieee80211ExtendedCapability,
    Ieee80211Frame, Ieee80211FrameControlFlags, Ieee80211FrameOther,
    Ieee80211FrameType, Ieee80211FrameTypeCtl, Ieee80211FrameTypeData,
    Ieee80211FrameTypeExt, Ieee80211FrameTypeMgmt, Ieee80211FtCapabilities,
    Ieee80211FtGtkSubelement, Ieee80211FtMgmtKeySubelement,
    Ieee80211FtMicLength, Ieee80211FtSubelement, Ieee80211GtkKde,
    Ieee80211He6GhzCapa, Ieee80211HeMacCapInfo, Ieee80211HeMcsNssSupp,
    Ieee80211HePhyCapInfo, Ieee80211HePpeThreshold, Ieee80211HtAMpduPara,
    Ieee80211HtAselCaps, Ieee80211HtCapabilityMask, Ieee80211HtCaps,
    Ieee80211HtExtendedCap, Ieee80211HtMcsInfo,
    Ieee80211HtTransmitBeamformingCaps, Ieee80211HtTxParameter,
    Ieee80211KeyData, Ieee80211KeyDataElement, Ieee80211MgmtHeader,
    Ieee80211MgmtKeyKde, Ieee80211NeighborReportRequest,
    Ieee80211NeighborReportResponse, Ieee80211NeighborReportSubelement,
    Ieee80211NeighborReportTsf, Ieee80211Oci, Ieee80211OperatingClass,
    Ieee80211PhyType, Ieee80211Pmkid, Ieee80211RateAndSelector,
    Ieee80211ReasonCode, Ieee80211RsnCapabilities, Ieee80211RsnExtCapabilities,
    Ieee80211StatusCode, Ieee80211TransitionDisable, Ieee80211VhtCapInfo,
    Ieee80211VhtMcsInfo, Ieee80211WideBandwidthChannel,
    Ieee80211WideBandwidthChannelWidth, Nl80211AclPolicy,
    Nl80211ApSettingsFlags, Nl80211Attr, Nl80211AuthType, Nl80211Band,
    Nl80211BandAttr, Nl80211BandIftypeAttr, Nl80211BandIftypeData,
    Nl80211BandType, Nl80211BandTypes, Nl80211BitrateAttr, Nl80211BssInfo,
    Nl80211BssUseFor, Nl80211ChainSignal, Nl80211ChannelWidth, Nl80211Command,
    Nl80211CqmAttr, Nl80211CqmRssiThresholdEvent, Nl80211DfsState,
    Nl80211EhtGi, Nl80211EhtRuAllocation, Nl80211ExtFeature,
    Nl80211ExternalAuthAction, Nl80211Features, Nl80211Frequency,
    Nl80211FrequencyAttr, Nl80211HeGi, Nl80211HeRuAllocation,
    Nl80211HiddenSsid, Nl80211HtWiphyChannelType, Nl80211IfaceComb,
    Nl80211IfaceCombAttr, Nl80211IfaceLimit, Nl80211IfaceLimitAttr,
    Nl80211Iftype, Nl80211IftypeExtCapa, Nl80211IftypeFrameType,
    Nl80211KeyAttr, Nl80211KeyDefaultType, Nl80211KeyType,
    Nl80211MeshPowerMode, Nl80211Message, Nl80211MloLink, Nl80211PacketPattern,
    Nl80211PacketPatternAttr, Nl80211PatternSupport, Nl80211PeerLinkState,
    Nl80211ProbeRespOffloadSupport, Nl80211RadarEvent, Nl80211RateInfo,
    Nl80211RegRule, Nl80211RegRuleAttr, Nl80211RegRuleFlags, Nl80211RekeyData,
    Nl80211ScanFlags, Nl80211SchedScanMatch, Nl80211SchedScanMatchAttr,
    Nl80211SchedScanPlan, Nl80211SchedScanPlanAttr, Nl80211Ssid,
    Nl80211StaBssParam, Nl80211StaFlagUpdate, Nl80211StaFlags, Nl80211StaInfo,
    Nl80211SurveyInfo, Nl80211TidStats, Nl80211TidStatsEntry,
    Nl80211TimeoutReason, Nl80211TxPowerSetting, Nl80211TxqStats,
    Nl80211UseMfp, Nl80211WmmRule, Nl80211WowlanNetDetectMatch,
    Nl80211WowlanTcpAttr, Nl80211WowlanTcpDataSeq, Nl80211WowlanTcpDataToken,
    Nl80211WowlanTcpDataTokenFeature, Nl80211WowlanTcpSupport,
    Nl80211WowlanTrigger, Nl80211WowlanTriggerSupport, Nl80211WpaVersions,
};

pub(crate) use self::handle::{nl80211_execute, nl80211_execute_ack};
