// SPDX-License-Identifier: MIT

use netlink_packet_core::{DecodeError, Emitable, EncodeError};

const NL80211_FEATURE_SK_TX_STATUS: u32 = 1 << 0;
const NL80211_FEATURE_HT_IBSS: u32 = 1 << 1;
const NL80211_FEATURE_INACTIVITY_TIMER: u32 = 1 << 2;
const NL80211_FEATURE_CELL_BASE_REG_HINTS: u32 = 1 << 3;
const NL80211_FEATURE_P2P_DEVICE_NEEDS_CHANNEL: u32 = 1 << 4;
const NL80211_FEATURE_SAE: u32 = 1 << 5;
const NL80211_FEATURE_LOW_PRIORITY_SCAN: u32 = 1 << 6;
const NL80211_FEATURE_SCAN_FLUSH: u32 = 1 << 7;
const NL80211_FEATURE_AP_SCAN: u32 = 1 << 8;
const NL80211_FEATURE_VIF_TXPOWER: u32 = 1 << 9;
const NL80211_FEATURE_NEED_OBSS_SCAN: u32 = 1 << 10;
const NL80211_FEATURE_P2P_GO_CTWIN: u32 = 1 << 11;
const NL80211_FEATURE_P2P_GO_OPPPS: u32 = 1 << 12;
// bit 13 is reserved
const NL80211_FEATURE_ADVERTISE_CHAN_LIMITS: u32 = 1 << 14;
const NL80211_FEATURE_FULL_AP_CLIENT_STATE: u32 = 1 << 15;
const NL80211_FEATURE_USERSPACE_MPM: u32 = 1 << 16;
const NL80211_FEATURE_ACTIVE_MONITOR: u32 = 1 << 17;
const NL80211_FEATURE_AP_MODE_CHAN_WIDTH_CHANGE: u32 = 1 << 18;
const NL80211_FEATURE_DS_PARAM_SET_IE_IN_PROBES: u32 = 1 << 19;
const NL80211_FEATURE_WFA_TPC_IE_IN_PROBES: u32 = 1 << 20;
const NL80211_FEATURE_QUIET: u32 = 1 << 21;
const NL80211_FEATURE_TX_POWER_INSERTION: u32 = 1 << 22;
const NL80211_FEATURE_ACKTO_ESTIMATION: u32 = 1 << 23;
const NL80211_FEATURE_STATIC_SMPS: u32 = 1 << 24;
const NL80211_FEATURE_DYNAMIC_SMPS: u32 = 1 << 25;
const NL80211_FEATURE_SUPPORTS_WMM_ADMISSION: u32 = 1 << 26;
const NL80211_FEATURE_MAC_ON_CREATE: u32 = 1 << 27;
const NL80211_FEATURE_TDLS_CHANNEL_SWITCH: u32 = 1 << 28;
const NL80211_FEATURE_SCAN_RANDOM_MAC_ADDR: u32 = 1 << 29;
const NL80211_FEATURE_SCHED_SCAN_RANDOM_MAC_ADDR: u32 = 1 << 30;
const NL80211_FEATURE_ND_RANDOM_MAC_ADDR: u32 = 1 << 31;

bitflags::bitflags! {
    #[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
    #[non_exhaustive]
    pub struct Nl80211Features: u32 {
        const SkTxStatus = NL80211_FEATURE_SK_TX_STATUS;
        const HtIbss = NL80211_FEATURE_HT_IBSS;
        const InactivityTimer = NL80211_FEATURE_INACTIVITY_TIMER;
        const CellBaseRegHints = NL80211_FEATURE_CELL_BASE_REG_HINTS;
        const P2pDeviceNeedsChannel = NL80211_FEATURE_P2P_DEVICE_NEEDS_CHANNEL;
        const Sae = NL80211_FEATURE_SAE;
        const LowPriorityScan = NL80211_FEATURE_LOW_PRIORITY_SCAN;
        const ScanFlush = NL80211_FEATURE_SCAN_FLUSH;
        const ApScan = NL80211_FEATURE_AP_SCAN;
        const VifTxpower = NL80211_FEATURE_VIF_TXPOWER;
        const NeedObssScan = NL80211_FEATURE_NEED_OBSS_SCAN;
        const P2pGoCtwin = NL80211_FEATURE_P2P_GO_CTWIN;
        const P2pGoOppps = NL80211_FEATURE_P2P_GO_OPPPS;
        const AdvertiseChanLimits = NL80211_FEATURE_ADVERTISE_CHAN_LIMITS;
        const FullApClientState = NL80211_FEATURE_FULL_AP_CLIENT_STATE;
        const UserspaceMpm = NL80211_FEATURE_USERSPACE_MPM;
        const ActiveMonitor = NL80211_FEATURE_ACTIVE_MONITOR;
        const ApModeChanWidthChange = NL80211_FEATURE_AP_MODE_CHAN_WIDTH_CHANGE;
        const DsParamSetIeInProbes = NL80211_FEATURE_DS_PARAM_SET_IE_IN_PROBES;
        const WfaTpcIeInProbes = NL80211_FEATURE_WFA_TPC_IE_IN_PROBES;
        const Quiet = NL80211_FEATURE_QUIET;
        const TxPowerInsertion = NL80211_FEATURE_TX_POWER_INSERTION;
        const AcktoEstimation = NL80211_FEATURE_ACKTO_ESTIMATION;
        const StaticSmps = NL80211_FEATURE_STATIC_SMPS;
        const DynamicSmps = NL80211_FEATURE_DYNAMIC_SMPS;
        const SupportsWmmAdmission = NL80211_FEATURE_SUPPORTS_WMM_ADMISSION;
        const MacOnCreate = NL80211_FEATURE_MAC_ON_CREATE;
        const TdlsChannelSwitch = NL80211_FEATURE_TDLS_CHANNEL_SWITCH;
        const ScanRandomMacAddr = NL80211_FEATURE_SCAN_RANDOM_MAC_ADDR;
        const SchedScanRandomMacAddr =
            NL80211_FEATURE_SCHED_SCAN_RANDOM_MAC_ADDR;
        const NdRandomMacAddr = NL80211_FEATURE_ND_RANDOM_MAC_ADDR;
        const _ = !0;
    }
}

macro_rules! define_ext_features {
    ($($variant:ident = $index:literal),+ $(,)?) => {
        /// A feature advertised through `NL80211_ATTR_EXT_FEATURES`.
        #[derive(Debug, PartialEq, Eq, Clone, Copy)]
        #[non_exhaustive]
        pub enum Nl80211ExtFeature {
            $($variant,)+
            /// A feature index this version of the crate does not name.
            Other(u32),
        }

        impl Default for Nl80211ExtFeature {
            fn default() -> Self {
                Self::VhtIbss
            }
        }

        impl Nl80211ExtFeature {
            /// The bit index used by the kernel for this feature.
            pub fn index(&self) -> u32 {
                match self {
                    $(Self::$variant => $index,)+
                    Self::Other(index) => *index,
                }
            }

            fn from_index(index: u32) -> Self {
                match index {
                    $($index => Self::$variant,)+
                    _ => Self::Other(index),
                }
            }
        }

        impl From<u32> for Nl80211ExtFeature {
            fn from(index: u32) -> Self {
                Self::from_index(index)
            }
        }

        impl From<usize> for Nl80211ExtFeature {
            fn from(index: usize) -> Self {
                Self::from(index as u32)
            }
        }

        impl From<Nl80211ExtFeature> for u32 {
            fn from(feature: Nl80211ExtFeature) -> Self {
                feature.index()
            }
        }
    };
}

define_ext_features! {
    VhtIbss = 0,
    Rrm = 1,
    MuMimoAirSniffer = 2,
    ScanStartTime = 3,
    BssParentTsf = 4,
    SetScanDwell = 5,
    BeaconRateLegacy = 6,
    BeaconRateHt = 7,
    BeaconRateVht = 8,
    FilsSta = 9,
    MgmtTxRandomTa = 10,
    MgmtTxRandomTaConnected = 11,
    SchedScanRelativeRssi = 12,
    CqmRssiList = 13,
    FilsSkOffload = 14,
    FourWayHandshakeStaPsk = 15,
    FourWayHandshakeSta1X = 16,
    FilsMaxChannelTime = 17,
    AcceptBcastProbeResp = 18,
    OceProbeReqHighTxRate = 19,
    OceProbeReqDeferralSuppression = 20,
    MfpOptional = 21,
    LowSpanScan = 22,
    LowPowerScan = 23,
    HighAccuracyScan = 24,
    DfsOffload = 25,
    ControlPortOverNl80211 = 26,
    AckSignalSupport = 27,
    Txqs = 28,
    ScanRandomSn = 29,
    ScanMinPreqContent = 30,
    CanReplacePtk0 = 31,
    EnableFtmResponder = 32,
    AirtimeFairness = 33,
    ApPmksaCaching = 34,
    SchedScanBandSpecificRssiThold = 35,
    ExtKeyId = 36,
    StaTxPwr = 37,
    SaeOffload = 38,
    VlanOffload = 39,
    Aql = 40,
    BeaconProtection = 41,
    ControlPortNoPreauth = 42,
    ProtectedTwt = 43,
    DelIbssSta = 44,
    MulticastRegistrations = 45,
    BeaconProtectionClient = 46,
    ScanFreqKhz = 47,
    ControlPortOverNl80211TxStatus = 48,
    OperatingChannelValidation = 49,
    FourWayHandshakeApPsk = 50,
    SaeOffloadAp = 51,
    FilsDiscovery = 52,
    UnsolBcastProbeResp = 53,
    BeaconRateHe = 54,
    SecureLtf = 55,
    SecureRtt = 56,
    ProtRangeNegoAndMeasure = 57,
    BssColor = 58,
    FilsCryptoOffload = 59,
    RadarBackground = 60,
    PoweredAddrChange = 61,
    Punct = 62,
    SecureNan = 63,
    AuthAndDeauthRandomTa = 64,
    OweOffload = 65,
    OweOffloadAp = 66,
    DfsConcurrent = 67,
    SppAmsduSupport = 68,
    BeaconRateEht = 69,
    Eppke = 70,
    AssocFrameEncryption = 71,
    Ieee8021xAuth = 72,
    RocAddrFilter = 73,
    SetKeyLtfSeed = 74,
    ProbeAp = 75,
    FastRoamOffload = 76,
    UpdateBeacon = 77,
}

// The kernel represents extended features as a bitmap whose length grows with
// `NUM_NL80211_EXT_FEATURES`. Emit the 10 bytes needed by the current UAPI,
// and grow the bitmap when a newer or unknown feature index is present.
#[derive(Debug, Default, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub(crate) struct Nl80211ExtFeatures(pub(crate) Vec<Nl80211ExtFeature>);

impl Nl80211ExtFeatures {
    pub(crate) const CURRENT_LENGTH: usize = 10;
    const MAX_FEATURE_INDEX: u32 = ((u16::MAX as u32 - 4) * 8) - 1;

    pub(crate) fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let mut features = Vec::new();
        for (byte_index, byte) in payload.iter().enumerate() {
            for bit in 0..8 {
                if byte & (1 << bit) != 0 {
                    features.push(Nl80211ExtFeature::from(
                        byte_index as u32 * 8 + bit,
                    ));
                }
            }
        }
        Ok(Self(features))
    }
}

impl Emitable for Nl80211ExtFeatures {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let mut length = Self::CURRENT_LENGTH;
        for feature in &self.0 {
            let index = feature.index();
            if index > Self::MAX_FEATURE_INDEX {
                return Err(EncodeError::too_large(format!(
                    "Extended feature index {index} does not fit in a netlink \
                     attribute"
                )));
            }
            length = length.max(index as usize / 8 + 1);
        }

        let mut buffer = vec![0u8; length];
        for feature in &self.0 {
            let index = feature.index() as usize;
            buffer[index / 8] |= 1 << (index % 8);
        }
        out.extend_from_slice(&buffer);
        Ok(())
    }
}

impl From<&Vec<Nl80211ExtFeature>> for Nl80211ExtFeatures {
    fn from(features: &Vec<Nl80211ExtFeature>) -> Self {
        Self(features.clone())
    }
}
