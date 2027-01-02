// SPDX-License-Identifier: MIT

use netlink_packet_core::{Emitable, Nla, Parseable};

use crate::{
    ETH_ALEN, Ieee80211CapabilityInfo, Ieee80211Element, Ieee80211ElementRsn,
    Ieee80211Elements, Nl80211Attr, Nl80211BssInfo, Nl80211BssUseFor,
    Nl80211Error, Nl80211Message, Nl80211Ssid,
};

/// Typed read model of one BSS entry from a scan result
/// (`NL80211_ATTR_BSS`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Nl80211BssParsed {
    /// BSSID of the BSS (`NL80211_BSS_BSSID`).
    pub bssid: Option<[u8; ETH_ALEN]>,
    /// Frequency in MHz.
    pub frequency: Option<u32>,
    /// Frequency offset in KHz.
    pub frequency_offset: Option<u32>,
    /// Beacon interval in TUs (`NL80211_BSS_BEACON_INTERVAL`).
    pub beacon_interval: Option<u16>,
    /// Capability information (`NL80211_BSS_CAPABILITY`).
    pub capability: Option<Ieee80211CapabilityInfo>,
    /// Signal strength in mBm (100 * dBm).
    pub signal_mbm: Option<i32>,
    /// Signal strength in unspecified driver units scaled to 0..100.
    pub signal_unspec: Option<u8>,
    /// BSS status when the BSS is in use (`NL80211_BSS_STATUS`).
    pub status: Option<u32>,
    /// Age of the BSS entry in milliseconds (`NL80211_BSS_SEEN_MS_AGO`).
    pub seen_ms_ago: Option<u32>,
    /// Control channel width (`NL80211_BSS_CHAN_WIDTH`).
    pub chan_width: Option<u32>,
    /// TSF of the received probe response or beacon (`NL80211_BSS_TSF`).
    pub tsf: Option<u64>,
    /// TSF of the last received beacon (`NL80211_BSS_BEACON_TSF`).
    pub beacon_tsf: Option<u64>,
    /// `CLOCK_BOOTTIME` timestamp in nanoseconds when the entry was last
    /// updated (`NL80211_BSS_LAST_SEEN_BOOTTIME`).
    pub last_seen_boottime: Option<u64>,
    /// Bitmap of uses supported by the BSS (`NL80211_BSS_USE_FOR`).
    pub use_for: Option<Nl80211BssUseFor>,
    /// Raw `NL80211_BSS_INFORMATION_ELEMENTS`.
    pub information_elements: Option<Vec<u8>>,
    /// Raw `NL80211_BSS_BEACON_IES`.
    pub beacon_information_elements: Option<Vec<u8>>,
    /// Whether [`Self::information_elements`] and [`Self::tsf`] came from
    /// a probe response (`NL80211_BSS_PRESP_DATA`).
    pub probe_response_data: Option<bool>,
    /// Parsed `information_elements` (or beacon fallback).
    pub elements: Option<Ieee80211Elements>,
    /// SSID element extracted from the information elements.
    pub ssid: Option<Nl80211Ssid>,
    /// RSN element extracted from the information elements.
    pub rsn: Option<Ieee80211ElementRsn>,
}

impl Nl80211BssParsed {
    fn derive_from_ies(&mut self) {
        let raw = self
            .information_elements
            .as_deref()
            .or(self.beacon_information_elements.as_deref());
        let Some(raw) = raw else {
            return;
        };
        match Ieee80211Elements::parse(raw) {
            Ok(elements) => {
                self.ssid =
                    elements.0.iter().find_map(|element| match element {
                        Ieee80211Element::Ssid(ssid) => Some(ssid.clone()),
                        _ => None,
                    });
                self.rsn =
                    elements.0.iter().find_map(|element| match element {
                        Ieee80211Element::Rsn(rsn) => Some(rsn.clone()),
                        _ => None,
                    });
                self.elements = Some(elements);
            }
            Err(e) => {
                log::debug!("Ignoring malformed BSS information elements: {e}");
            }
        }
    }

    /// Rebuild the `NL80211_ATTR_BSS` attribute containing the `NL80211_BSS_*`
    /// attribute list this BSS was parsed from.
    ///
    /// When no raw information elements are stored, the parsed `elements`,
    /// or the `ssid` and `rsn` fields, are emitted into
    /// `NL80211_BSS_INFORMATION_ELEMENTS`.
    pub fn build(&self) -> Result<Vec<Nl80211Attr>, Nl80211Error> {
        let mut infos = Vec::new();
        if let Some(bssid) = self.bssid {
            infos.push(Nl80211BssInfo::Bssid(bssid));
        }
        if let Some(frequency) = self.frequency {
            infos.push(Nl80211BssInfo::Frequency(frequency));
        }
        if let Some(tsf) = self.tsf {
            infos.push(Nl80211BssInfo::Tsf(tsf));
        }
        if let Some(beacon_interval) = self.beacon_interval {
            infos.push(Nl80211BssInfo::BeaconInterval(beacon_interval));
        }
        if let Some(capability) = self.capability {
            infos.push(Nl80211BssInfo::Capability(capability));
        }

        let has_other_raw_ies = self.beacon_information_elements.is_some();
        let information_elements =
            if let Some(raw) = self.information_elements.as_ref() {
                Some(raw.clone())
            } else if !has_other_raw_ies {
                if let Some(elements) = self.elements.as_ref() {
                    Some(emit_elements(elements)?)
                } else if self.ssid.is_some() || self.rsn.is_some() {
                    let mut elements = Vec::new();
                    if let Some(ssid) = self.ssid.as_ref() {
                        elements.push(Ieee80211Element::Ssid(ssid.clone()));
                    }
                    if let Some(rsn) = self.rsn.as_ref() {
                        elements.push(Ieee80211Element::Rsn(rsn.clone()));
                    }
                    Some(emit_elements(&Ieee80211Elements(elements))?)
                } else {
                    None
                }
            } else {
                None
            };
        if let Some(raw) = information_elements {
            infos.push(Nl80211BssInfo::RawInformationElements(raw));
        }
        if let Some(signal_mbm) = self.signal_mbm {
            infos.push(Nl80211BssInfo::SignalMbm(signal_mbm));
        }
        if let Some(signal_unspec) = self.signal_unspec {
            infos.push(Nl80211BssInfo::SignalUnspec(signal_unspec));
        }
        if let Some(status) = self.status {
            infos.push(Nl80211BssInfo::Status(status));
        }
        if let Some(seen_ms_ago) = self.seen_ms_ago {
            infos.push(Nl80211BssInfo::SeenMsAgo(seen_ms_ago));
        }
        if let Some(raw) = self.beacon_information_elements.as_ref() {
            infos.push(Nl80211BssInfo::RawBeaconInformationElements(
                raw.clone(),
            ));
        }
        if let Some(chan_width) = self.chan_width {
            infos.push(Nl80211BssInfo::ChanWidth(chan_width));
        }
        if let Some(beacon_tsf) = self.beacon_tsf {
            infos.push(Nl80211BssInfo::BeaconTsf(beacon_tsf));
        }
        if self.probe_response_data == Some(true) {
            infos.push(Nl80211BssInfo::ProbeResponseData);
        }
        if let Some(last_seen_boottime) = self.last_seen_boottime {
            infos.push(Nl80211BssInfo::LastSeenBootTime(last_seen_boottime));
        }
        if let Some(frequency_offset) = self.frequency_offset {
            infos.push(Nl80211BssInfo::FrequencyOffset(frequency_offset));
        }
        if let Some(use_for) = self.use_for {
            infos.push(Nl80211BssInfo::UseFor(use_for));
        }
        infos.sort_unstable_by_key(|info| info.kind_bare());
        Ok(vec![Nl80211Attr::Bss(infos)])
    }
}

fn emit_elements(
    elements: &Ieee80211Elements,
) -> Result<Vec<u8>, Nl80211Error> {
    let mut out = Vec::new();
    elements.emit(&mut out)?;
    Ok(out)
}

impl From<&[Nl80211BssInfo]> for Nl80211BssParsed {
    fn from(infos: &[Nl80211BssInfo]) -> Self {
        let mut ret = Self::default();
        for info in infos {
            match info {
                Nl80211BssInfo::Bssid(v) => ret.bssid = Some(*v),
                Nl80211BssInfo::Frequency(v) => ret.frequency = Some(*v),
                Nl80211BssInfo::Tsf(v) => ret.tsf = Some(*v),
                Nl80211BssInfo::BeaconInterval(v) => {
                    ret.beacon_interval = Some(*v)
                }
                Nl80211BssInfo::Capability(v) => ret.capability = Some(*v),
                Nl80211BssInfo::RawInformationElements(v) => {
                    ret.information_elements = Some(v.clone())
                }
                Nl80211BssInfo::SignalMbm(v) => ret.signal_mbm = Some(*v),
                Nl80211BssInfo::SignalUnspec(v) => ret.signal_unspec = Some(*v),
                Nl80211BssInfo::Status(v) => ret.status = Some(*v),
                Nl80211BssInfo::SeenMsAgo(v) => ret.seen_ms_ago = Some(*v),
                Nl80211BssInfo::RawBeaconInformationElements(v) => {
                    ret.beacon_information_elements = Some(v.clone())
                }
                Nl80211BssInfo::ChanWidth(v) => ret.chan_width = Some(*v),
                Nl80211BssInfo::BeaconTsf(v) => ret.beacon_tsf = Some(*v),
                Nl80211BssInfo::ProbeResponseData => {
                    ret.probe_response_data = Some(true)
                }
                Nl80211BssInfo::LastSeenBootTime(v) => {
                    ret.last_seen_boottime = Some(*v)
                }
                Nl80211BssInfo::FrequencyOffset(v) => {
                    ret.frequency_offset = Some(*v)
                }
                Nl80211BssInfo::UseFor(v) => ret.use_for = Some(*v),
                _ => {
                    log::debug!("Ignoring unsupported BSS attribute {info:?}");
                }
            }
        }
        ret.derive_from_ies();
        ret
    }
}

impl From<Vec<Nl80211BssInfo>> for Nl80211BssParsed {
    fn from(infos: Vec<Nl80211BssInfo>) -> Self {
        Self::from(infos.as_slice())
    }
}

impl From<&[Nl80211Attr]> for Nl80211BssParsed {
    fn from(attrs: &[Nl80211Attr]) -> Self {
        attrs
            .iter()
            .find_map(|attr| match attr {
                Nl80211Attr::Bss(infos) => Some(Self::from(infos.as_slice())),
                _ => None,
            })
            .unwrap_or_default()
    }
}

impl From<Vec<Nl80211Attr>> for Nl80211BssParsed {
    fn from(attrs: Vec<Nl80211Attr>) -> Self {
        Self::from(attrs.as_slice())
    }
}

impl From<&Nl80211Message> for Nl80211BssParsed {
    fn from(msg: &Nl80211Message) -> Self {
        Self::from(msg.attributes.as_slice())
    }
}

impl From<Nl80211Message> for Nl80211BssParsed {
    fn from(msg: Nl80211Message) -> Self {
        Self::from(msg.attributes.as_slice())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Ieee80211AkmSuite, Ieee80211CipherSuite, Ieee80211RsnCapabilities,
        Nl80211BssUseFor,
    };

    fn sample_rsn() -> Ieee80211ElementRsn {
        Ieee80211ElementRsn {
            version: 1,
            group_cipher: Some(Ieee80211CipherSuite::Ccmp128),
            pairwise_ciphers: vec![Ieee80211CipherSuite::Ccmp128],
            akm_suites: vec![Ieee80211AkmSuite::Sae],
            rsn_capabilities: Some(
                Ieee80211RsnCapabilities::Mfpc | Ieee80211RsnCapabilities::Mfpr,
            ),
            pmkids: vec![],
            group_mgmt_cipher: None,
        }
    }

    fn raw_elements(ssid: &str, rsn: Ieee80211ElementRsn) -> Vec<u8> {
        let elements = Ieee80211Elements(vec![
            Ieee80211Element::Ssid(Nl80211Ssid::new(ssid).unwrap()),
            Ieee80211Element::Rsn(rsn),
        ]);
        emit_elements(&elements).unwrap()
    }

    fn built_infos(parsed: &Nl80211BssParsed) -> Vec<Nl80211BssInfo> {
        let attrs = parsed.build().unwrap();
        assert_eq!(attrs.len(), 1);
        match attrs.into_iter().next().unwrap() {
            Nl80211Attr::Bss(infos) => infos,
            attr => panic!("expected BSS attribute, got {attr:?}"),
        }
    }

    #[test]
    fn parse_and_build_bss_round_trip() {
        let rsn = sample_rsn();
        let ies = raw_elements("Test-WIFI", rsn.clone());
        let infos = vec![
            Nl80211BssInfo::Bssid([0x02, 0x00, 0x00, 0x00, 0x01, 0x00]),
            Nl80211BssInfo::Frequency(2412),
            Nl80211BssInfo::SignalMbm(-3000),
            Nl80211BssInfo::Capability(
                Ieee80211CapabilityInfo::Ess | Ieee80211CapabilityInfo::Privacy,
            ),
            Nl80211BssInfo::RawInformationElements(ies),
            Nl80211BssInfo::UseFor(Nl80211BssUseFor::Normal),
        ];
        let parsed = Nl80211BssParsed::from(infos.as_slice());

        assert_eq!(parsed.frequency, Some(2412));
        assert_eq!(parsed.signal_mbm, Some(-3000));
        assert_eq!(parsed.ssid, Some(Nl80211Ssid::new("Test-WIFI").unwrap()));
        assert_eq!(parsed.rsn, Some(rsn));
        assert!(parsed.elements.is_some());

        let rebuilt = built_infos(&parsed);
        assert!(rebuilt.contains(&Nl80211BssInfo::RawInformationElements(
            raw_elements("Test-WIFI", sample_rsn())
        )));
        assert!(rebuilt.contains(&Nl80211BssInfo::SignalMbm(-3000)));
        assert!(rebuilt.contains(&Nl80211BssInfo::Frequency(2412)));
    }

    #[test]
    fn falls_back_to_beacon_ies() {
        let beacon_only = Nl80211BssParsed::from(
            vec![Nl80211BssInfo::RawBeaconInformationElements(raw_elements(
                "Beacon-Only",
                sample_rsn(),
            ))]
            .as_slice(),
        );
        assert_eq!(
            beacon_only.ssid,
            Some(Nl80211Ssid::new("Beacon-Only").unwrap())
        );
        assert_eq!(beacon_only.rsn, Some(sample_rsn()));
        assert!(beacon_only.elements.is_some());

        let rebuilt = built_infos(&beacon_only);
        assert!(rebuilt.iter().any(|info| matches!(
            info,
            Nl80211BssInfo::RawBeaconInformationElements(_)
        )));
        assert!(!rebuilt.iter().any(|info| matches!(
            info,
            Nl80211BssInfo::RawInformationElements(_)
        )));
        let parsed_again = Nl80211BssParsed::from(rebuilt.as_slice());
        assert_eq!(
            parsed_again.ssid,
            Some(Nl80211Ssid::new("Beacon-Only").unwrap())
        );
        assert_eq!(parsed_again.rsn, Some(sample_rsn()));
    }

    #[test]
    fn malformed_ies_keep_raw_bytes() {
        let parsed = Nl80211BssParsed::from(
            vec![Nl80211BssInfo::RawInformationElements(vec![
                0x30, 0x01, 0x01,
            ])]
            .as_slice(),
        );
        assert_eq!(parsed.information_elements, Some(vec![0x30, 0x01, 0x01]));
        assert!(parsed.elements.is_none());
        assert!(parsed.ssid.is_none());
    }

    #[test]
    fn build_synthesizes_information_elements_from_ssid_and_rsn() {
        let parsed = Nl80211BssParsed {
            ssid: Some(Nl80211Ssid::new("Test-WIFI").unwrap()),
            rsn: Some(sample_rsn()),
            ..Default::default()
        };
        let infos = built_infos(&parsed);
        let raw = infos
            .iter()
            .find_map(|info| match info {
                Nl80211BssInfo::RawInformationElements(raw) => {
                    Some(raw.clone())
                }
                _ => None,
            })
            .expect("no information elements");
        let elements = Ieee80211Elements::parse(&raw).unwrap();
        assert_eq!(
            elements.0[0],
            Ieee80211Element::Ssid(Nl80211Ssid::new("Test-WIFI").unwrap())
        );
        assert_eq!(elements.0[1], Ieee80211Element::Rsn(sample_rsn()));
    }

    #[test]
    fn probe_response_data_flag_round_trips() {
        let parsed = Nl80211BssParsed {
            tsf: Some(1234),
            probe_response_data: Some(true),
            ..Default::default()
        };
        let infos = built_infos(&parsed);
        assert!(infos.contains(&Nl80211BssInfo::ProbeResponseData));
        assert!(infos.contains(&Nl80211BssInfo::Tsf(1234)));
        let parsed_again = Nl80211BssParsed::from(infos.as_slice());
        assert_eq!(parsed_again.probe_response_data, Some(true));
        assert_eq!(parsed_again.tsf, Some(1234));
    }
}
