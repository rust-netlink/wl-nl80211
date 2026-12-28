// SPDX-License-Identifier: MIT

use netlink_packet_core::Nla;

use super::check_attributes;
use crate::{
    Ieee80211CipherSuite, Nl80211Attr, Nl80211Band, Nl80211BandAttr,
    Nl80211BandTypes, Nl80211Command, Nl80211Error, Nl80211ExtFeature,
    Nl80211Features, Nl80211IfaceComb, Nl80211Iftype, Nl80211Message,
    Nl80211WowlanTriggerSupport,
};

/// Wiphy capabilities read from `NL80211_CMD_GET_WIPHY`.
///
/// Split wiphy dumps repeat the wiphy identity in every chunk; use
/// [`Self::coalesce_messages`] to merge all chunks of each wiphy into one
/// parsed object.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Nl80211WiphyParsed {
    /// Wiphy index (`NL80211_ATTR_WIPHY`).
    pub wiphy: Option<u32>,
    /// Wiphy name (`NL80211_ATTR_WIPHY_NAME`).
    pub wiphy_name: Option<String>,
    /// Wiphy generation counter (`NL80211_ATTR_GENERATION`).
    pub generation: Option<u32>,
    /// Maximum number of scan SSIDs (`NL80211_ATTR_MAX_NUM_SCAN_SSIDS`).
    pub max_num_scan_ssids: Option<u8>,
    /// Maximum number of scheduled-scan SSIDs
    /// (`NL80211_ATTR_MAX_NUM_SCHED_SCAN_SSIDS`).
    pub max_num_sched_scan_ssids: Option<u8>,
    /// Maximum scan IE length in bytes (`NL80211_ATTR_MAX_SCAN_IE_LEN`).
    pub max_scan_ie_len: Option<u16>,
    /// Maximum scheduled-scan IE length in bytes
    /// (`NL80211_ATTR_MAX_SCHED_SCAN_IE_LEN`).
    pub max_sched_scan_ie_len: Option<u16>,
    /// Maximum number of scheduled-scan match sets
    /// (`NL80211_ATTR_MAX_MATCH_SETS`).
    pub max_match_sets: Option<u8>,
    /// Maximum number of PMKIDs (`NL80211_ATTR_MAX_NUM_PMKIDS`).
    pub max_num_pmkids: Option<u8>,
    /// Maximum number of scheduled-scan plans
    /// (`NL80211_ATTR_MAX_NUM_SCHED_SCAN_PLANS`).
    pub max_num_sched_scan_plans: Option<u32>,
    /// Maximum scheduled-scan plan interval in seconds
    /// (`NL80211_ATTR_MAX_SCAN_PLAN_INTERVAL`).
    pub max_scan_plan_interval: Option<u32>,
    /// Maximum scheduled-scan plan iterations
    /// (`NL80211_ATTR_MAX_SCAN_PLAN_ITERATIONS`).
    pub max_scan_plan_iterations: Option<u32>,
    /// Maximum number of AKM suites (`NL80211_ATTR_MAX_NUM_AKM_SUITES`).
    pub max_num_akm_suites: Option<u16>,
    /// Maximum remain-on-channel duration in milliseconds
    /// (`NL80211_ATTR_MAX_REMAIN_ON_CHANNEL_DURATION`).
    pub max_remain_on_channel_duration: Option<u32>,
    /// Maximum number of channel switch counters
    /// (`NL80211_ATTR_MAX_CSA_COUNTERS`).
    pub max_csa_counters: Option<u8>,
    /// Supported commands (`NL80211_ATTR_SUPPORTED_COMMANDS`).
    pub supported_commands: Vec<Nl80211Command>,
    /// Interface types supported by hardware
    /// (`NL80211_ATTR_SUPPORTED_IFTYPES`).
    pub supported_iftypes: Vec<Nl80211Iftype>,
    /// Interface types supported by software
    /// (`NL80211_ATTR_SOFTWARE_IFTYPES`).
    pub software_iftypes: Vec<Nl80211Iftype>,
    /// Supported interface combinations
    /// (`NL80211_ATTR_INTERFACE_COMBINATIONS`).
    pub interface_combinations: Vec<Nl80211IfaceComb>,
    /// Wiphy bands and channels (`NL80211_ATTR_WIPHY_BANDS`).
    pub bands: Vec<Nl80211Band>,
    /// Configured band types (`NL80211_ATTR_BANDS`).
    pub band_types: Option<Nl80211BandTypes>,
    /// Supported cipher suites (`NL80211_ATTR_CIPHER_SUITES`).
    pub cipher_suites: Vec<Ieee80211CipherSuite>,
    /// Driver feature flags (`NL80211_ATTR_FEATURE_FLAGS`).
    pub feature_flags: Option<Nl80211Features>,
    /// Extended driver feature flags (`NL80211_ATTR_EXT_FEATURES`).
    pub ext_features: Vec<Nl80211ExtFeature>,
    /// Supported WoWLAN triggers
    /// (`NL80211_ATTR_WOWLAN_TRIGGERS_SUPPORTED`).
    pub wowlan_triggers_supported: Vec<Nl80211WowlanTriggerSupport>,
}

impl Nl80211WiphyParsed {
    /// Coalesce the messages of a (possibly split) wiphy dump into one
    /// [`Nl80211WiphyParsed`] per wiphy.
    pub fn coalesce_messages<I>(messages: I) -> Vec<Self>
    where
        I: IntoIterator<Item = Nl80211Message>,
    {
        let mut ret: Vec<Self> = Vec::new();
        for msg in messages {
            let wiphy = msg.attributes.iter().find_map(|attr| match attr {
                Nl80211Attr::Wiphy(index) => Some(*index),
                _ => None,
            });
            if let Some(index) = wiphy {
                if let Some(existing) =
                    ret.iter_mut().find(|parsed| parsed.wiphy == Some(index))
                {
                    existing.merge_attrs(&msg.attributes);
                    continue;
                }
            } else if let Some(last) = ret.last_mut() {
                last.merge_attrs(&msg.attributes);
                continue;
            }
            let mut parsed = Self::default();
            parsed.merge_attrs(&msg.attributes);
            ret.push(parsed);
        }
        ret
    }

    /// Rebuild the modeled wiphy attributes.
    pub fn build(&self) -> Result<Vec<Nl80211Attr>, Nl80211Error> {
        let mut attrs = Vec::new();
        macro_rules! push_opt {
            ($field:expr, $variant:ident) => {
                if let Some(value) = $field {
                    attrs.push(Nl80211Attr::$variant(value));
                }
            };
        }
        push_opt!(self.wiphy, Wiphy);
        if let Some(name) = self.wiphy_name.as_ref() {
            if name.contains('\0') {
                return Err(Nl80211Error::invalid_input(
                    "`wiphy_name` can not hold a NUL byte, the kernel would \
                     use the name in front of it",
                ));
            }
            attrs.push(Nl80211Attr::WiphyName(name.clone()));
        }
        push_opt!(self.generation, Generation);
        push_opt!(self.max_num_scan_ssids, MaxNumScanSsids);
        push_opt!(self.max_num_sched_scan_ssids, MaxNumSchedScanSsids);
        push_opt!(self.max_scan_ie_len, MaxScanIeLen);
        push_opt!(self.max_sched_scan_ie_len, MaxSchedScanIeLen);
        push_opt!(self.max_match_sets, MaxMatchSets);
        push_opt!(self.max_num_pmkids, MaxNumPmkids);
        push_opt!(self.max_num_sched_scan_plans, MaxNumSchedScanPlans);
        push_opt!(self.max_scan_plan_interval, MaxScanPlanInterval);
        push_opt!(self.max_scan_plan_iterations, MaxScanPlanIterations);
        push_opt!(self.max_num_akm_suites, MaxNumAkmSuites);
        push_opt!(
            self.max_remain_on_channel_duration,
            MaxRemainOnChannelDuration
        );
        push_opt!(self.max_csa_counters, MaxCsaCounters);
        if !self.supported_commands.is_empty() {
            attrs.push(Nl80211Attr::SupportedCommands(
                self.supported_commands.clone(),
            ));
        }
        if !self.supported_iftypes.is_empty() {
            attrs.push(Nl80211Attr::SupportedIftypes(
                self.supported_iftypes.clone(),
            ));
        }
        if !self.software_iftypes.is_empty() {
            attrs.push(Nl80211Attr::SoftwareIftypes(
                self.software_iftypes.clone(),
            ));
        }
        if !self.interface_combinations.is_empty() {
            attrs.push(Nl80211Attr::InterfaceCombinations(
                self.interface_combinations.clone(),
            ));
        }
        if !self.bands.is_empty() {
            attrs.push(Nl80211Attr::WiphyBands(self.bands.clone()));
        }
        push_opt!(self.band_types, Bands);
        if !self.cipher_suites.is_empty() {
            attrs.push(Nl80211Attr::CipherSuites(self.cipher_suites.clone()));
        }
        push_opt!(self.feature_flags, FeatureFlags);
        if !self.ext_features.is_empty() {
            attrs.push(Nl80211Attr::ExtFeatures(self.ext_features.clone()));
        }
        if !self.wowlan_triggers_supported.is_empty() {
            attrs.push(Nl80211Attr::WowlanTriggersSupported(
                self.wowlan_triggers_supported.clone(),
            ));
        }
        attrs.sort_unstable_by_key(|attr| attr.kind_bare());
        check_attributes(&attrs)?;
        Ok(attrs)
    }

    fn merge_attrs(&mut self, attrs: &[Nl80211Attr]) {
        for attr in attrs {
            match attr {
                Nl80211Attr::Wiphy(v) => self.wiphy = Some(*v),
                Nl80211Attr::WiphyName(v) => self.wiphy_name = Some(v.clone()),
                Nl80211Attr::Generation(v) => self.generation = Some(*v),
                Nl80211Attr::MaxNumScanSsids(v) => {
                    self.max_num_scan_ssids = Some(*v)
                }
                Nl80211Attr::MaxNumSchedScanSsids(v) => {
                    self.max_num_sched_scan_ssids = Some(*v)
                }
                Nl80211Attr::MaxScanIeLen(v) => self.max_scan_ie_len = Some(*v),
                Nl80211Attr::MaxSchedScanIeLen(v) => {
                    self.max_sched_scan_ie_len = Some(*v)
                }
                Nl80211Attr::MaxMatchSets(v) => self.max_match_sets = Some(*v),
                Nl80211Attr::MaxNumPmkids(v) => self.max_num_pmkids = Some(*v),
                Nl80211Attr::MaxNumSchedScanPlans(v) => {
                    self.max_num_sched_scan_plans = Some(*v)
                }
                Nl80211Attr::MaxScanPlanInterval(v) => {
                    self.max_scan_plan_interval = Some(*v)
                }
                Nl80211Attr::MaxScanPlanIterations(v) => {
                    self.max_scan_plan_iterations = Some(*v)
                }
                Nl80211Attr::MaxNumAkmSuites(v) => {
                    self.max_num_akm_suites = Some(*v)
                }
                Nl80211Attr::MaxRemainOnChannelDuration(v) => {
                    self.max_remain_on_channel_duration = Some(*v)
                }
                Nl80211Attr::MaxCsaCounters(v) => {
                    self.max_csa_counters = Some(*v)
                }
                Nl80211Attr::SupportedCommands(v) => {
                    extend_unique(&mut self.supported_commands, v)
                }
                Nl80211Attr::SupportedIftypes(v) => {
                    extend_unique(&mut self.supported_iftypes, v)
                }
                Nl80211Attr::SoftwareIftypes(v) => {
                    extend_unique(&mut self.software_iftypes, v)
                }
                Nl80211Attr::InterfaceCombinations(v) => {
                    extend_unique(&mut self.interface_combinations, v)
                }
                Nl80211Attr::WiphyBands(v) => self.merge_bands(v),
                Nl80211Attr::Bands(v) => self.band_types = Some(*v),
                Nl80211Attr::CipherSuites(v) => {
                    extend_unique(&mut self.cipher_suites, v)
                }
                Nl80211Attr::FeatureFlags(v) => self.feature_flags = Some(*v),
                Nl80211Attr::ExtFeatures(v) => {
                    extend_unique(&mut self.ext_features, v)
                }
                Nl80211Attr::WowlanTriggersSupported(v) => {
                    extend_unique(&mut self.wowlan_triggers_supported, v)
                }
                _ => (),
            }
        }
    }

    fn merge_bands(&mut self, bands: &[Nl80211Band]) {
        for band in bands {
            if let Some(existing) =
                self.bands.iter_mut().find(|b| b.kind == band.kind)
            {
                merge_band(existing, band);
            } else {
                let mut band = band.clone();
                sort_band_frequencies(&mut band);
                self.bands.push(band);
            }
        }
    }
}

fn extend_unique<T: PartialEq + Clone>(dst: &mut Vec<T>, src: &[T]) {
    for item in src {
        if !dst.contains(item) {
            dst.push(item.clone());
        }
    }
}

fn merge_band(existing: &mut Nl80211Band, incoming: &Nl80211Band) {
    for attr in &incoming.attributes {
        match attr {
            Nl80211BandAttr::Freqs(incoming_freqs) => {
                if let Some(Nl80211BandAttr::Freqs(existing_freqs)) = existing
                    .attributes
                    .iter_mut()
                    .find(|attr| matches!(attr, Nl80211BandAttr::Freqs(_)))
                {
                    merge_frequencies(existing_freqs, incoming_freqs);
                } else {
                    let mut freqs = incoming_freqs.clone();
                    freqs.sort_by_key(|freq| freq.index);
                    existing.attributes.push(Nl80211BandAttr::Freqs(freqs));
                }
            }
            attr => {
                if let Some(existing_attr) =
                    existing.attributes.iter_mut().find(|existing_attr| {
                        existing_attr.kind_bare() == attr.kind_bare()
                    })
                {
                    if existing_attr != attr {
                        *existing_attr = attr.clone();
                    }
                } else {
                    existing.attributes.push(attr.clone());
                }
            }
        }
    }
    sort_band_frequencies(existing);
}

fn merge_frequencies(
    existing: &mut Vec<crate::Nl80211Frequency>,
    incoming: &[crate::Nl80211Frequency],
) {
    for freq in incoming {
        if let Some(existing_freq) =
            existing.iter_mut().find(|f| f.index == freq.index)
        {
            for attr in &freq.attributes {
                if !existing_freq.attributes.contains(attr) {
                    existing_freq.attributes.push(attr.clone());
                }
            }
        } else {
            existing.push(freq.clone());
        }
    }
    existing.sort_by_key(|freq| freq.index);
}

fn sort_band_frequencies(band: &mut Nl80211Band) {
    for attr in &mut band.attributes {
        if let Nl80211BandAttr::Freqs(freqs) = attr {
            freqs.sort_by_key(|freq| freq.index);
        }
    }
}

impl From<&[Nl80211Attr]> for Nl80211WiphyParsed {
    fn from(attrs: &[Nl80211Attr]) -> Self {
        let mut ret = Self::default();
        ret.merge_attrs(attrs);
        ret
    }
}

impl From<Vec<Nl80211Attr>> for Nl80211WiphyParsed {
    fn from(attrs: Vec<Nl80211Attr>) -> Self {
        Self::from(attrs.as_slice())
    }
}

impl From<&Nl80211Message> for Nl80211WiphyParsed {
    fn from(msg: &Nl80211Message) -> Self {
        Self::from(msg.attributes.as_slice())
    }
}

impl From<Nl80211Message> for Nl80211WiphyParsed {
    fn from(msg: Nl80211Message) -> Self {
        Self::from(msg.attributes.as_slice())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Nl80211BandType, Nl80211Frequency, Nl80211FrequencyAttr};

    fn band_with_freqs(
        freqs: Vec<(u16, u32)>,
        extra_attr: Option<Nl80211BandAttr>,
    ) -> Nl80211Band {
        let mut attributes = Vec::new();
        if let Some(extra_attr) = extra_attr {
            attributes.push(extra_attr);
        }
        let frequencies = freqs
            .into_iter()
            .map(|(index, freq)| {
                Nl80211Frequency::new(
                    index,
                    vec![Nl80211FrequencyAttr::Freq(freq)],
                )
            })
            .collect();
        attributes.push(Nl80211BandAttr::Freqs(frequencies));
        Nl80211Band::new(Nl80211BandType::Band5GHz, attributes)
    }

    fn split_messages() -> Vec<Nl80211Message> {
        let identity = |extra: Vec<Nl80211Attr>| {
            let mut attrs = vec![
                Nl80211Attr::Wiphy(3),
                Nl80211Attr::WiphyName("phy0".to_string()),
                Nl80211Attr::Generation(1),
            ];
            attrs.extend(extra);
            attrs
        };
        vec![
            Nl80211Message::new(
                Nl80211Command::NewWiphy,
                identity(vec![
                    Nl80211Attr::MaxNumScanSsids(4),
                    Nl80211Attr::WiphyBands(vec![band_with_freqs(
                        vec![],
                        Some(Nl80211BandAttr::HtAmpduFactor(3)),
                    )]),
                ]),
            ),
            Nl80211Message::new(
                Nl80211Command::NewWiphy,
                identity(vec![Nl80211Attr::WiphyBands(vec![band_with_freqs(
                    vec![(0, 5180)],
                    None,
                )])]),
            ),
            Nl80211Message::new(
                Nl80211Command::NewWiphy,
                identity(vec![Nl80211Attr::WiphyBands(vec![band_with_freqs(
                    vec![(1, 5260)],
                    None,
                )])]),
            ),
            Nl80211Message::new(
                Nl80211Command::NewWiphy,
                identity(vec![
                    Nl80211Attr::SupportedCommands(vec![
                        Nl80211Command::Connect,
                        Nl80211Command::Authenticate,
                    ]),
                    Nl80211Attr::FeatureFlags(Nl80211Features::Sae),
                ]),
            ),
        ]
    }

    #[test]
    fn coalesces_split_wiphy_dump() {
        let parsed = Nl80211WiphyParsed::coalesce_messages(split_messages());
        assert_eq!(parsed.len(), 1);
        let wiphy = &parsed[0];
        assert_eq!(wiphy.wiphy, Some(3));
        assert_eq!(wiphy.wiphy_name.as_deref(), Some("phy0"));
        assert_eq!(wiphy.generation, Some(1));
        assert_eq!(wiphy.max_num_scan_ssids, Some(4));
        assert_eq!(
            wiphy.supported_commands,
            vec![Nl80211Command::Connect, Nl80211Command::Authenticate]
        );
        assert_eq!(wiphy.feature_flags, Some(Nl80211Features::Sae));
        assert_eq!(wiphy.bands.len(), 1);
        let band = &wiphy.bands[0];
        assert_eq!(band.kind, Nl80211BandType::Band5GHz);
        assert!(band.attributes.contains(&Nl80211BandAttr::HtAmpduFactor(3)));
        let freqs = band
            .attributes
            .iter()
            .find_map(|attr| match attr {
                Nl80211BandAttr::Freqs(freqs) => Some(freqs.clone()),
                _ => None,
            })
            .unwrap();
        let values: Vec<u32> = freqs
            .iter()
            .map(|freq| {
                freq.attributes
                    .iter()
                    .find_map(|attr| match attr {
                        Nl80211FrequencyAttr::Freq(value) => Some(*value),
                        _ => None,
                    })
                    .unwrap()
            })
            .collect();
        assert_eq!(values, vec![5180, 5260]);
    }

    #[test]
    fn coalesce_keeps_distinct_wiphys_apart() {
        let messages = vec![
            Nl80211Message::new(
                Nl80211Command::NewWiphy,
                vec![Nl80211Attr::Wiphy(3), Nl80211Attr::MaxNumScanSsids(4)],
            ),
            Nl80211Message::new(
                Nl80211Command::NewWiphy,
                vec![Nl80211Attr::Wiphy(4), Nl80211Attr::MaxNumScanSsids(1)],
            ),
            Nl80211Message::new(
                Nl80211Command::NewWiphy,
                vec![
                    Nl80211Attr::Wiphy(3),
                    Nl80211Attr::MaxNumSchedScanSsids(8),
                ],
            ),
        ];
        let parsed = Nl80211WiphyParsed::coalesce_messages(messages);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].wiphy, Some(3));
        assert_eq!(parsed[0].max_num_scan_ssids, Some(4));
        assert_eq!(parsed[0].max_num_sched_scan_ssids, Some(8));
        assert_eq!(parsed[1].wiphy, Some(4));
        assert_eq!(parsed[1].max_num_scan_ssids, Some(1));
    }

    #[test]
    fn build_and_parse_round_trip() {
        let parsed = Nl80211WiphyParsed {
            wiphy: Some(3),
            wiphy_name: Some("phy0".to_string()),
            generation: Some(1),
            max_num_scan_ssids: Some(4),
            supported_commands: vec![
                Nl80211Command::Connect,
                Nl80211Command::Authenticate,
            ],
            feature_flags: Some(Nl80211Features::Sae),
            bands: vec![band_with_freqs(vec![(0, 5180)], None)],
            ..Default::default()
        };
        let attrs = parsed.build().unwrap();
        let mut sorted = attrs.clone();
        sorted.sort_unstable_by_key(|attr| attr.kind_bare());
        assert_eq!(attrs, sorted);
        let parsed_again = Nl80211WiphyParsed::from(attrs);
        assert_eq!(parsed_again, parsed);
    }

    #[test]
    fn rejects_nul_in_wiphy_name() {
        let parsed = Nl80211WiphyParsed {
            wiphy_name: Some("phy0\0phy1".to_string()),
            ..Default::default()
        };
        let err = parsed.build().unwrap_err();
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);
    }
}
