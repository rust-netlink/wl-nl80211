// SPDX-License-Identifier: MIT

use netlink_packet_core::Nla;

use super::{build_message, reject_fields, validate_ssid};
use crate::{
    Nl80211Attr, Nl80211Command, Nl80211Error, Nl80211Message,
    Nl80211ScanFlags, Nl80211SchedScanMatch, Nl80211SchedScanMatchAttr,
    Nl80211SchedScanPlan, Nl80211SchedScanPlanAttr, Nl80211Ssid,
    Nl80211WiphyParsed,
};

/// Build-only configuration for `NL80211_CMD_TRIGGER_SCAN` and
/// `NL80211_CMD_START_SCHED_SCAN`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Nl80211ScanParsed {
    /// Interface index (`NL80211_ATTR_IFINDEX`).
    pub if_index: Option<u32>,
    /// SSIDs to probe for during an active scan. `None` means no
    /// `NL80211_ATTR_SCAN_SSIDS` (passive scan).
    pub ssids: Option<Vec<Nl80211Ssid>>,
    /// Scan flags (`NL80211_ATTR_SCAN_FLAGS`).
    pub scan_flags: Option<Nl80211ScanFlags>,
    /// Scan frequencies in MHz (`NL80211_ATTR_SCAN_FREQUENCIES`).
    pub frequencies: Option<Vec<u32>>,
    /// Measurement duration per channel in TUs
    /// (`NL80211_ATTR_MEASUREMENT_DURATION`).
    pub measurement_duration: Option<u16>,
    /// Interval between scheduled scan iterations in milliseconds
    /// (`NL80211_ATTR_SCHED_SCAN_INTERVAL`).
    pub sched_scan_interval: Option<u32>,
    /// Delay before the first scheduled scan iteration in seconds
    /// (`NL80211_ATTR_SCHED_SCAN_DELAY`).
    pub sched_scan_delay: Option<u32>,
    /// Scheduled scan match sets (`NL80211_ATTR_SCHED_SCAN_MATCH`).
    pub sched_scan_matches: Option<Vec<Nl80211SchedScanMatch>>,
    /// Scheduled scan plans (`NL80211_ATTR_SCHED_SCAN_PLANS`).
    pub sched_scan_plans: Option<Vec<Nl80211SchedScanPlan>>,
    /// Whether the requesting socket owns the scan
    /// (`NL80211_ATTR_SOCKET_OWNER`).
    pub socket_owner: Option<bool>,
    /// Extra information element(s) (`NL80211_ATTR_IE`).
    pub ie: Option<Vec<u8>>,
}

impl Nl80211ScanParsed {
    /// Create a configuration for `if_index` with all optional fields unset.
    pub fn new(if_index: u32) -> Self {
        Self {
            if_index: Some(if_index),
            ..Default::default()
        }
    }

    /// Build a single message for `cmd` (`TriggerScan` or `StartSchedScan`).
    ///
    /// Both commands require `if_index` and accept `ssids`, `frequencies`,
    /// `socket_owner` and `ie`.
    ///
    /// - `TriggerScan` accepts `scan_flags` and `measurement_duration`. It
    ///   rejects all `sched_scan_*` fields.
    /// - `StartSchedScan` rejects `scan_flags` and `measurement_duration`. It
    ///   requires either a nonzero `sched_scan_interval` or a nonempty
    ///   `sched_scan_plans` list, but not both.
    pub fn build(
        &self,
        cmd: Nl80211Command,
    ) -> Result<Nl80211Message, Nl80211Error> {
        self.build_with_limits(cmd, None)
    }

    /// Like [`Self::build`], but also check the device limits for the
    /// selected command (SSID count, IE length and, for scheduled scans,
    /// match sets and scan plans).
    pub fn build_with_wiphy(
        &self,
        cmd: Nl80211Command,
        wiphy: &Nl80211WiphyParsed,
    ) -> Result<Nl80211Message, Nl80211Error> {
        self.build_with_limits(cmd, Some(wiphy))
    }

    fn build_with_limits(
        &self,
        cmd: Nl80211Command,
        wiphy: Option<&Nl80211WiphyParsed>,
    ) -> Result<Nl80211Message, Nl80211Error> {
        let attributes = self.build_attributes(cmd, wiphy)?;
        build_message(cmd, attributes)
    }

    fn build_attributes(
        &self,
        cmd: Nl80211Command,
        wiphy: Option<&Nl80211WiphyParsed>,
    ) -> Result<Vec<Nl80211Attr>, Nl80211Error> {
        match cmd {
            Nl80211Command::TriggerScan | Nl80211Command::StartSchedScan => (),
            _ => {
                return Err(Nl80211Error::invalid_input(format!(
                    "`Nl80211ScanParsed` can not build `{cmd:?}`, expecting \
                     `TriggerScan` or `StartSchedScan`"
                )));
            }
        }
        let if_index = self.if_index.ok_or_else(|| {
            Nl80211Error::invalid_input("`if_index` is required")
        })?;
        if let Some(ssids) = self.ssids.as_ref() {
            if ssids.len() > u8::MAX as usize {
                return Err(Nl80211Error::invalid_input(format!(
                    "`ssids` can hold at most {} entries, but holds {}",
                    u8::MAX,
                    ssids.len()
                )));
            }
            for ssid in ssids {
                validate_ssid("ssids", ssid)?;
            }
            if let Some(wiphy) = wiphy {
                let max = match cmd {
                    Nl80211Command::TriggerScan => wiphy.max_num_scan_ssids,
                    Nl80211Command::StartSchedScan => {
                        wiphy.max_num_sched_scan_ssids
                    }
                    _ => None,
                };
                if let Some(max) = max {
                    if ssids.len() > max as usize {
                        return Err(Nl80211Error::invalid_input(format!(
                            "The wiphy supports at most {max} scan SSIDs, but \
                             {} were requested",
                            ssids.len()
                        )));
                    }
                }
            }
        }
        if let Some(frequencies) = self.frequencies.as_ref() {
            if frequencies.is_empty() {
                return Err(Nl80211Error::invalid_input(
                    "`frequencies` can not be empty",
                ));
            }
        }
        if let (Some(ie), Some(wiphy)) = (self.ie.as_ref(), wiphy) {
            let max = match cmd {
                Nl80211Command::TriggerScan => wiphy.max_scan_ie_len,
                Nl80211Command::StartSchedScan => wiphy.max_sched_scan_ie_len,
                _ => None,
            };
            if let Some(max) = max {
                if ie.len() > max as usize {
                    return Err(Nl80211Error::invalid_input(format!(
                        "The wiphy supports at most {max} bytes of scan IEs, \
                         but {} were requested",
                        ie.len()
                    )));
                }
            }
        }

        let mut attributes = vec![Nl80211Attr::IfIndex(if_index)];
        if let Some(ssids) = self.ssids.as_ref() {
            attributes.push(Nl80211Attr::ScanSsids(ssids.clone()));
        }
        if let Some(frequencies) = self.frequencies.as_ref() {
            attributes.push(Nl80211Attr::ScanFrequencies(frequencies.clone()));
        }
        if self.socket_owner == Some(true) {
            attributes.push(Nl80211Attr::SocketOwner);
        }
        if let Some(ie) = self.ie.as_ref() {
            attributes.push(Nl80211Attr::Ie(ie.clone()));
        }

        match cmd {
            Nl80211Command::TriggerScan => {
                reject_fields(
                    "NL80211_CMD_TRIGGER_SCAN",
                    &[
                        (
                            "sched_scan_interval",
                            self.sched_scan_interval.is_some(),
                        ),
                        ("sched_scan_delay", self.sched_scan_delay.is_some()),
                        (
                            "sched_scan_matches",
                            self.sched_scan_matches.is_some(),
                        ),
                        ("sched_scan_plans", self.sched_scan_plans.is_some()),
                    ],
                )?;
                if let Some(flags) = self.scan_flags {
                    attributes.push(Nl80211Attr::ScanFlags(flags));
                }
                if let Some(duration) = self.measurement_duration {
                    attributes.push(Nl80211Attr::MeasurementDuration(duration));
                }
            }
            Nl80211Command::StartSchedScan => {
                reject_fields(
                    "NL80211_CMD_START_SCHED_SCAN",
                    &[
                        ("scan_flags", self.scan_flags.is_some()),
                        (
                            "measurement_duration",
                            self.measurement_duration.is_some(),
                        ),
                    ],
                )?;
                self.validate_sched_scan(wiphy)?;
                if let Some(interval) = self.sched_scan_interval {
                    attributes.push(Nl80211Attr::SchedScanInterval(interval));
                }
                if let Some(delay) = self.sched_scan_delay {
                    attributes.push(Nl80211Attr::SchedScanDelay(delay));
                }
                if let Some(matches) = self.sched_scan_matches.as_ref() {
                    attributes
                        .push(Nl80211Attr::SchedScanMatch(matches.clone()));
                }
                if let Some(plans) = self.sched_scan_plans.as_ref() {
                    attributes.push(Nl80211Attr::SchedScanPlans(plans.clone()));
                }
            }
            _ => unreachable!("checked above"),
        }

        attributes.sort_unstable_by_key(|attr| attr.kind_bare());
        Ok(attributes)
    }

    fn validate_sched_scan(
        &self,
        wiphy: Option<&Nl80211WiphyParsed>,
    ) -> Result<(), Nl80211Error> {
        if let Some(matches) = self.sched_scan_matches.as_ref() {
            let mut real_match_sets = 0usize;
            let mut has_rssi_only = false;
            for set in matches {
                let has_ssid = set.0.iter().any(|attr| {
                    matches!(attr, Nl80211SchedScanMatchAttr::Ssid(_))
                });
                let has_bssid = set.0.iter().any(|attr| {
                    matches!(attr, Nl80211SchedScanMatchAttr::Bssid(_))
                });
                if has_ssid && has_bssid {
                    return Err(Nl80211Error::invalid_input(
                        "A scheduled scan match set can not hold both SSID \
                         and BSSID",
                    ));
                }
                if has_ssid || has_bssid {
                    real_match_sets += 1;
                } else if set.0.iter().any(|attr| {
                    matches!(attr, Nl80211SchedScanMatchAttr::Rssi(_))
                }) {
                    has_rssi_only = true;
                }
            }
            if real_match_sets == 0 && has_rssi_only {
                real_match_sets = 1;
            }
            if let Some(max) = wiphy.and_then(|w| w.max_match_sets) {
                if real_match_sets > max as usize {
                    return Err(Nl80211Error::invalid_input(format!(
                        "The wiphy supports at most {max} scheduled scan \
                         match sets, but {real_match_sets} were requested"
                    )));
                }
            }
        }

        if self.sched_scan_plans.is_some() && self.sched_scan_interval.is_some()
        {
            return Err(Nl80211Error::invalid_input(
                "`sched_scan_interval` can not be combined with \
                 `sched_scan_plans`",
            ));
        }

        if let Some(plans) = self.sched_scan_plans.as_ref() {
            if plans.is_empty() {
                return Err(Nl80211Error::invalid_input(
                    "`sched_scan_plans` can not be empty",
                ));
            }
            if let Some(max) = wiphy.and_then(|w| w.max_num_sched_scan_plans) {
                if plans.len() > max as usize {
                    return Err(Nl80211Error::invalid_input(format!(
                        "The wiphy supports at most {max} scheduled scan \
                         plans, but {} were requested",
                        plans.len()
                    )));
                }
            }
            let last = plans.len() - 1;
            for (index, plan) in plans.iter().enumerate() {
                let interval = plan.0.iter().find_map(|attr| match attr {
                    Nl80211SchedScanPlanAttr::Interval(v) => Some(*v),
                    _ => None,
                });
                let interval = match interval {
                    Some(v) if v > 0 => v,
                    _ => {
                        return Err(Nl80211Error::invalid_input(format!(
                            "Scheduled scan plan {index} requires a non-zero \
                             `Interval`"
                        )));
                    }
                };
                if let Some(max) = wiphy.and_then(|w| w.max_scan_plan_interval)
                {
                    if interval > max {
                        return Err(Nl80211Error::invalid_input(format!(
                            "Scheduled scan plan {index} interval {interval} \
                             exceeds the wiphy maximum {max}"
                        )));
                    }
                }
                let iterations = plan.0.iter().find_map(|attr| match attr {
                    Nl80211SchedScanPlanAttr::Iterations(v) => Some(*v),
                    _ => None,
                });
                if index == last {
                    if iterations.is_some() {
                        return Err(Nl80211Error::invalid_input(
                            "The last scheduled scan plan must not specify \
                             `Iterations` because it runs indefinitely",
                        ));
                    }
                } else {
                    let iterations = match iterations {
                        Some(v) if v > 0 => v,
                        _ => {
                            return Err(Nl80211Error::invalid_input(format!(
                                "Scheduled scan plan {index} requires a \
                                 non-zero `Iterations`"
                            )));
                        }
                    };
                    if let Some(max) =
                        wiphy.and_then(|w| w.max_scan_plan_iterations)
                    {
                        if iterations > max {
                            return Err(Nl80211Error::invalid_input(format!(
                                "Scheduled scan plan {index} iterations \
                                 {iterations} exceeds the wiphy maximum {max}"
                            )));
                        }
                    }
                }
            }
        } else {
            match self.sched_scan_interval {
                Some(0) | None => {
                    return Err(Nl80211Error::invalid_input(
                        "`sched_scan_interval` or `sched_scan_plans` is \
                         required for `NL80211_CMD_START_SCHED_SCAN`",
                    ));
                }
                Some(_) => (),
            }
        }
        Ok(())
    }
}

impl From<&[Nl80211Attr]> for Nl80211ScanParsed {
    fn from(attrs: &[Nl80211Attr]) -> Self {
        let mut ret = Self::default();
        for attr in attrs {
            match attr {
                Nl80211Attr::IfIndex(v) => ret.if_index = Some(*v),
                Nl80211Attr::ScanSsids(v) => ret.ssids = Some(v.clone()),
                Nl80211Attr::ScanFlags(v) => ret.scan_flags = Some(*v),
                Nl80211Attr::ScanFrequencies(v) => {
                    ret.frequencies = Some(v.clone())
                }
                Nl80211Attr::MeasurementDuration(v) => {
                    ret.measurement_duration = Some(*v)
                }
                Nl80211Attr::SchedScanInterval(v) => {
                    ret.sched_scan_interval = Some(*v)
                }
                Nl80211Attr::SchedScanDelay(v) => {
                    ret.sched_scan_delay = Some(*v)
                }
                Nl80211Attr::SchedScanMatch(v) => {
                    ret.sched_scan_matches = Some(v.clone())
                }
                Nl80211Attr::SchedScanPlans(v) => {
                    ret.sched_scan_plans = Some(v.clone())
                }
                Nl80211Attr::SocketOwner => ret.socket_owner = Some(true),
                Nl80211Attr::Ie(v) => ret.ie = Some(v.clone()),
                _ => {
                    log::debug!("Ignoring unsupported scan attribute {attr:?}");
                }
            }
        }
        ret
    }
}

impl From<Vec<Nl80211Attr>> for Nl80211ScanParsed {
    fn from(attrs: Vec<Nl80211Attr>) -> Self {
        Self::from(attrs.as_slice())
    }
}

impl From<&Nl80211Message> for Nl80211ScanParsed {
    fn from(msg: &Nl80211Message) -> Self {
        Self::from(msg.attributes.as_slice())
    }
}

impl From<Nl80211Message> for Nl80211ScanParsed {
    fn from(msg: Nl80211Message) -> Self {
        Self::from(msg.attributes.as_slice())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Nl80211WiphyParsed;

    fn plan(interval: u32, iterations: Option<u32>) -> Nl80211SchedScanPlan {
        let mut attrs = vec![Nl80211SchedScanPlanAttr::Interval(interval)];
        if let Some(iterations) = iterations {
            attrs.push(Nl80211SchedScanPlanAttr::Iterations(iterations));
        }
        Nl80211SchedScanPlan(attrs)
    }

    #[test]
    fn build_trigger_scan_round_trip() {
        let parsed = Nl80211ScanParsed {
            if_index: Some(2),
            ssids: Some(vec![
                Nl80211Ssid::default(),
                Nl80211Ssid::from("Test-WIFI"),
            ]),
            scan_flags: Some(Nl80211ScanFlags::Flush),
            frequencies: Some(vec![2412, 5180]),
            measurement_duration: Some(60),
            socket_owner: Some(true),
            ie: Some(vec![0x7f, 0x00]),
            ..Default::default()
        };
        let msg = parsed.build(Nl80211Command::TriggerScan).unwrap();
        assert_eq!(msg.cmd, Nl80211Command::TriggerScan);
        assert!(msg.attributes.contains(&Nl80211Attr::IfIndex(2)));
        assert!(
            msg.attributes
                .contains(&Nl80211Attr::ScanFlags(Nl80211ScanFlags::Flush))
        );
        assert!(msg.attributes.contains(&Nl80211Attr::SocketOwner));
        let parsed_again = Nl80211ScanParsed::from(&msg);
        assert_eq!(parsed_again, parsed);
    }

    #[test]
    fn rejects_fields_of_the_other_scan_command() {
        let trigger_with_sched = Nl80211ScanParsed {
            if_index: Some(2),
            sched_scan_interval: Some(10),
            ..Default::default()
        };
        let err = trigger_with_sched
            .build(Nl80211Command::TriggerScan)
            .unwrap_err();
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);

        let sched_with_trigger = Nl80211ScanParsed {
            if_index: Some(2),
            sched_scan_interval: Some(10),
            scan_flags: Some(Nl80211ScanFlags::Flush),
            ..Default::default()
        };
        let err = sched_with_trigger
            .build(Nl80211Command::StartSchedScan)
            .unwrap_err();
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);

        let sched_with_duration = Nl80211ScanParsed {
            if_index: Some(2),
            sched_scan_interval: Some(10),
            measurement_duration: Some(60),
            ..Default::default()
        };
        let err = sched_with_duration
            .build(Nl80211Command::StartSchedScan)
            .unwrap_err();
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);
    }

    #[test]
    fn rejects_long_ssid() {
        let parsed = Nl80211ScanParsed {
            if_index: Some(2),
            ssids: Some(vec![Nl80211Ssid::from(vec![b'a'; 33])]),
            ..Default::default()
        };
        let err = parsed.build(Nl80211Command::TriggerScan).unwrap_err();
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);
    }

    #[test]
    fn validates_sched_scan_plans() {
        let base = Nl80211ScanParsed {
            if_index: Some(2),
            ..Default::default()
        };
        let mut interval_and_plans = base.clone();
        interval_and_plans.sched_scan_interval = Some(10);
        interval_and_plans.sched_scan_plans = Some(vec![plan(10, None)]);
        assert!(
            interval_and_plans
                .build(Nl80211Command::StartSchedScan)
                .is_err()
        );

        let mut last_with_iterations = base.clone();
        last_with_iterations.sched_scan_plans = Some(vec![plan(10, Some(2))]);
        assert!(
            last_with_iterations
                .build(Nl80211Command::StartSchedScan)
                .is_err()
        );

        let mut missing_iterations = base.clone();
        missing_iterations.sched_scan_plans =
            Some(vec![plan(10, None), plan(20, None)]);
        assert!(
            missing_iterations
                .build(Nl80211Command::StartSchedScan)
                .is_err()
        );

        let mut valid = base;
        valid.sched_scan_plans = Some(vec![plan(10, Some(2)), plan(20, None)]);
        assert!(valid.build(Nl80211Command::StartSchedScan).is_ok());
    }

    #[test]
    fn validates_match_sets() {
        let mut parsed = Nl80211ScanParsed {
            if_index: Some(2),
            sched_scan_interval: Some(10),
            sched_scan_matches: Some(vec![Nl80211SchedScanMatch(vec![
                Nl80211SchedScanMatchAttr::Ssid(Nl80211Ssid::from("a")),
                Nl80211SchedScanMatchAttr::Bssid([0x02; 6]),
            ])]),
            ..Default::default()
        };
        assert!(parsed.build(Nl80211Command::StartSchedScan).is_err());

        parsed.sched_scan_matches = Some(vec![Nl80211SchedScanMatch(vec![
            Nl80211SchedScanMatchAttr::Ssid(Nl80211Ssid::from("a")),
        ])]);
        assert!(parsed.build(Nl80211Command::StartSchedScan).is_ok());
    }

    #[test]
    fn build_with_wiphy_enforces_scan_limits() {
        let wiphy = Nl80211WiphyParsed {
            max_num_scan_ssids: Some(1),
            max_scan_ie_len: Some(2),
            max_num_sched_scan_ssids: Some(1),
            max_sched_scan_ie_len: Some(2),
            max_match_sets: Some(1),
            max_num_sched_scan_plans: Some(1),
            max_scan_plan_interval: Some(30),
            max_scan_plan_iterations: Some(2),
            ..Default::default()
        };
        let mut parsed = Nl80211ScanParsed {
            if_index: Some(2),
            ssids: Some(vec![Nl80211Ssid::default(), Nl80211Ssid::from("b")]),
            ..Default::default()
        };
        assert!(
            parsed
                .build_with_wiphy(Nl80211Command::TriggerScan, &wiphy)
                .is_err()
        );

        parsed.ssids = Some(vec![Nl80211Ssid::from("a")]);
        parsed.ie = Some(vec![1, 2, 3]);
        assert!(
            parsed
                .build_with_wiphy(Nl80211Command::TriggerScan, &wiphy)
                .is_err()
        );

        parsed.ie = None;
        parsed.sched_scan_matches = Some(vec![
            Nl80211SchedScanMatch(vec![Nl80211SchedScanMatchAttr::Ssid(
                Nl80211Ssid::from("a"),
            )]),
            Nl80211SchedScanMatch(vec![Nl80211SchedScanMatchAttr::Ssid(
                Nl80211Ssid::from("b"),
            )]),
        ]);
        parsed.sched_scan_interval = Some(10);
        assert!(
            parsed
                .build_with_wiphy(Nl80211Command::StartSchedScan, &wiphy)
                .is_err()
        );

        parsed.sched_scan_matches = None;
        parsed.sched_scan_interval = None;
        parsed.sched_scan_plans = Some(vec![plan(31, None)]);
        assert!(
            parsed
                .build_with_wiphy(Nl80211Command::StartSchedScan, &wiphy)
                .is_err()
        );

        parsed.sched_scan_plans = Some(vec![plan(10, Some(3))]);
        assert!(
            parsed
                .build_with_wiphy(Nl80211Command::StartSchedScan, &wiphy)
                .is_err()
        );

        parsed.sched_scan_plans = Some(vec![plan(10, None)]);
        assert!(
            parsed
                .build_with_wiphy(Nl80211Command::StartSchedScan, &wiphy)
                .is_ok()
        );
    }
}
