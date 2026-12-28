// SPDX-License-Identifier: MIT

use netlink_packet_core::{NLM_F_ACK, NLM_F_REQUEST, Nla};

use crate::{
    Nl80211Attr, Nl80211AttrsBuilder, Nl80211Command, Nl80211CqmAttr,
    Nl80211Error, Nl80211Handle, Nl80211Message, builder::replace_nested_attr,
    nl80211_execute_ack,
};

/// Helper to build the attribute list for a `NL80211_CMD_SET_CQM` request,
/// arming the kernel's connection quality monitor (RSSI threshold crossing
/// notifications, `NL80211_CMD_NOTIFY_CQM` events).
///
/// The kernel measures the connected AP's RSSI (typically from beacons)
/// and emits a `NL80211_CQM_RSSI_THRESHOLD_EVENT` when it crosses the
/// threshold. Drivers without CQM support (e.g. some beacon-filtering
/// mac80211 radios) reply `-EOPNOTSUPP`.
#[derive(Debug)]
pub struct Nl80211Cqm;

impl Nl80211Cqm {
    /// Start building a `NL80211_CMD_SET_CQM` request for `if_index`.
    pub fn new(if_index: u32) -> Nl80211AttrsBuilder<Self> {
        Nl80211AttrsBuilder::<Self>::new()
            .if_index(if_index)
            .replace(Nl80211Attr::Cqm(Vec::new()))
    }
}

impl Nl80211AttrsBuilder<Nl80211Cqm> {
    fn update_cqm(self, update: impl FnOnce(&mut Vec<Nl80211CqmAttr>)) -> Self {
        let kind = Nl80211Attr::Cqm(Vec::new()).kind_bare();
        self.update_attr(kind, |attrs| {
            if !matches!(attrs.first(), Some(Nl80211Attr::Cqm(_))) {
                attrs.clear();
                attrs.push(Nl80211Attr::Cqm(Vec::new()));
            }
            if let Some(Nl80211Attr::Cqm(cqm_attrs)) = attrs.first_mut() {
                update(cqm_attrs);
            }
        })
    }

    /// The RSSI threshold in dBm below which the kernel reports a LOW
    /// `NL80211_CMD_NOTIFY_CQM` event.
    pub fn rssi_thold(self, thold: i32) -> Self {
        self.update_cqm(|cqm| {
            replace_nested_attr(
                cqm,
                Nl80211CqmAttr::RssiThold(thold),
                cqm_attr_rank,
            )
        })
    }

    /// The RSSI hysteresis in dBm; the kernel only reports the HIGH
    /// (recovered) event after the signal moved this far above the
    /// threshold.
    pub fn rssi_hyst(self, hyst: u32) -> Self {
        self.update_cqm(|cqm| {
            replace_nested_attr(
                cqm,
                Nl80211CqmAttr::RssiHyst(hyst),
                cqm_attr_rank,
            )
        })
    }
}

fn cqm_attr_rank(attr: &Nl80211CqmAttr) -> u8 {
    match attr {
        Nl80211CqmAttr::RssiThold(_) => 0,
        Nl80211CqmAttr::RssiHyst(_) => 1,
        Nl80211CqmAttr::RssiThresholdEvent(_) => 2,
        Nl80211CqmAttr::RssiLevel(_) => 3,
        _ => 4,
    }
}

/// Sends a `NL80211_CMD_SET_CQM` request.
#[derive(Debug, Clone)]
pub struct Nl80211CqmRequest {
    handle: Nl80211Handle,
    attributes: Vec<Nl80211Attr>,
}

impl Nl80211CqmRequest {
    pub(crate) fn new(
        handle: Nl80211Handle,
        attributes: Vec<Nl80211Attr>,
    ) -> Self {
        Nl80211CqmRequest { handle, attributes }
    }

    /// Send the `NL80211_CMD_SET_CQM` request.
    ///
    /// A successful return only means the request was accepted by the
    /// kernel; unsupported drivers reply with a netlink error
    /// (`-EOPNOTSUPP`).
    pub async fn execute(self) -> Result<(), Nl80211Error> {
        let Nl80211CqmRequest { handle, attributes } = self;
        let nl80211_msg =
            Nl80211Message::new(Nl80211Command::SetCqm, attributes);
        nl80211_execute_ack(&handle, nl80211_msg, NLM_F_REQUEST | NLM_F_ACK)
            .await
    }
}
