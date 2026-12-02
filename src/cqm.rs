// SPDX-License-Identifier: MIT

use futures_core::TryStream;
use netlink_packet_core::{NLM_F_ACK, NLM_F_REQUEST};
use netlink_packet_generic::GenlMessage;

use crate::{
    Nl80211Attr, Nl80211Command, Nl80211CqmAttr, Nl80211Error, Nl80211Handle,
    Nl80211Message, nl80211_execute,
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
    #[allow(clippy::new_ret_no_self)]
    pub fn new(if_index: u32) -> Nl80211CqmRequestBuilder {
        Nl80211CqmRequestBuilder {
            if_index,
            rssi_thold: None,
            rssi_hyst: None,
        }
    }
}

/// Builder for the attributes of a `NL80211_CMD_SET_CQM` request.
#[derive(Debug)]
pub struct Nl80211CqmRequestBuilder {
    if_index: u32,
    rssi_thold: Option<i32>,
    rssi_hyst: Option<u32>,
}

impl Nl80211CqmRequestBuilder {
    /// The RSSI threshold in dBm below which the kernel reports a LOW
    /// `NL80211_CMD_NOTIFY_CQM` event.
    pub fn rssi_thold(mut self, thold: i32) -> Self {
        self.rssi_thold = Some(thold);
        self
    }

    /// The RSSI hysteresis in dBm; the kernel only reports the HIGH
    /// (recovered) event after the signal moved this far above the
    /// threshold.
    pub fn rssi_hyst(mut self, hyst: u32) -> Self {
        self.rssi_hyst = Some(hyst);
        self
    }

    /// Build the attribute list for a `NL80211_CMD_SET_CQM` request.
    pub fn build(self) -> Vec<Nl80211Attr> {
        let mut cqm = Vec::new();
        if let Some(thold) = self.rssi_thold {
            cqm.push(Nl80211CqmAttr::RssiThold(thold));
        }
        if let Some(hyst) = self.rssi_hyst {
            cqm.push(Nl80211CqmAttr::RssiHyst(hyst));
        }
        vec![Nl80211Attr::IfIndex(self.if_index), Nl80211Attr::Cqm(cqm)]
    }
}

/// Sends a `NL80211_CMD_SET_CQM` request.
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
    pub async fn execute(
        self,
    ) -> impl TryStream<Ok = GenlMessage<Nl80211Message>, Error = Nl80211Error>
    {
        let Nl80211CqmRequest {
            mut handle,
            attributes,
        } = self;
        let nl80211_msg = Nl80211Message {
            cmd: Nl80211Command::SetCqm,
            attributes,
        };
        nl80211_execute(&mut handle, nl80211_msg, NLM_F_REQUEST | NLM_F_ACK)
            .await
    }
}
