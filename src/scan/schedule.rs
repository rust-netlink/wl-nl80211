// SPDX-License-Identifier: MIT

use netlink_packet_core::{NLM_F_ACK, NLM_F_REQUEST};

use crate::{
    Nl80211Attr, Nl80211Command, Nl80211Error, Nl80211Handle, Nl80211Message,
    nl80211_execute_ack,
};

/// Sends an `NL80211_CMD_START_SCHED_SCAN` request.
#[derive(Debug, Clone)]
pub struct Nl80211ScanScheduleRequest {
    handle: Nl80211Handle,
    attributes: Vec<Nl80211Attr>,
}

impl Nl80211ScanScheduleRequest {
    pub(crate) fn new(
        handle: Nl80211Handle,
        attributes: Vec<Nl80211Attr>,
    ) -> Self {
        Self { handle, attributes }
    }

    /// Send the scheduled scan start request.
    pub async fn execute(self) -> Result<(), Nl80211Error> {
        let Self { handle, attributes } = self;

        let nl80211_msg =
            Nl80211Message::new(Nl80211Command::StartSchedScan, attributes);
        let flags = NLM_F_REQUEST | NLM_F_ACK;

        nl80211_execute_ack(&handle, nl80211_msg, flags).await
    }
}

/// Sends an `NL80211_CMD_STOP_SCHED_SCAN` request.
#[derive(Debug, Clone)]
pub struct Nl80211ScanScheduleStopRequest {
    handle: Nl80211Handle,
    attributes: Vec<Nl80211Attr>,
}

impl Nl80211ScanScheduleStopRequest {
    pub(crate) fn new(
        handle: Nl80211Handle,
        attributes: Vec<Nl80211Attr>,
    ) -> Self {
        Self { handle, attributes }
    }

    /// Send the scheduled scan stop request.
    pub async fn execute(self) -> Result<(), Nl80211Error> {
        let Self { handle, attributes } = self;

        let nl80211_msg =
            Nl80211Message::new(Nl80211Command::StopSchedScan, attributes);
        let flags = NLM_F_REQUEST | NLM_F_ACK;

        nl80211_execute_ack(&handle, nl80211_msg, flags).await
    }
}
