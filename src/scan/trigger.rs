// SPDX-License-Identifier: MIT

use netlink_packet_core::{NLM_F_ACK, NLM_F_REQUEST};

use crate::{
    Nl80211Attr, Nl80211Command, Nl80211Error, Nl80211Handle, Nl80211Message,
    nl80211_execute_ack,
};

pub struct Nl80211ScanTriggerRequest {
    handle: Nl80211Handle,
    attributes: Vec<Nl80211Attr>,
}

impl Nl80211ScanTriggerRequest {
    pub(crate) fn new(
        handle: Nl80211Handle,
        attributes: Vec<Nl80211Attr>,
    ) -> Self {
        Nl80211ScanTriggerRequest { handle, attributes }
    }

    pub async fn execute(self) -> Result<(), Nl80211Error> {
        let Nl80211ScanTriggerRequest {
            mut handle,
            attributes,
        } = self;

        let nl80211_msg =
            Nl80211Message::new(Nl80211Command::TriggerScan, attributes);
        let flags = NLM_F_REQUEST | NLM_F_ACK;

        nl80211_execute_ack(&mut handle, nl80211_msg, flags).await
    }
}
