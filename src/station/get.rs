// SPDX-License-Identifier: MIT

use futures_core::TryStream;
use netlink_packet_core::NLM_F_REQUEST;
use netlink_packet_generic::GenlMessage;

use crate::{
    ETH_ALEN, Nl80211Attr, Nl80211Command, Nl80211Error, Nl80211Handle,
    Nl80211Message, nl80211_execute,
};

const STATION_GET_FLAGS: u16 = NLM_F_REQUEST;

/// Sends a targeted `NL80211_CMD_GET_STATION` request.
#[derive(Debug, Clone)]
pub struct Nl80211StationGetRequest {
    handle: Nl80211Handle,
    if_index: u32,
    mac_address: [u8; ETH_ALEN],
}

impl Nl80211StationGetRequest {
    pub(crate) fn new(
        handle: Nl80211Handle,
        if_index: u32,
        mac_address: [u8; ETH_ALEN],
    ) -> Self {
        Self {
            handle,
            if_index,
            mac_address,
        }
    }

    /// Execute the station get request.
    pub async fn execute(
        self,
    ) -> impl TryStream<Ok = GenlMessage<Nl80211Message>, Error = Nl80211Error>
    {
        let Self {
            handle,
            if_index,
            mac_address,
        } = self;

        let nl80211_msg = build_message(if_index, mac_address);

        nl80211_execute(&handle, nl80211_msg, STATION_GET_FLAGS).await
    }
}

fn build_message(if_index: u32, mac_address: [u8; ETH_ALEN]) -> Nl80211Message {
    Nl80211Message::new(
        Nl80211Command::GetStation,
        vec![
            Nl80211Attr::IfIndex(if_index),
            Nl80211Attr::Mac(mac_address),
        ],
    )
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{NLM_F_DUMP, NLM_F_REQUEST};

    use super::{STATION_GET_FLAGS, build_message};
    use crate::{ETH_ALEN, Nl80211Attr, Nl80211Command};

    #[test]
    fn get_request_is_targeted_and_not_a_dump() {
        assert_eq!(STATION_GET_FLAGS, NLM_F_REQUEST);
        assert_eq!(STATION_GET_FLAGS & NLM_F_DUMP, 0);

        let mac = [0x02; ETH_ALEN];
        let message = build_message(7, mac);
        assert_eq!(message.cmd, Nl80211Command::GetStation);
        assert_eq!(
            message.attributes,
            vec![Nl80211Attr::IfIndex(7), Nl80211Attr::Mac(mac)]
        );
    }
}
