// SPDX-License-Identifier: MIT

use futures_core::TryStream;
use netlink_packet_core::{NLM_F_DUMP, NLM_F_REQUEST};
use netlink_packet_generic::GenlMessage;

use crate::{
    Nl80211Attr, Nl80211Command, Nl80211Error, Nl80211Handle, Nl80211Message,
    nl80211_execute,
};

const STATION_DUMP_FLAGS: u16 = NLM_F_REQUEST | NLM_F_DUMP;

/// Sends an `NL80211_CMD_GET_STATION` dump request.
#[derive(Debug, Clone)]
pub struct Nl80211StationDumpRequest {
    handle: Nl80211Handle,
    if_index: u32,
}

impl Nl80211StationDumpRequest {
    pub(crate) fn new(handle: Nl80211Handle, if_index: u32) -> Self {
        Self { handle, if_index }
    }

    /// Execute the station dump request.
    ///
    /// If the kernel reports an interrupted or inconsistent dump
    /// (`NLM_F_DUMP_INTR`) or messages are lost (`NLMSG_OVERRUN`), the stream
    /// yields [`Nl80211Error::IncompleteDump`]. Discard any entries already
    /// yielded and retry the dump.
    pub async fn execute(
        self,
    ) -> impl TryStream<Ok = GenlMessage<Nl80211Message>, Error = Nl80211Error>
    {
        let Self { handle, if_index } = self;

        let nl80211_msg = Nl80211Message::new(
            Nl80211Command::GetStation,
            vec![Nl80211Attr::IfIndex(if_index)],
        );

        nl80211_execute(&handle, nl80211_msg, STATION_DUMP_FLAGS).await
    }
}
