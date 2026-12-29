// SPDX-License-Identifier: MIT

use futures_core::TryStream;
use futures_util::TryStreamExt;
use netlink_packet_core::{NLM_F_DUMP, NLM_F_REQUEST};
use netlink_packet_generic::GenlMessage;

use crate::{
    Nl80211Attr, Nl80211Command, Nl80211Error, Nl80211Handle,
    Nl80211InterfaceParsed, Nl80211Message, nl80211_execute,
};

/// Sends an `NL80211_CMD_GET_INTERFACE` request or dump.
#[derive(Debug, Clone)]
pub struct Nl80211InterfaceGetRequest {
    handle: Nl80211Handle,
    attributes: Vec<Nl80211Attr>,
}

impl Nl80211InterfaceGetRequest {
    pub(crate) fn new(
        handle: Nl80211Handle,
        attributes: Vec<Nl80211Attr>,
    ) -> Self {
        Nl80211InterfaceGetRequest { handle, attributes }
    }

    /// Execute the interface request. Without attributes this is a dump.
    ///
    /// If the kernel reports an interrupted or inconsistent dump
    /// (`NLM_F_DUMP_INTR`) or messages are lost (`NLMSG_OVERRUN`), the stream
    /// yields [`Nl80211Error::IncompleteDump`]. Discard any entries already
    /// yielded and retry the dump.
    pub async fn execute(
        self,
    ) -> impl TryStream<Ok = GenlMessage<Nl80211Message>, Error = Nl80211Error>
    {
        let Nl80211InterfaceGetRequest { handle, attributes } = self;

        let mut flags = NLM_F_REQUEST;
        if attributes.is_empty() {
            flags |= NLM_F_DUMP;
        }

        let nl80211_msg =
            Nl80211Message::new(Nl80211Command::GetInterface, attributes);

        nl80211_execute(&handle, nl80211_msg, flags).await
    }

    /// Execute the request and parse each interface reply.
    ///
    /// Returns [`Nl80211Error::IncompleteDump`] instead of partial results
    /// if the dump is interrupted or messages are lost.
    pub async fn execute_parsed(
        self,
    ) -> Result<Vec<Nl80211InterfaceParsed>, Nl80211Error> {
        self.execute()
            .await
            .map_ok(|msg| Nl80211InterfaceParsed::from(msg.payload))
            .try_collect()
            .await
    }
}
