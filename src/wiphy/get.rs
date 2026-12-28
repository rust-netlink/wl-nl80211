// SPDX-License-Identifier: MIT

use futures_core::TryStream;
use futures_util::TryStreamExt;
use netlink_packet_core::{NLM_F_DUMP, NLM_F_REQUEST};
use netlink_packet_generic::GenlMessage;

use crate::{
    Nl80211Attr, Nl80211Command, Nl80211Error, Nl80211Handle, Nl80211Message,
    Nl80211WiphyParsed, nl80211_execute,
};

/// Sends an `NL80211_CMD_GET_WIPHY` dump request.
#[derive(Debug, Clone)]
pub struct Nl80211WiphyGetRequest {
    handle: Nl80211Handle,
    filter: Option<Nl80211Attr>,
}

impl Nl80211WiphyGetRequest {
    pub(crate) fn new(handle: Nl80211Handle) -> Self {
        Nl80211WiphyGetRequest {
            handle,
            filter: None,
        }
    }

    /// Filter the dump to the wiphy with this wiphy index
    /// (`NL80211_ATTR_WIPHY`).
    ///
    /// Replaces any previously set filter.
    pub fn wiphy_index(mut self, wiphy_index: u32) -> Self {
        self.filter = Some(Nl80211Attr::Wiphy(wiphy_index));
        self
    }

    /// Filter the dump to the wiphy owning the interface with this interface
    /// index (`NL80211_ATTR_IFINDEX`).
    ///
    /// Replaces any previously set filter.
    pub fn if_index(mut self, if_index: u32) -> Self {
        self.filter = Some(Nl80211Attr::IfIndex(if_index));
        self
    }

    /// Filter the dump to the wiphy owning the wireless device with this wdev
    /// identifier (`NL80211_ATTR_WDEV`).
    ///
    /// Replaces any previously set filter.
    pub fn wdev(mut self, wdev: u64) -> Self {
        self.filter = Some(Nl80211Attr::Wdev(wdev));
        self
    }

    /// Execute the wiphy dump request.
    ///
    /// If the kernel reports an interrupted or inconsistent dump
    /// (`NLM_F_DUMP_INTR`) or messages are lost (`NLMSG_OVERRUN`), the stream
    /// yields [`Nl80211Error::IncompleteDump`]. Discard any entries already
    /// yielded and retry the dump.
    pub async fn execute(
        self,
    ) -> impl TryStream<Ok = GenlMessage<Nl80211Message>, Error = Nl80211Error>
    {
        let Nl80211WiphyGetRequest { handle, filter } = self;

        let mut attributes = vec![Nl80211Attr::SplitWiphyDump];

        if let Some(f) = filter {
            attributes.push(f);
        }

        let nl80211_msg =
            Nl80211Message::new(Nl80211Command::GetWiphy, attributes);

        let flags = NLM_F_REQUEST | NLM_F_DUMP;

        nl80211_execute(&handle, nl80211_msg, flags).await
    }

    /// Execute the request and coalesce split wiphy dump chunks into one
    /// [`Nl80211WiphyParsed`] per wiphy.
    ///
    /// Returns [`Nl80211Error::IncompleteDump`] if the dump is interrupted or
    /// messages are lost; discard any partial results and retry the dump.
    pub async fn execute_parsed(
        self,
    ) -> Result<Vec<Nl80211WiphyParsed>, Nl80211Error> {
        let mut stream = self.execute().await;
        let mut messages = Vec::new();
        while let Some(msg) = stream.try_next().await? {
            messages.push(msg.payload);
        }
        Ok(Nl80211WiphyParsed::coalesce_messages(messages))
    }
}
