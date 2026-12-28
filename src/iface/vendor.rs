// SPDX-License-Identifier: MIT

use crate::handle::nl80211_execute;
use crate::{
    Nl80211Attr, Nl80211Command, Nl80211Error, Nl80211Handle, Nl80211Message,
};
use futures_core::TryStream;
use netlink_packet_core::{NLM_F_ACK, NLM_F_REQUEST};
use netlink_packet_generic::GenlMessage;

/// Request for sending a vendor specific command.
#[derive(Debug, Clone)]
pub struct Nl80211InterfaceVendorRequest {
    handle: Nl80211Handle,
    attributes: Vec<Nl80211Attr>,
}

impl Nl80211InterfaceVendorRequest {
    /// Create a new Vendor request.
    ///
    /// See <https://github.com/torvalds/linux/blob/v6.17/include/uapi/linux/nl80211.h#L1020> for
    /// required attributes.
    pub(crate) fn new(
        handle: Nl80211Handle,
        attributes: Vec<Nl80211Attr>,
    ) -> Self {
        Self { handle, attributes }
    }

    /// Send the vendor request and return the response stream.
    pub async fn execute(
        self,
    ) -> impl TryStream<Ok = GenlMessage<Nl80211Message>, Error = Nl80211Error>
    {
        let Self { handle, attributes } = self;

        nl80211_execute(
            &handle,
            Nl80211Message::new(Nl80211Command::Vendor, attributes),
            NLM_F_REQUEST | NLM_F_ACK,
        )
        .await
    }
}
