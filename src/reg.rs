// SPDX-License-Identifier: MIT

use futures_core::TryStream;
use netlink_packet_core::{NLM_F_ACK, NLM_F_DUMP, NLM_F_REQUEST};
use netlink_packet_generic::GenlMessage;

use crate::{
    Nl80211Attr, Nl80211AttrsBuilder, Nl80211Command, Nl80211Error,
    Nl80211Handle, Nl80211Message, nl80211_execute, nl80211_execute_ack,
};

/// A handle for regulatory-domain commands.
#[derive(Debug, Clone)]
pub struct Nl80211RegHandle(Nl80211Handle);

impl Nl80211RegHandle {
    /// Create a regulatory-domain handle sharing the underlying connection.
    pub fn new(handle: Nl80211Handle) -> Self {
        Self(handle)
    }

    /// Retrieve the regulatory domain (`NL80211_CMD_GET_REG`).
    pub fn get(&self) -> Nl80211RegGetRequest {
        Nl80211RegGetRequest::new(self.0.clone())
    }

    /// Set the regulatory country (`NL80211_CMD_REQ_SET_REG`).
    pub fn set(&self, attributes: Vec<Nl80211Attr>) -> Nl80211RegSetRequest {
        Nl80211RegSetRequest::new(self.0.clone(), attributes)
    }
}

/// Builder for `NL80211_CMD_REQ_SET_REG`.
#[derive(Debug)]
pub struct Nl80211Reg;

impl Nl80211Reg {
    /// Start building a request that applies the ISO 3166-1 alpha-2
    /// `country` code.
    pub fn new(country: [u8; 2]) -> Nl80211AttrsBuilder<Self> {
        Nl80211AttrsBuilder::<Self>::new()
            .replace(Nl80211Attr::RegAlpha2(country))
    }
}

/// Sends a `NL80211_CMD_GET_REG` request.
#[derive(Debug, Clone)]
pub struct Nl80211RegGetRequest {
    handle: Nl80211Handle,
    filter: Option<Nl80211Attr>,
}

impl Nl80211RegGetRequest {
    pub(crate) fn new(handle: Nl80211Handle) -> Self {
        Self {
            handle,
            filter: None,
        }
    }

    /// Request the private regulatory domain of `wiphy_index`
    /// (`NL80211_ATTR_WIPHY`).
    pub fn wiphy_index(mut self, wiphy_index: u32) -> Self {
        self.filter = Some(Nl80211Attr::Wiphy(wiphy_index));
        self
    }

    /// Execute the regulatory-domain dump request.
    ///
    /// If the kernel reports an interrupted or inconsistent dump
    /// (`NLM_F_DUMP_INTR`) or messages are lost (`NLMSG_OVERRUN`), the stream
    /// yields [`Nl80211Error::IncompleteDump`]. Discard any entries already
    /// yielded and retry the dump.
    pub async fn execute(
        self,
    ) -> impl TryStream<Ok = GenlMessage<Nl80211Message>, Error = Nl80211Error>
    {
        let Self { handle, filter } = self;
        let mut attributes = Vec::new();
        if let Some(filter) = filter {
            attributes.push(filter);
        }
        nl80211_execute(
            &handle,
            Nl80211Message::new(Nl80211Command::GetReg, attributes),
            NLM_F_REQUEST | NLM_F_DUMP,
        )
        .await
    }
}

/// Sends a `NL80211_CMD_REQ_SET_REG` request.
#[derive(Debug, Clone)]
pub struct Nl80211RegSetRequest {
    handle: Nl80211Handle,
    attributes: Vec<Nl80211Attr>,
}

impl Nl80211RegSetRequest {
    pub(crate) fn new(
        handle: Nl80211Handle,
        attributes: Vec<Nl80211Attr>,
    ) -> Self {
        Self { handle, attributes }
    }

    /// Send the `NL80211_CMD_REQ_SET_REG` request.
    pub async fn execute(self) -> Result<(), Nl80211Error> {
        let Self { handle, attributes } = self;
        nl80211_execute_ack(
            &handle,
            Nl80211Message::new(Nl80211Command::ReqSetReg, attributes),
            NLM_F_REQUEST | NLM_F_ACK,
        )
        .await
    }
}
