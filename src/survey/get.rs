// SPDX-License-Identifier: MIT

use futures_core::TryStream;
use netlink_packet_core::{NLM_F_DUMP, NLM_F_REQUEST};
use netlink_packet_generic::GenlMessage;

use crate::{
    Nl80211Attr, Nl80211Command, Nl80211Error, Nl80211Handle, Nl80211Message,
    nl80211_execute,
};

/// Sends an `NL80211_CMD_GET_SURVEY` dump request.
#[derive(Debug, Clone)]
pub struct Nl80211SurveyGetRequest {
    handle: Nl80211Handle,
    attributes: Vec<Nl80211Attr>,
}

impl Nl80211SurveyGetRequest {
    pub(crate) fn new(
        handle: Nl80211Handle,
        attributes: Vec<Nl80211Attr>,
    ) -> Self {
        Self { handle, attributes }
    }

    /// Execute the survey dump request.
    ///
    /// If the kernel reports an interrupted or inconsistent dump
    /// (`NLM_F_DUMP_INTR`) or messages are lost (`NLMSG_OVERRUN`), the stream
    /// yields [`Nl80211Error::IncompleteDump`]. Discard any entries already
    /// yielded and retry the dump.
    pub async fn execute(
        self,
    ) -> impl TryStream<Ok = GenlMessage<Nl80211Message>, Error = Nl80211Error>
    {
        let Self { handle, attributes } = self;

        let nl80211_msg =
            Nl80211Message::new(Nl80211Command::GetSurvey, attributes);

        let flags = NLM_F_REQUEST | NLM_F_DUMP;

        nl80211_execute(&handle, nl80211_msg, flags).await
    }
}
