// SPDX-License-Identifier: MIT

use futures_core::TryStream;
use netlink_packet_core::{NLM_F_ACK, NLM_F_REQUEST};
use netlink_packet_generic::GenlMessage;

use crate::{
    Nl80211Attr, Nl80211AttrsBuilder, Nl80211ChannelWidth, Nl80211Command,
    Nl80211Error, Nl80211Handle, Nl80211Message, nl80211_execute,
};

/// Builder for `NL80211_CMD_RADAR_DETECT` (DFS CAC).
#[derive(Debug)]
pub struct Nl80211RadarDetect;

impl Nl80211RadarDetect {
    /// Start building a radar detection request for `if_index`.
    pub fn new(if_index: u32) -> Nl80211AttrsBuilder<Self> {
        Nl80211AttrsBuilder::<Self>::new().if_index(if_index)
    }
}

impl Nl80211AttrsBuilder<Nl80211RadarDetect> {
    /// Primary frequency in MHz.
    pub fn frequency(self, frequency: u32) -> Self {
        self.replace(Nl80211Attr::WiphyFreq(frequency))
    }

    /// Channel width to check.
    pub fn channel_width(self, width: Nl80211ChannelWidth) -> Self {
        self.replace(Nl80211Attr::ChannelWidth(width))
    }

    /// Center frequency of the channel in MHz.
    pub fn center_frequency(self, frequency: u32) -> Self {
        self.replace(Nl80211Attr::CenterFreq1(frequency))
    }
}

/// Sends a `NL80211_CMD_RADAR_DETECT` request.
pub struct Nl80211RadarDetectRequest {
    handle: Nl80211Handle,
    attributes: Vec<Nl80211Attr>,
}

impl Nl80211RadarDetectRequest {
    pub(crate) fn new(
        handle: Nl80211Handle,
        attributes: Vec<Nl80211Attr>,
    ) -> Self {
        Self { handle, attributes }
    }

    pub async fn execute(
        self,
    ) -> impl TryStream<Ok = GenlMessage<Nl80211Message>, Error = Nl80211Error>
    {
        let Self {
            mut handle,
            attributes,
        } = self;
        nl80211_execute(
            &mut handle,
            Nl80211Message {
                cmd: Nl80211Command::RadarDetect,
                attributes,
            },
            NLM_F_REQUEST | NLM_F_ACK,
        )
        .await
    }
}
