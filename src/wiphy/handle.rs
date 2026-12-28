// SPDX-License-Identifier: MIT

use crate::{
    Nl80211Attr, Nl80211AttrsBuilder, Nl80211ChannelWidth, Nl80211Error,
    Nl80211Handle, Nl80211HtWiphyChannelType, Nl80211WiphyGetRequest,
    Nl80211WiphyParsed, Nl80211WiphySetRequest,
};

/// A handle for wiphy commands (`iw phy`).
#[derive(Debug, Clone)]
pub struct Nl80211WiphyHandle(Nl80211Handle);

impl Nl80211WiphyHandle {
    /// Create a wiphy handle sharing the underlying connection.
    pub fn new(handle: Nl80211Handle) -> Self {
        Nl80211WiphyHandle(handle)
    }

    /// Retrieve the wireless interfaces (equivalent to `iw phy`).
    ///
    /// Without a filter this dumps all wiphys. Use
    /// [`Nl80211WiphyGetRequest::wiphy_index`] or
    /// [`Nl80211WiphyGetRequest::if_index`] to request information for a
    /// single wiphy.
    pub fn get(&self) -> Nl80211WiphyGetRequest {
        Nl80211WiphyGetRequest::new(self.0.clone())
    }

    /// Retrieve and coalesce the wiphy capabilities for every wiphy.
    pub async fn get_parsed(
        &self,
    ) -> Result<Vec<Nl80211WiphyParsed>, Nl80211Error> {
        self.get().execute_parsed().await
    }

    /// Configure wiphy/channel settings (`NL80211_CMD_SET_WIPHY`).
    pub fn set(&self, attributes: Vec<Nl80211Attr>) -> Nl80211WiphySetRequest {
        Nl80211WiphySetRequest::new(self.0.clone(), attributes)
    }
}

/// Builder for channel settings used with [`Nl80211WiphyHandle::set`]
/// (`NL80211_CMD_SET_WIPHY`).
#[derive(Debug)]
pub struct Nl80211Channel;

impl Nl80211Channel {
    /// Start building channel settings for the interface `if_index`.
    pub fn new(if_index: u32) -> Nl80211AttrsBuilder<Self> {
        Nl80211AttrsBuilder::<Self>::new().if_index(if_index)
    }
}

impl Nl80211AttrsBuilder<Nl80211Channel> {
    /// Primary frequency in MHz (`NL80211_ATTR_WIPHY_FREQ`).
    pub fn frequency(self, value: u32) -> Self {
        self.replace(Nl80211Attr::WiphyFreq(value))
    }

    /// Frequency offset in KHz (`NL80211_ATTR_WIPHY_FREQ_OFFSET`).
    pub fn frequency_offset(self, value: u32) -> Self {
        self.replace(Nl80211Attr::WiphyFreqOffset(value))
    }

    /// Channel width (`NL80211_ATTR_CHANNEL_WIDTH`).
    pub fn channel_width(self, value: Nl80211ChannelWidth) -> Self {
        self.replace(Nl80211Attr::ChannelWidth(value))
    }

    /// HT channel type (`NL80211_ATTR_WIPHY_CHANNEL_TYPE`).
    pub fn channel_type(self, value: Nl80211HtWiphyChannelType) -> Self {
        self.replace(Nl80211Attr::WiphyChannelType(value))
    }

    /// Center frequency of the channel in MHz (`NL80211_ATTR_CENTER_FREQ1`).
    pub fn center_frequency(self, value: u32) -> Self {
        self.replace(Nl80211Attr::CenterFreq1(value))
    }
}
