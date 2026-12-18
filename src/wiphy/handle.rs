// SPDX-License-Identifier: MIT

use crate::{
    Nl80211Attr, Nl80211AttrsBuilder, Nl80211ChannelWidth, Nl80211Error,
    Nl80211Handle, Nl80211HtWiphyChannelType, Nl80211WiphyGetRequest,
    Nl80211WiphyParsed, Nl80211WiphySetRequest,
};

#[derive(Debug, Clone)]
pub struct Nl80211WiphyHandle(Nl80211Handle);

impl Nl80211WiphyHandle {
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

    pub fn set(&self, attributes: Vec<Nl80211Attr>) -> Nl80211WiphySetRequest {
        Nl80211WiphySetRequest::new(self.0.clone(), attributes)
    }
}

#[derive(Debug)]
pub struct Nl80211Channel;

impl Nl80211Channel {
    pub fn new(if_index: u32) -> Nl80211AttrsBuilder<Self> {
        Nl80211AttrsBuilder::<Self>::new().if_index(if_index)
    }
}

impl Nl80211AttrsBuilder<Nl80211Channel> {
    pub fn frequency(self, value: u32) -> Self {
        self.replace(Nl80211Attr::WiphyFreq(value))
    }

    pub fn frequency_offset(self, value: u32) -> Self {
        self.replace(Nl80211Attr::WiphyFreqOffset(value))
    }

    pub fn channel_width(self, value: Nl80211ChannelWidth) -> Self {
        self.replace(Nl80211Attr::ChannelWidth(value))
    }

    pub fn channel_type(self, value: Nl80211HtWiphyChannelType) -> Self {
        self.replace(Nl80211Attr::WiphyChannelType(value))
    }

    pub fn center_frequency(self, value: u32) -> Self {
        self.replace(Nl80211Attr::CenterFreq1(value))
    }
}
