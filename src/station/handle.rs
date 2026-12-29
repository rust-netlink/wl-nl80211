// SPDX-License-Identifier: MIT

use crate::{
    ETH_ALEN, Nl80211Attr, Nl80211Handle, Nl80211StationAddRequest,
    Nl80211StationDelRequest, Nl80211StationDumpRequest,
    Nl80211StationGetRequest, Nl80211StationSetRequest,
};

/// A handle for station query and management commands (`iw dev DEV station`).
#[derive(Debug, Clone)]
pub struct Nl80211StationHandle(Nl80211Handle);

impl Nl80211StationHandle {
    /// Create a station handle sharing the underlying connection.
    pub fn new(handle: Nl80211Handle) -> Self {
        Nl80211StationHandle(handle)
    }

    /// Retrieve all stations
    /// (equivalent to `iw dev DEV station dump`)
    pub fn dump(&self, if_index: u32) -> Nl80211StationDumpRequest {
        Nl80211StationDumpRequest::new(self.0.clone(), if_index)
    }

    /// Retrieve one station by MAC address
    /// (equivalent to `iw dev DEV station get MAC`)
    pub fn get(
        &self,
        if_index: u32,
        mac_address: [u8; ETH_ALEN],
    ) -> Nl80211StationGetRequest {
        Nl80211StationGetRequest::new(self.0.clone(), if_index, mac_address)
    }

    /// Add a station to an AP interface (`NL80211_CMD_NEW_STATION`).
    ///
    /// The attributes are normally produced by [`crate::Nl80211StationAdd`].
    pub fn add(
        &self,
        attributes: Vec<Nl80211Attr>,
    ) -> Nl80211StationAddRequest {
        Nl80211StationAddRequest::new(self.0.clone(), attributes)
    }

    /// Modify a station (`NL80211_CMD_SET_STATION`).
    ///
    /// The attributes are normally produced by [`crate::Nl80211StationSet`].
    pub fn set(
        &self,
        attributes: Vec<Nl80211Attr>,
    ) -> Nl80211StationSetRequest {
        Nl80211StationSetRequest::new(self.0.clone(), attributes)
    }

    /// Delete a station (`NL80211_CMD_DEL_STATION`).
    ///
    /// The attributes are normally produced by [`crate::Nl80211StationDel`].
    pub fn delete(
        &self,
        attributes: Vec<Nl80211Attr>,
    ) -> Nl80211StationDelRequest {
        Nl80211StationDelRequest::new(self.0.clone(), attributes)
    }
}
