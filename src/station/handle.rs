// SPDX-License-Identifier: MIT

use crate::{
    ETH_ALEN, Nl80211Handle, Nl80211StationDumpRequest,
    Nl80211StationGetRequest,
};

/// A handle for station query commands (`iw dev DEV station`).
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
}
