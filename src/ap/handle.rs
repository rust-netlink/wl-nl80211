// SPDX-License-Identifier: MIT

use crate::{
    Nl80211Attr, Nl80211Handle, Nl80211MacAclRequest,
    Nl80211RadarDetectRequest, Nl80211StartApRequest, Nl80211StopApRequest,
};

/// A handle for access point operations (`NL80211_CMD_START_AP` and
/// `NL80211_CMD_STOP_AP`), DFS radar detection and station MAC ACLs.
#[derive(Debug, Clone)]
pub struct Nl80211ApHandle(Nl80211Handle);

impl Nl80211ApHandle {
    /// Create an access point handle sharing the underlying connection.
    pub fn new(handle: Nl80211Handle) -> Self {
        Nl80211ApHandle(handle)
    }

    /// Start an access point (`NL80211_CMD_START_AP`). The attributes are
    /// normally produced by [`crate::Nl80211StartAp`].
    pub fn start(&self, attributes: Vec<Nl80211Attr>) -> Nl80211StartApRequest {
        Nl80211StartApRequest::new(self.0.clone(), attributes)
    }

    /// Stop an access point (`NL80211_CMD_STOP_AP`). The attributes are
    /// normally produced by [`crate::Nl80211StopAp`].
    pub fn stop(&self, attributes: Vec<Nl80211Attr>) -> Nl80211StopApRequest {
        Nl80211StopApRequest::new(self.0.clone(), attributes)
    }

    /// Configure the station MAC ACL (`NL80211_CMD_SET_MAC_ACL`).
    ///
    /// The attributes are normally produced by [`crate::Nl80211MacAcl`].
    pub fn set_mac_acl(
        &self,
        attributes: Vec<Nl80211Attr>,
    ) -> Nl80211MacAclRequest {
        Nl80211MacAclRequest::new(self.0.clone(), attributes)
    }

    /// Start DFS channel availability check
    /// (`NL80211_CMD_RADAR_DETECT`).
    ///
    /// The attributes are normally produced by [`crate::Nl80211RadarDetect`].
    pub fn radar_detect(
        &self,
        attributes: Vec<Nl80211Attr>,
    ) -> Nl80211RadarDetectRequest {
        Nl80211RadarDetectRequest::new(self.0.clone(), attributes)
    }
}
