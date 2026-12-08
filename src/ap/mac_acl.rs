// SPDX-License-Identifier: MIT

use futures_core::TryStream;
use netlink_packet_core::{NLM_F_ACK, NLM_F_REQUEST};
use netlink_packet_generic::GenlMessage;

use crate::{
    Nl80211AclPolicy, Nl80211Attr, Nl80211AttrsBuilder, Nl80211Command,
    Nl80211Error, Nl80211Handle, Nl80211Message, nl80211_execute,
};

/// Builder for `NL80211_CMD_SET_MAC_ACL`.
#[derive(Debug)]
pub struct Nl80211MacAcl;

impl Nl80211MacAcl {
    /// Start building a MAC ACL request for `if_index`.
    pub fn new(if_index: u32) -> Nl80211AttrsBuilder<Self> {
        Nl80211AttrsBuilder::<Self>::new().if_index(if_index)
    }
}

impl Nl80211AttrsBuilder<Nl80211MacAcl> {
    /// ACL policy (`NL80211_ATTR_ACL_POLICY`).
    pub fn policy(self, policy: Nl80211AclPolicy) -> Self {
        self.replace(Nl80211Attr::AclPolicy(policy))
    }

    /// MAC addresses listed by the policy (`NL80211_ATTR_MAC_ADDRS`).
    pub fn macs(self, macs: Vec<[u8; 6]>) -> Self {
        self.replace(Nl80211Attr::MacAddrs(macs))
    }
}

/// Sends a `NL80211_CMD_SET_MAC_ACL` request.
pub struct Nl80211MacAclRequest {
    handle: Nl80211Handle,
    attributes: Vec<Nl80211Attr>,
}

impl Nl80211MacAclRequest {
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
                cmd: Nl80211Command::SetMacAcl,
                attributes,
            },
            NLM_F_REQUEST | NLM_F_ACK,
        )
        .await
    }
}
