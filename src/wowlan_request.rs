// SPDX-License-Identifier: MIT

use netlink_packet_core::{NLM_F_ACK, NLM_F_REQUEST};

use crate::{
    Nl80211Attr, Nl80211AttrsBuilder, Nl80211Command, Nl80211Error,
    Nl80211Handle, Nl80211Message, Nl80211WowlanTrigger, nl80211_execute_ack,
};

/// Helper to build the attribute list for a `NL80211_CMD_SET_WOWLAN`
/// request, arming WoWLAN triggers so the device can wake the host while
/// it is suspended (e.g. on a GTK rekey failure).
///
/// Only drivers advertising WoWLAN support accept it; mac80211_hwsim
/// replies `-EOPNOTSUPP`.
#[derive(Debug)]
pub struct Nl80211Wowlan;

impl Nl80211Wowlan {
    /// Start building a `NL80211_CMD_SET_WOWLAN` request for `if_index`.
    pub fn new(if_index: u32) -> Nl80211AttrsBuilder<Self> {
        Nl80211AttrsBuilder::<Self>::new()
            .if_index(if_index)
            .replace(Nl80211Attr::WowlanTriggers(Vec::new()))
    }
}

impl Nl80211AttrsBuilder<Nl80211Wowlan> {
    /// The WoWLAN triggers to arm, e.g.
    /// `[Nl80211WowlanTrigger::Disconnect,
    /// Nl80211WowlanTrigger::GtkRekeyFailure]`.
    pub fn triggers(self, triggers: Vec<Nl80211WowlanTrigger>) -> Self {
        self.replace(Nl80211Attr::WowlanTriggers(triggers))
    }
}

/// Sends a `NL80211_CMD_SET_WOWLAN` request.
#[derive(Debug, Clone)]
pub struct Nl80211WowlanRequest {
    handle: Nl80211Handle,
    attributes: Vec<Nl80211Attr>,
}

impl Nl80211WowlanRequest {
    pub(crate) fn new(
        handle: Nl80211Handle,
        attributes: Vec<Nl80211Attr>,
    ) -> Self {
        Nl80211WowlanRequest { handle, attributes }
    }

    /// Send the `NL80211_CMD_SET_WOWLAN` request.
    ///
    /// A successful return only means the request was accepted by the
    /// driver; unsupported drivers reply with a netlink error.
    pub async fn execute(self) -> Result<(), Nl80211Error> {
        let Nl80211WowlanRequest { handle, attributes } = self;
        let nl80211_msg =
            Nl80211Message::new(Nl80211Command::SetWowlan, attributes);
        nl80211_execute_ack(&handle, nl80211_msg, NLM_F_REQUEST | NLM_F_ACK)
            .await
    }
}
