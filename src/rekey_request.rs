// SPDX-License-Identifier: MIT

use netlink_packet_core::{NLM_F_ACK, NLM_F_REQUEST, Nla};

use crate::{
    Ieee80211AkmSuite, Nl80211Attr, Nl80211AttrsBuilder, Nl80211Command,
    Nl80211Error, Nl80211Handle, Nl80211Message, Nl80211RekeyData,
    builder::replace_nested_attr, nl80211_execute_ack,
};

/// Helper to build the attribute list for a `NL80211_CMD_SET_REKEY_OFFLOAD`
/// request, handing GTK rekey material to the driver/firmware so the device
/// can keep receiving while the host is suspended.
///
/// Only drivers/firmware advertising rekey offload support it;
/// mac80211_hwsim replies `-EOPNOTSUPP`.
#[derive(Debug)]
pub struct Nl80211RekeyOffload;

impl Nl80211RekeyOffload {
    /// Start building a `NL80211_CMD_SET_REKEY_OFFLOAD` request for
    /// `if_index`.
    pub fn new(if_index: u32) -> Nl80211AttrsBuilder<Self> {
        Nl80211AttrsBuilder::<Self>::new()
            .if_index(if_index)
            .replace(Nl80211Attr::RekeyData(vec![
                Nl80211RekeyData::Kek(Vec::new()),
                Nl80211RekeyData::Kck(Vec::new()),
                Nl80211RekeyData::ReplayCtr(Vec::new()),
                Nl80211RekeyData::Akm(u32::from(Ieee80211AkmSuite::Sae)),
            ]))
    }
}

impl Nl80211AttrsBuilder<Nl80211RekeyOffload> {
    fn update_rekey(
        self,
        update: impl FnOnce(&mut Vec<Nl80211RekeyData>),
    ) -> Self {
        let kind = Nl80211Attr::RekeyData(Vec::new()).kind_bare();
        self.update_attr(kind, |attrs| {
            if !matches!(attrs.first(), Some(Nl80211Attr::RekeyData(_))) {
                attrs.clear();
                attrs.push(Nl80211Attr::RekeyData(Vec::new()));
            }
            if let Some(Nl80211Attr::RekeyData(rekey_attrs)) = attrs.first_mut()
            {
                update(rekey_attrs);
            }
        })
    }

    /// Key Encryption Key (16-32 bytes depending on AKM).
    pub fn kek(self, kek: Vec<u8>) -> Self {
        self.update_rekey(|data| {
            replace_nested_attr(
                data,
                Nl80211RekeyData::Kek(kek),
                rekey_attr_rank,
            )
        })
    }

    /// Key Confirmation Key (16-24 bytes depending on AKM).
    pub fn kck(self, kck: Vec<u8>) -> Self {
        self.update_rekey(|data| {
            replace_nested_attr(
                data,
                Nl80211RekeyData::Kck(kck),
                rekey_attr_rank,
            )
        })
    }

    /// Replay counter (8 bytes).
    pub fn replay_ctr(self, replay_ctr: [u8; 8]) -> Self {
        self.update_rekey(|data| {
            replace_nested_attr(
                data,
                Nl80211RekeyData::ReplayCtr(replay_ctr.to_vec()),
                rekey_attr_rank,
            )
        })
    }

    /// AKM suite, e.g. [`Ieee80211AkmSuite::Sae`].
    pub fn akm(self, akm: Ieee80211AkmSuite) -> Self {
        self.update_rekey(|data| {
            replace_nested_attr(
                data,
                Nl80211RekeyData::Akm(u32::from(akm)),
                rekey_attr_rank,
            )
        })
    }
}

fn rekey_attr_rank(attr: &Nl80211RekeyData) -> u8 {
    match attr {
        Nl80211RekeyData::Kek(_) => 0,
        Nl80211RekeyData::Kck(_) => 1,
        Nl80211RekeyData::ReplayCtr(_) => 2,
        Nl80211RekeyData::Akm(_) => 3,
        _ => 4,
    }
}

/// Sends a `NL80211_CMD_SET_REKEY_OFFLOAD` request.
#[derive(Debug, Clone)]
pub struct Nl80211RekeyOffloadRequest {
    handle: Nl80211Handle,
    attributes: Vec<Nl80211Attr>,
}

impl Nl80211RekeyOffloadRequest {
    pub(crate) fn new(
        handle: Nl80211Handle,
        attributes: Vec<Nl80211Attr>,
    ) -> Self {
        Nl80211RekeyOffloadRequest { handle, attributes }
    }

    /// Send the `NL80211_CMD_SET_REKEY_OFFLOAD` request.
    ///
    /// A successful return only means the request was accepted by the
    /// driver; unsupported drivers reply with a netlink error.
    pub async fn execute(self) -> Result<(), Nl80211Error> {
        let Nl80211RekeyOffloadRequest { handle, attributes } = self;
        let nl80211_msg =
            Nl80211Message::new(Nl80211Command::SetRekeyOffload, attributes);
        nl80211_execute_ack(&handle, nl80211_msg, NLM_F_REQUEST | NLM_F_ACK)
            .await
    }
}
