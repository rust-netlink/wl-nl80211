// SPDX-License-Identifier: MIT

use netlink_packet_core::{NLM_F_ACK, NLM_F_REQUEST, Nla};

use crate::{
    Ieee80211CipherSuite, Nl80211Attr, Nl80211AttrsBuilder, Nl80211Command,
    Nl80211Error, Nl80211Handle, Nl80211KeyAttr, Nl80211KeyDefaultType,
    Nl80211KeyType, Nl80211Message,
    builder::{remove_nested_attr, replace_nested_attr},
    nl80211_execute_ack,
};

/// Helper to build the attribute list for a `NL80211_CMD_NEW_KEY` request
/// (key installation).
///
/// For station mode `NL80211_CMD_NEW_KEY` alone is enough: the kernel
/// selects the GTK for RX by the Key ID subfield in the CCMP header
/// (802.11-2020 §12.5.3.2), so no `NL80211_CMD_SET_KEY` is required.
#[derive(Debug)]
pub struct Nl80211Key;

impl Nl80211Key {
    /// Start building a `NL80211_CMD_NEW_KEY` request for `if_index`.
    pub fn new(if_index: u32) -> Nl80211AttrsBuilder<Self> {
        Nl80211AttrsBuilder::<Self>::new()
            .if_index(if_index)
            .replace(Nl80211Attr::Key(vec![
                Nl80211KeyAttr::Data(Vec::new()),
                Nl80211KeyAttr::Cipher(u32::from(
                    Ieee80211CipherSuite::Ccmp128,
                )),
                Nl80211KeyAttr::Idx(0),
            ]))
    }

    /// Convenience for installing the pairwise (unicast) key: CCMP-128 at
    /// key index 0 for `peer_mac`.
    pub fn new_ptk(
        if_index: u32,
        peer_mac: [u8; 6],
        key_data: Vec<u8>,
    ) -> Nl80211AttrsBuilder<Self> {
        Self::new(if_index)
            .mac(peer_mac)
            .key_data(key_data)
            .key_type(Nl80211KeyType::Pairwise)
    }

    /// Convenience for installing a group (multicast) key: CCMP-128 at
    /// `key_index`, marked as the default multicast key via
    /// `NL80211_KEY_DEFAULT_TYPES` (`NL80211_KEY_DEFAULT_TYPE_MULTICAST`).
    pub fn new_gtk(
        if_index: u32,
        key_data: Vec<u8>,
        key_index: u8,
    ) -> Nl80211AttrsBuilder<Self> {
        Self::new(if_index)
            .key_data(key_data)
            .key_index(key_index)
            .key_type(Nl80211KeyType::Group)
            .default_types(vec![Nl80211KeyDefaultType::Multicast])
    }

    /// Convenience for installing an Integrity GTK (IEEE 802.11w / PMF):
    /// BIP-CMAC-128 at `key_index` (4-5, as assigned by the AP), with `seq`
    /// holding the 6-octet IPN (receive sequence counter) from the IGTK KDE,
    /// marked as the default management-frame key
    /// (`NL80211_KEY_DEFAULT_MGMT`).
    pub fn new_igtk(
        if_index: u32,
        key_data: Vec<u8>,
        key_index: u8,
        seq: Vec<u8>,
    ) -> Nl80211AttrsBuilder<Self> {
        Self::new(if_index)
            .key_data(key_data)
            .key_index(key_index)
            .cipher(Ieee80211CipherSuite::BipCmac128)
            .seq(seq)
            .key_type(Nl80211KeyType::Group)
            .default_mgmt(true)
    }

    /// Convenience for installing a Beacon Integrity GTK (IEEE 802.11w-2024
    /// beacon protection): BIP-CMAC-128 at `key_index` (6-7), with `seq`
    /// holding the 6-octet IPN from the BIGTK KDE. The BIGTK is RX-only
    /// (beacon protection) and never the default TX management key.
    pub fn new_bigtk(
        if_index: u32,
        key_data: Vec<u8>,
        key_index: u8,
        seq: Vec<u8>,
    ) -> Nl80211AttrsBuilder<Self> {
        Self::new(if_index)
            .key_data(key_data)
            .key_index(key_index)
            .cipher(Ieee80211CipherSuite::BipCmac128)
            .seq(seq)
            .key_type(Nl80211KeyType::Group)
    }
}

impl Nl80211AttrsBuilder<Nl80211Key> {
    fn update_key(self, update: impl FnOnce(&mut Vec<Nl80211KeyAttr>)) -> Self {
        let kind = Nl80211Attr::Key(Vec::new()).kind_bare();
        self.update_attr(kind, |attrs| {
            if !matches!(attrs.first(), Some(Nl80211Attr::Key(_))) {
                attrs.clear();
                attrs.push(Nl80211Attr::Key(Vec::new()));
            }
            if let Some(Nl80211Attr::Key(key_attrs)) = attrs.first_mut() {
                update(key_attrs);
            }
        })
    }

    /// The peer the pairwise key belongs to; omit for group keys.
    pub fn mac(self, mac: [u8; 6]) -> Self {
        self.replace(Nl80211Attr::Mac(mac))
    }

    /// Key material (e.g. the 16-byte CCMP temporal key).
    pub fn key_data(self, data: Vec<u8>) -> Self {
        self.update_key(|key| {
            replace_nested_attr(key, Nl80211KeyAttr::Data(data), key_attr_rank)
        })
    }

    /// Key index: 0 for the pairwise key, 1-3 for group keys.
    pub fn key_index(self, idx: u8) -> Self {
        self.update_key(|key| {
            replace_nested_attr(key, Nl80211KeyAttr::Idx(idx), key_attr_rank)
        })
    }

    /// Cipher suite, e.g. [`Ieee80211CipherSuite::Ccmp128`].
    pub fn cipher(self, cipher: Ieee80211CipherSuite) -> Self {
        self.update_key(|key| {
            replace_nested_attr(
                key,
                Nl80211KeyAttr::Cipher(u32::from(cipher)),
                key_attr_rank,
            )
        })
    }

    /// Receive sequence counter (RSC) / packet number.
    pub fn seq(self, seq: Vec<u8>) -> Self {
        self.update_key(|key| {
            replace_nested_attr(key, Nl80211KeyAttr::Seq(seq), key_attr_rank)
        })
    }

    /// Key type (pairwise / group / PMK).
    pub fn key_type(self, key_type: Nl80211KeyType) -> Self {
        self.update_key(|key| {
            replace_nested_attr(
                key,
                Nl80211KeyAttr::Type(key_type),
                key_attr_rank,
            )
        })
    }

    /// Mark the key as the default key for its traffic type
    /// (`NL80211_KEY_DEFAULT`).
    pub fn default(self, enable: bool) -> Self {
        self.update_key(|key| {
            if enable {
                replace_nested_attr(
                    key,
                    Nl80211KeyAttr::Default,
                    key_attr_rank,
                );
            } else {
                remove_nested_attr(key, Nl80211KeyAttr::Default.kind_bare());
            }
        })
    }

    /// Mark the key as the default management-frame (BIP) key
    /// (`NL80211_KEY_DEFAULT_MGMT`), used when installing the IGTK.
    pub fn default_mgmt(self, enable: bool) -> Self {
        self.update_key(|key| {
            if enable {
                replace_nested_attr(
                    key,
                    Nl80211KeyAttr::DefaultMgmt,
                    key_attr_rank,
                );
            } else {
                remove_nested_attr(
                    key,
                    Nl80211KeyAttr::DefaultMgmt.kind_bare(),
                );
            }
        })
    }

    /// Mark the key as the default Beacon frame key
    /// (`NL80211_KEY_DEFAULT_BEACON`), used by an AP installing the BIGTK.
    pub fn default_beacon(self, enable: bool) -> Self {
        self.update_key(|key| {
            if enable {
                replace_nested_attr(
                    key,
                    Nl80211KeyAttr::DefaultBeacon,
                    key_attr_rank,
                );
            } else {
                remove_nested_attr(
                    key,
                    Nl80211KeyAttr::DefaultBeacon.kind_bare(),
                );
            }
        })
    }

    /// Traffic types this key is the default for.
    pub fn default_types(
        self,
        default_types: Vec<Nl80211KeyDefaultType>,
    ) -> Self {
        self.update_key(|key| {
            if default_types.is_empty() {
                remove_nested_attr(
                    key,
                    Nl80211KeyAttr::DefaultTypes(Vec::new()).kind_bare(),
                );
            } else {
                replace_nested_attr(
                    key,
                    Nl80211KeyAttr::DefaultTypes(default_types),
                    key_attr_rank,
                );
            }
        })
    }

    /// Key mode (`NL80211_KEY_MODE`), see kernel `enum nl80211_key_mode`.
    pub fn key_mode(self, mode: u8) -> Self {
        self.update_key(|key| {
            replace_nested_attr(key, Nl80211KeyAttr::Mode(mode), key_attr_rank)
        })
    }
}

fn key_attr_rank(attr: &Nl80211KeyAttr) -> u8 {
    match attr {
        Nl80211KeyAttr::Data(_) => 0,
        Nl80211KeyAttr::Cipher(_) => 1,
        Nl80211KeyAttr::Seq(_) => 2,
        Nl80211KeyAttr::Idx(_) => 3,
        Nl80211KeyAttr::Type(_) => 4,
        Nl80211KeyAttr::Default => 5,
        Nl80211KeyAttr::DefaultMgmt => 6,
        Nl80211KeyAttr::DefaultBeacon => 7,
        Nl80211KeyAttr::DefaultTypes(_) => 8,
        Nl80211KeyAttr::Mode(_) => 9,
        _ => 10,
    }
}

/// Sends a `NL80211_CMD_NEW_KEY` request.
#[derive(Debug, Clone)]
pub struct Nl80211KeyRequest {
    handle: Nl80211Handle,
    attributes: Vec<Nl80211Attr>,
}

impl Nl80211KeyRequest {
    pub(crate) fn new(
        handle: Nl80211Handle,
        attributes: Vec<Nl80211Attr>,
    ) -> Self {
        Nl80211KeyRequest { handle, attributes }
    }

    /// Send the `NL80211_CMD_NEW_KEY` request.
    ///
    /// A successful return only means the key was accepted by the kernel.
    pub async fn execute(self) -> Result<(), Nl80211Error> {
        let Nl80211KeyRequest { handle, attributes } = self;
        let nl80211_msg =
            Nl80211Message::new(Nl80211Command::NewKey, attributes);
        nl80211_execute_ack(&handle, nl80211_msg, NLM_F_REQUEST | NLM_F_ACK)
            .await
    }
}

/// Sends a `NL80211_CMD_SET_KEY` request.
#[derive(Debug, Clone)]
pub struct Nl80211SetKeyRequest {
    handle: Nl80211Handle,
    attributes: Vec<Nl80211Attr>,
}

impl Nl80211SetKeyRequest {
    pub(crate) fn new(
        handle: Nl80211Handle,
        attributes: Vec<Nl80211Attr>,
    ) -> Self {
        Nl80211SetKeyRequest { handle, attributes }
    }

    /// Send the `NL80211_CMD_SET_KEY` request.
    ///
    /// A successful return only means the request was accepted by the kernel.
    pub async fn execute(self) -> Result<(), Nl80211Error> {
        let Nl80211SetKeyRequest { handle, attributes } = self;
        let nl80211_msg =
            Nl80211Message::new(Nl80211Command::SetKey, attributes);
        nl80211_execute_ack(&handle, nl80211_msg, NLM_F_REQUEST | NLM_F_ACK)
            .await
    }
}
