// SPDX-License-Identifier: MIT

use netlink_packet_core::Nla;

use super::build_message;
use crate::{
    ETH_ALEN, Ieee80211CipherSuite, Nl80211Attr, Nl80211Command, Nl80211Error,
    Nl80211KeyAttr, Nl80211KeyDefaultType, Nl80211KeyType, Nl80211Message,
};

const WLAN_MAX_KEY_LEN: usize = 32;
const NL80211_KEY_SEQ_MAX_LEN: usize = 16;

/// Build-only configuration for `NL80211_CMD_NEW_KEY` and
/// `NL80211_CMD_SET_KEY`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Nl80211KeyParsed {
    /// Interface index (`NL80211_ATTR_IFINDEX`).
    pub if_index: Option<u32>,
    /// Peer MAC address of a pairwise key (`NL80211_ATTR_MAC`).
    pub mac: Option<[u8; ETH_ALEN]>,
    /// Key material (`NL80211_KEY_DATA`).
    pub key_data: Option<Vec<u8>>,
    /// Key index (`NL80211_KEY_IDX`), defaults to 0 when building.
    pub key_index: Option<u8>,
    /// Cipher suite (`NL80211_KEY_CIPHER`), defaults to CCMP-128 when
    /// building.
    pub cipher: Option<Ieee80211CipherSuite>,
    /// Receive sequence counter (`NL80211_KEY_SEQ`).
    pub seq: Option<Vec<u8>>,
    /// Key type (`NL80211_KEY_TYPE`).
    pub key_type: Option<Nl80211KeyType>,
    /// Key mode (`NL80211_KEY_MODE`).
    pub key_mode: Option<u8>,
    /// Whether this is the default key (`NL80211_KEY_DEFAULT`).
    pub default: Option<bool>,
    /// Whether this is the default management key
    /// (`NL80211_KEY_DEFAULT_MGMT`).
    pub default_mgmt: Option<bool>,
    /// Whether this is the default beacon key
    /// (`NL80211_KEY_DEFAULT_BEACON`).
    pub default_beacon: Option<bool>,
    /// Default key types (`NL80211_KEY_DEFAULT_TYPES`).
    pub default_types: Option<Vec<Nl80211KeyDefaultType>>,
}

impl Nl80211KeyParsed {
    /// Create a configuration for `if_index` with all optional fields unset.
    pub fn new(if_index: u32) -> Self {
        Self {
            if_index: Some(if_index),
            ..Default::default()
        }
    }

    /// Build a single message for `cmd` (`NewKey` or `SetKey`).
    pub fn build(
        &self,
        cmd: Nl80211Command,
    ) -> Result<Nl80211Message, Nl80211Error> {
        let attributes = self.build_attributes(cmd)?;
        build_message(cmd, attributes)
    }

    fn build_attributes(
        &self,
        cmd: Nl80211Command,
    ) -> Result<Vec<Nl80211Attr>, Nl80211Error> {
        match cmd {
            Nl80211Command::NewKey | Nl80211Command::SetKey => (),
            _ => {
                return Err(Nl80211Error::invalid_input(format!(
                    "`Nl80211KeyParsed` can not build `{cmd:?}`, expecting \
                     `NewKey` or `SetKey`"
                )));
            }
        }
        let if_index = self.if_index.ok_or_else(|| {
            Nl80211Error::invalid_input("`if_index` is required")
        })?;

        if let Some(data) = self.key_data.as_ref() {
            if data.len() > WLAN_MAX_KEY_LEN {
                return Err(Nl80211Error::invalid_input(format!(
                    "`key_data` can not be longer than {WLAN_MAX_KEY_LEN} \
                     bytes, but holds {} bytes",
                    data.len()
                )));
            }
        }
        if cmd == Nl80211Command::NewKey
            && self.key_data.as_ref().is_none_or(Vec::is_empty)
        {
            return Err(Nl80211Error::invalid_input(
                "`key_data` is required for `NL80211_CMD_NEW_KEY`",
            ));
        }
        if let Some(seq) = self.seq.as_ref() {
            if seq.len() > NL80211_KEY_SEQ_MAX_LEN {
                return Err(Nl80211Error::invalid_input(format!(
                    "`seq` can not be longer than {NL80211_KEY_SEQ_MAX_LEN} \
                     bytes, but holds {} bytes",
                    seq.len()
                )));
            }
        }

        let key_index = self.validate_key_index()?;
        let cipher = self.cipher.unwrap_or(Ieee80211CipherSuite::Ccmp128);

        let mut key = Vec::new();
        if let Some(data) = self.key_data.as_ref() {
            key.push(Nl80211KeyAttr::Data(data.clone()));
        }
        key.push(Nl80211KeyAttr::Cipher(u32::from(cipher)));
        if let Some(seq) = self.seq.as_ref() {
            key.push(Nl80211KeyAttr::Seq(seq.clone()));
        }
        key.push(Nl80211KeyAttr::Idx(key_index));
        if let Some(key_type) = self.key_type {
            key.push(Nl80211KeyAttr::Type(key_type));
        }
        if self.default == Some(true) {
            key.push(Nl80211KeyAttr::Default);
        }
        if self.default_mgmt == Some(true) {
            key.push(Nl80211KeyAttr::DefaultMgmt);
        }
        if self.default_beacon == Some(true) {
            key.push(Nl80211KeyAttr::DefaultBeacon);
        }
        if let Some(types) = self.default_types.as_ref() {
            key.push(Nl80211KeyAttr::DefaultTypes(types.clone()));
        }
        if let Some(mode) = self.key_mode {
            key.push(Nl80211KeyAttr::Mode(mode));
        }

        let mut attributes = vec![Nl80211Attr::IfIndex(if_index)];
        if let Some(mac) = self.mac {
            attributes.push(Nl80211Attr::Mac(mac));
        }
        attributes.push(Nl80211Attr::Key(key));
        attributes.sort_unstable_by_key(|attr| attr.kind_bare());
        Ok(attributes)
    }

    fn validate_key_index(&self) -> Result<u8, Nl80211Error> {
        let default = self.default == Some(true);
        let default_mgmt = self.default_mgmt == Some(true);
        let default_beacon = self.default_beacon == Some(true);
        let default_count = usize::from(default)
            + usize::from(default_mgmt)
            + usize::from(default_beacon);
        if default_count > 1 {
            return Err(Nl80211Error::invalid_input(
                "A key can not have more than one of `default`, \
                 `default_mgmt` and `default_beacon`",
            ));
        }
        let idx = self.key_index.unwrap_or(0);
        if default_mgmt {
            if !(4..=5).contains(&idx) {
                return Err(Nl80211Error::invalid_input(
                    "A default management key index must be 4 or 5",
                ));
            }
            validate_mgmt_default_types(self.default_types.as_deref())?;
        } else if default_beacon {
            if !(6..=7).contains(&idx) {
                return Err(Nl80211Error::invalid_input(
                    "A default beacon key index must be 6 or 7",
                ));
            }
            validate_mgmt_default_types(self.default_types.as_deref())?;
        } else if default {
            if idx > 3 {
                return Err(Nl80211Error::invalid_input(
                    "A default key index must be 0 to 3",
                ));
            }
        } else if idx > 7 {
            return Err(Nl80211Error::invalid_input(
                "A key index must be 0 to 7",
            ));
        }

        if self.key_type == Some(Nl80211KeyType::Pairwise) {
            if self.mac.is_none() {
                return Err(Nl80211Error::invalid_input(
                    "`mac` is required for a pairwise key",
                ));
            }
            if idx > 1 {
                return Err(Nl80211Error::invalid_input(
                    "A pairwise key index must be 0 or 1",
                ));
            }
        }
        Ok(idx)
    }
}

fn validate_mgmt_default_types(
    types: Option<&[Nl80211KeyDefaultType]>,
) -> Result<(), Nl80211Error> {
    if let Some(types) = types {
        if types.contains(&Nl80211KeyDefaultType::Unicast)
            || !types.contains(&Nl80211KeyDefaultType::Multicast)
        {
            return Err(Nl80211Error::invalid_input(
                "A default management or beacon key must be a multicast \
                 default key",
            ));
        }
    }
    Ok(())
}

impl From<&[Nl80211Attr]> for Nl80211KeyParsed {
    fn from(attrs: &[Nl80211Attr]) -> Self {
        let mut ret = Self::default();
        for attr in attrs {
            match attr {
                Nl80211Attr::IfIndex(v) => ret.if_index = Some(*v),
                Nl80211Attr::Mac(v) => ret.mac = Some(*v),
                Nl80211Attr::Key(subattrs) => {
                    for subattr in subattrs {
                        match subattr {
                            Nl80211KeyAttr::Data(v) => {
                                ret.key_data = Some(v.clone())
                            }
                            Nl80211KeyAttr::Idx(v) => ret.key_index = Some(*v),
                            Nl80211KeyAttr::Cipher(v) => {
                                ret.cipher =
                                    Some(Ieee80211CipherSuite::from(*v))
                            }
                            Nl80211KeyAttr::Seq(v) => ret.seq = Some(v.clone()),
                            Nl80211KeyAttr::Default => ret.default = Some(true),
                            Nl80211KeyAttr::DefaultMgmt => {
                                ret.default_mgmt = Some(true)
                            }
                            Nl80211KeyAttr::DefaultBeacon => {
                                ret.default_beacon = Some(true)
                            }
                            Nl80211KeyAttr::Type(v) => ret.key_type = Some(*v),
                            Nl80211KeyAttr::Mode(v) => ret.key_mode = Some(*v),
                            Nl80211KeyAttr::DefaultTypes(v) => {
                                ret.default_types = Some(v.clone())
                            }
                            _ => {
                                log::debug!(
                                    "Ignoring unsupported key attribute \
                                     {subattr:?}"
                                );
                            }
                        }
                    }
                }
                _ => {
                    log::debug!(
                        "Ignoring unsupported key message attribute {attr:?}"
                    );
                }
            }
        }
        ret
    }
}

impl From<Vec<Nl80211Attr>> for Nl80211KeyParsed {
    fn from(attrs: Vec<Nl80211Attr>) -> Self {
        Self::from(attrs.as_slice())
    }
}

impl From<&Nl80211Message> for Nl80211KeyParsed {
    fn from(msg: &Nl80211Message) -> Self {
        Self::from(msg.attributes.as_slice())
    }
}

impl From<Nl80211Message> for Nl80211KeyParsed {
    fn from(msg: Nl80211Message) -> Self {
        Self::from(msg.attributes.as_slice())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ptk() -> Nl80211KeyParsed {
        Nl80211KeyParsed {
            if_index: Some(464),
            mac: Some([0x02, 0x00, 0x00, 0x00, 0x01, 0x00]),
            key_data: Some(vec![0xaa; 16]),
            key_index: Some(0),
            cipher: Some(Ieee80211CipherSuite::Ccmp128),
            key_type: Some(Nl80211KeyType::Pairwise),
            ..Default::default()
        }
    }

    #[test]
    fn build_ptk_round_trip() {
        let parsed = ptk();
        let msg = parsed.build(Nl80211Command::NewKey).unwrap();
        assert_eq!(msg.cmd, Nl80211Command::NewKey);
        let parsed_again = Nl80211KeyParsed::from(&msg);
        assert_eq!(parsed_again, parsed);
    }

    #[test]
    fn build_igtk_and_bigtk_validation() {
        let igtk = Nl80211KeyParsed {
            if_index: Some(464),
            key_data: Some(vec![0xcc; 16]),
            key_index: Some(4),
            cipher: Some(Ieee80211CipherSuite::BipCmac128),
            seq: Some(vec![0x01; 6]),
            key_type: Some(Nl80211KeyType::Group),
            default_mgmt: Some(true),
            ..Default::default()
        };
        assert!(igtk.build(Nl80211Command::NewKey).is_ok());

        let mut bad_idx = igtk.clone();
        bad_idx.key_index = Some(3);
        assert_eq!(
            bad_idx.build(Nl80211Command::NewKey).unwrap_err().kind(),
            crate::ErrorKind::InvalidInput
        );

        let mut bad_types = igtk.clone();
        bad_types.default_types = Some(vec![Nl80211KeyDefaultType::Unicast]);
        assert!(bad_types.build(Nl80211Command::NewKey).is_err());

        let bigtk = Nl80211KeyParsed {
            default_mgmt: None,
            default_beacon: Some(true),
            key_index: Some(6),
            ..igtk.clone()
        };
        assert!(bigtk.build(Nl80211Command::NewKey).is_ok());
        let mut bad_bigtk = bigtk;
        bad_bigtk.key_index = Some(5);
        assert!(bad_bigtk.build(Nl80211Command::NewKey).is_err());
    }

    #[test]
    fn rejects_conflicting_default_flags() {
        let mut parsed = ptk();
        parsed.default = Some(true);
        parsed.default_mgmt = Some(true);
        parsed.key_index = Some(4);
        let err = parsed.build(Nl80211Command::NewKey).unwrap_err();
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);
    }

    #[test]
    fn validates_key_lengths_and_pairwise_mac() {
        let mut parsed = ptk();
        parsed.key_data = Some(vec![0xaa; 33]);
        let err = parsed.build(Nl80211Command::NewKey).unwrap_err();
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);

        parsed = ptk();
        parsed.seq = Some(vec![0u8; 17]);
        let err = parsed.build(Nl80211Command::NewKey).unwrap_err();
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);

        parsed = ptk();
        parsed.mac = None;
        let err = parsed.build(Nl80211Command::NewKey).unwrap_err();
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);

        parsed = ptk();
        parsed.key_data = None;
        let err = parsed.build(Nl80211Command::NewKey).unwrap_err();
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);
        assert!(parsed.build(Nl80211Command::SetKey).is_ok());
    }

    #[test]
    fn rejects_unsupported_command() {
        let err = ptk().build(Nl80211Command::DelKey).unwrap_err();
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);
    }
}
