// SPDX-License-Identifier: MIT

use netlink_packet_core::Nla;

use super::{build_message, reject_fields, validate_ifname};
use crate::{
    ETH_ALEN, Nl80211Attr, Nl80211Command, Nl80211Error, Nl80211Iftype,
    Nl80211Message, Nl80211TxPowerSetting,
};

/// User-facing configuration of a wireless interface.
///
/// Mirrors the `NL80211_CMD_GET_INTERFACE` reply and can be built again for
/// `NL80211_CMD_SET_INTERFACE`, `NL80211_CMD_NEW_INTERFACE`,
/// `NL80211_CMD_SET_WIPHY` (transmit power) and
/// `NL80211_CMD_GET_INTERFACE`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Nl80211InterfaceParsed {
    /// Interface index (`NL80211_ATTR_IFINDEX`).
    pub if_index: Option<u32>,
    /// Interface name (`NL80211_ATTR_IFNAME`).
    pub if_name: Option<String>,
    /// Wiphy index (`NL80211_ATTR_WIPHY`).
    pub wiphy: Option<u32>,
    /// Interface type (`NL80211_ATTR_IFTYPE`).
    pub iftype: Option<Nl80211Iftype>,
    /// MAC address (`NL80211_ATTR_MAC`).
    pub mac: Option<[u8; ETH_ALEN]>,
    /// Transmit power setting
    /// (`NL80211_ATTR_WIPHY_TX_POWER_SETTING`).
    pub tx_power_setting: Option<Nl80211TxPowerSetting>,
    /// Transmit power level in signed mBm
    /// (`NL80211_ATTR_WIPHY_TX_POWER_LEVEL`).
    pub tx_power_level: Option<i32>,
    /// Whether 4-address mode is enabled (`NL80211_ATTR_4ADDR`).
    pub use_4addr: Option<bool>,
    /// Wireless device identifier (`NL80211_ATTR_WDEV`).
    pub wdev: Option<u64>,
    /// Wiphy generation counter (`NL80211_ATTR_GENERATION`).
    pub generation: Option<u32>,
}

impl Nl80211InterfaceParsed {
    /// Create a configuration targeting `if_index`.
    ///
    /// Other fields start unset and can be assigned directly.
    pub fn new(if_index: u32) -> Self {
        Self {
            if_index: Some(if_index),
            ..Default::default()
        }
    }

    /// Create a configuration targeting the interface with `wdev` identifier.
    pub fn new_wdev(wdev: u64) -> Self {
        Self {
            wdev: Some(wdev),
            ..Default::default()
        }
    }

    /// Build a single netlink message for `cmd`.
    ///
    /// `if_name` is validated whenever present, even for commands that
    /// do not send it.
    ///
    /// - `GetInterface` and `SetInterface` target `if_index` or, if absent,
    ///   `wdev`. `SetInterface` sends the target, `iftype` and `use_4addr`, and
    ///   rejects `mac`, `wiphy` and transmit power settings.
    /// - `NewInterface` requires `wiphy`, `if_name` and `iftype`. It also
    ///   accepts `mac` and `use_4addr`.
    /// - `SetWiphy` applies transmit power settings, targeting `if_index`,
    ///   `wdev` or `wiphy` in that order of preference.
    ///
    /// Use [`crate::Nl80211InterfaceHandle::set_parsed`] to apply interface
    /// and transmit power settings together.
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
        if let Some(if_name) = self.if_name.as_deref() {
            validate_ifname("if_name", if_name)?;
        }

        let mut attributes = Vec::new();
        match cmd {
            Nl80211Command::GetInterface => {
                attributes.push(self.target_wdev_or_ifindex()?);
            }
            Nl80211Command::SetInterface => {
                reject_fields(
                    "NL80211_CMD_SET_INTERFACE",
                    &[
                        ("wiphy", self.wiphy.is_some()),
                        ("mac", self.mac.is_some()),
                        ("tx_power_setting", self.tx_power_setting.is_some()),
                        ("tx_power_level", self.tx_power_level.is_some()),
                    ],
                )?;
                attributes.push(self.target_wdev_or_ifindex()?);
                if let Some(iftype) = self.iftype {
                    attributes.push(Nl80211Attr::Iftype(iftype));
                }
                if let Some(use_4addr) = self.use_4addr {
                    attributes.push(Nl80211Attr::Use4Addr(use_4addr));
                }
            }
            Nl80211Command::NewInterface => {
                let wiphy = self.wiphy.ok_or_else(|| {
                    Nl80211Error::invalid_input(
                        "`wiphy` is required for `NL80211_CMD_NEW_INTERFACE`",
                    )
                })?;
                let if_name = self.if_name.as_ref().ok_or_else(|| {
                    Nl80211Error::invalid_input(
                        "`if_name` is required for `NL80211_CMD_NEW_INTERFACE`",
                    )
                })?;
                let iftype = self.iftype.ok_or_else(|| {
                    Nl80211Error::invalid_input(
                        "`iftype` is required for `NL80211_CMD_NEW_INTERFACE`",
                    )
                })?;
                attributes.push(Nl80211Attr::Wiphy(wiphy));
                attributes.push(Nl80211Attr::IfName(if_name.clone()));
                attributes.push(Nl80211Attr::Iftype(iftype));
                if let Some(use_4addr) = self.use_4addr {
                    attributes.push(Nl80211Attr::Use4Addr(use_4addr));
                }
                if let Some(mac) = self.mac {
                    attributes.push(Nl80211Attr::Mac(mac));
                }
            }
            Nl80211Command::SetWiphy => {
                attributes.push(self.tx_power_target()?);
                match (self.tx_power_setting, self.tx_power_level) {
                    (Some(setting), Some(level)) => {
                        attributes
                            .push(Nl80211Attr::WiphyTxPowerSetting(setting));
                        if setting != Nl80211TxPowerSetting::Automatic {
                            attributes
                                .push(Nl80211Attr::WiphyTxPowerLevel(level));
                        }
                    }
                    (Some(Nl80211TxPowerSetting::Automatic), None) => {
                        attributes.push(Nl80211Attr::WiphyTxPowerSetting(
                            Nl80211TxPowerSetting::Automatic,
                        ));
                    }
                    (Some(setting), None) => {
                        return Err(Nl80211Error::invalid_input(format!(
                            "`tx_power_level` is required for transmit power \
                             setting {setting:?}"
                        )));
                    }
                    (None, Some(level)) => {
                        attributes.push(Nl80211Attr::WiphyTxPowerSetting(
                            Nl80211TxPowerSetting::Fixed,
                        ));
                        attributes.push(Nl80211Attr::WiphyTxPowerLevel(level));
                    }
                    (None, None) => {
                        return Err(Nl80211Error::invalid_input(
                            "`tx_power_setting` or `tx_power_level` is \
                             required for `NL80211_CMD_SET_WIPHY`",
                        ));
                    }
                }
            }
            _ => {
                return Err(Nl80211Error::invalid_input(format!(
                    "`Nl80211InterfaceParsed` can not build `{cmd:?}`"
                )));
            }
        }

        attributes.sort_unstable_by_key(|attr| attr.kind_bare());
        Ok(attributes)
    }

    fn target_wdev_or_ifindex(&self) -> Result<Nl80211Attr, Nl80211Error> {
        if let Some(if_index) = self.if_index {
            Ok(Nl80211Attr::IfIndex(if_index))
        } else if let Some(wdev) = self.wdev {
            Ok(Nl80211Attr::Wdev(wdev))
        } else {
            Err(Nl80211Error::invalid_input(
                "`if_index` or `wdev` is required to address an interface",
            ))
        }
    }

    fn tx_power_target(&self) -> Result<Nl80211Attr, Nl80211Error> {
        if self.if_index.is_some() || self.wdev.is_some() {
            self.target_wdev_or_ifindex()
        } else if let Some(wiphy) = self.wiphy {
            Ok(Nl80211Attr::Wiphy(wiphy))
        } else {
            Err(Nl80211Error::invalid_input(
                "`if_index`, `wdev` or `wiphy` is required to set transmit \
                 power",
            ))
        }
    }
}

impl From<&[Nl80211Attr]> for Nl80211InterfaceParsed {
    fn from(attrs: &[Nl80211Attr]) -> Self {
        let mut ret = Self::default();
        for attr in attrs {
            match attr {
                Nl80211Attr::IfIndex(v) => ret.if_index = Some(*v),
                Nl80211Attr::IfName(v) => ret.if_name = Some(v.clone()),
                Nl80211Attr::Wiphy(v) => ret.wiphy = Some(*v),
                Nl80211Attr::Iftype(v) => ret.iftype = Some(*v),
                Nl80211Attr::Mac(v) => ret.mac = Some(*v),
                Nl80211Attr::WiphyTxPowerSetting(v) => {
                    ret.tx_power_setting = Some(*v)
                }
                Nl80211Attr::WiphyTxPowerLevel(v) => {
                    ret.tx_power_level = Some(*v)
                }
                Nl80211Attr::Use4Addr(v) => ret.use_4addr = Some(*v),
                Nl80211Attr::Wdev(v) => ret.wdev = Some(*v),
                Nl80211Attr::Generation(v) => ret.generation = Some(*v),
                _ => {
                    log::debug!(
                        "Ignoring unsupported interface attribute {attr:?}"
                    );
                }
            }
        }
        ret
    }
}

impl From<Vec<Nl80211Attr>> for Nl80211InterfaceParsed {
    fn from(attrs: Vec<Nl80211Attr>) -> Self {
        Self::from(attrs.as_slice())
    }
}

impl From<&Nl80211Message> for Nl80211InterfaceParsed {
    fn from(msg: &Nl80211Message) -> Self {
        Self::from(msg.attributes.as_slice())
    }
}

impl From<Nl80211Message> for Nl80211InterfaceParsed {
    fn from(msg: Nl80211Message) -> Self {
        Self::from(msg.attributes.as_slice())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ErrorKind, Nl80211Iftype};

    #[test]
    fn parse_and_build_set_interface() {
        let attrs = vec![
            Nl80211Attr::IfIndex(7),
            Nl80211Attr::IfName("wlan0".to_string()),
            Nl80211Attr::Iftype(Nl80211Iftype::Station),
            Nl80211Attr::Mac([0x02, 0x00, 0x00, 0x00, 0x01, 0x00]),
            Nl80211Attr::WiphyTxPowerLevel(2000),
            Nl80211Attr::Use4Addr(true),
            Nl80211Attr::Wdev(0x17_0000_0001),
            Nl80211Attr::Wiphy(3),
        ];
        let parsed = Nl80211InterfaceParsed::from(attrs.clone());
        assert_eq!(parsed.if_index, Some(7));
        assert_eq!(parsed.if_name.as_deref(), Some("wlan0"));
        assert_eq!(parsed.iftype, Some(Nl80211Iftype::Station));
        assert_eq!(parsed.tx_power_level, Some(2000));
        assert_eq!(parsed.use_4addr, Some(true));

        let err = parsed.build(Nl80211Command::SetInterface).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);

        let mut set_config = parsed.clone();
        set_config.mac = None;
        set_config.wiphy = None;
        set_config.tx_power_level = None;
        let msg = set_config.build(Nl80211Command::SetInterface).unwrap();
        assert_eq!(
            msg.attributes,
            vec![
                Nl80211Attr::IfIndex(7),
                Nl80211Attr::Iftype(Nl80211Iftype::Station),
                Nl80211Attr::Use4Addr(true),
            ]
        );

        let parsed_again = Nl80211InterfaceParsed::from(&msg);
        assert_eq!(parsed_again.if_index, Some(7));
        assert_eq!(parsed_again.iftype, Some(Nl80211Iftype::Station));
    }

    #[test]
    fn set_interface_rejects_mac_wiphy_and_tx_power() {
        for config in [
            Nl80211InterfaceParsed {
                if_index: Some(7),
                mac: Some([0x02, 0x00, 0x00, 0x00, 0x01, 0x00]),
                ..Default::default()
            },
            Nl80211InterfaceParsed {
                if_index: Some(7),
                wiphy: Some(3),
                ..Default::default()
            },
            Nl80211InterfaceParsed {
                if_index: Some(7),
                tx_power_setting: Some(Nl80211TxPowerSetting::Automatic),
                ..Default::default()
            },
            Nl80211InterfaceParsed {
                if_index: Some(7),
                tx_power_level: Some(2000),
                ..Default::default()
            },
        ] {
            let err = config.build(Nl80211Command::SetInterface).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn build_new_interface_includes_mac_and_4addr() {
        let parsed = Nl80211InterfaceParsed {
            wiphy: Some(3),
            if_name: Some("wlan1".to_string()),
            iftype: Some(Nl80211Iftype::Ap),
            mac: Some([0x02, 0x00, 0x00, 0x00, 0x01, 0x00]),
            use_4addr: Some(false),
            ..Default::default()
        };
        let msg = parsed.build(Nl80211Command::NewInterface).unwrap();
        assert!(msg.attributes.contains(&Nl80211Attr::Wiphy(3)));
        assert!(
            msg.attributes
                .contains(&Nl80211Attr::IfName("wlan1".to_string()))
        );
        assert!(
            msg.attributes
                .contains(&Nl80211Attr::Iftype(Nl80211Iftype::Ap))
        );
        assert!(
            msg.attributes.contains(&Nl80211Attr::Mac([
                0x02, 0x00, 0x00, 0x00, 0x01, 0x00
            ]))
        );
        assert!(msg.attributes.contains(&Nl80211Attr::Use4Addr(false)));
    }

    #[test]
    fn ifname_is_limited_to_ifnamsiz_and_rejects_nul() {
        let longest = Nl80211InterfaceParsed {
            wiphy: Some(1),
            if_name: Some("a".repeat(15)),
            iftype: Some(Nl80211Iftype::Station),
            ..Default::default()
        };
        assert!(longest.build(Nl80211Command::NewInterface).is_ok());

        let too_long = Nl80211InterfaceParsed {
            wiphy: Some(1),
            if_name: Some("a".repeat(16)),
            iftype: Some(Nl80211Iftype::Station),
            ..Default::default()
        };
        let err = too_long.build(Nl80211Command::NewInterface).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);

        let with_nul = Nl80211InterfaceParsed {
            wiphy: Some(1),
            if_name: Some("wlan0\0wlan1".to_string()),
            iftype: Some(Nl80211Iftype::Station),
            ..Default::default()
        };
        let err = with_nul.build(Nl80211Command::NewInterface).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn set_wiphy_builds_tx_power_attributes() {
        let parsed = Nl80211InterfaceParsed {
            if_index: Some(7),
            tx_power_level: Some(2000),
            ..Default::default()
        };
        let msg = parsed.build(Nl80211Command::SetWiphy).unwrap();
        assert_eq!(msg.attributes.len(), 3);
        assert!(msg.attributes.contains(&Nl80211Attr::IfIndex(7)));
        assert!(msg.attributes.contains(&Nl80211Attr::WiphyTxPowerSetting(
            Nl80211TxPowerSetting::Fixed
        )));
        assert!(
            msg.attributes
                .contains(&Nl80211Attr::WiphyTxPowerLevel(2000))
        );

        let automatic = Nl80211InterfaceParsed {
            if_index: Some(7),
            tx_power_setting: Some(Nl80211TxPowerSetting::Automatic),
            tx_power_level: Some(2000),
            ..Default::default()
        };
        let msg = automatic.build(Nl80211Command::SetWiphy).unwrap();
        assert_eq!(
            msg.attributes,
            vec![
                Nl80211Attr::IfIndex(7),
                Nl80211Attr::WiphyTxPowerSetting(
                    Nl80211TxPowerSetting::Automatic
                ),
            ]
        );
    }

    #[test]
    fn set_wiphy_requires_level_for_non_automatic_setting() {
        let parsed = Nl80211InterfaceParsed {
            if_index: Some(7),
            tx_power_setting: Some(Nl80211TxPowerSetting::Limited),
            ..Default::default()
        };
        let err = parsed.build(Nl80211Command::SetWiphy).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn tx_power_level_preserves_negative_mbm() {
        let parsed = Nl80211InterfaceParsed {
            if_index: Some(7),
            tx_power_level: Some(-100),
            ..Default::default()
        };
        let msg = parsed.build(Nl80211Command::SetWiphy).unwrap();
        assert!(
            msg.attributes
                .contains(&Nl80211Attr::WiphyTxPowerLevel(-100))
        );
        let parsed_again = Nl80211InterfaceParsed::from(&msg);
        assert_eq!(parsed_again.tx_power_level, Some(-100));
    }

    #[test]
    fn wdev_is_used_when_ifindex_is_missing() {
        let parsed = Nl80211InterfaceParsed {
            wdev: Some(0x17_0000_0001),
            iftype: Some(Nl80211Iftype::Ap),
            ..Default::default()
        };
        let msg = parsed.build(Nl80211Command::SetInterface).unwrap();
        assert_eq!(
            msg.attributes,
            vec![
                Nl80211Attr::Iftype(Nl80211Iftype::Ap),
                Nl80211Attr::Wdev(0x17_0000_0001),
            ]
        );
    }

    #[test]
    fn get_interface_requires_ifindex_or_wdev() {
        let parsed = Nl80211InterfaceParsed {
            if_name: Some("wlan0".to_string()),
            ..Default::default()
        };
        let err = parsed.build(Nl80211Command::GetInterface).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }
}
