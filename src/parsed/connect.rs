// SPDX-License-Identifier: MIT

use netlink_packet_core::{EthernetProtocol, Nla};

use super::{build_message, reject_fields, validate_ssid};
use crate::{
    ETH_ALEN, Ieee80211AkmSuite, Ieee80211CipherSuite, Nl80211Attr,
    Nl80211AuthType, Nl80211Command, Nl80211Error, Nl80211Message, Nl80211Ssid,
    Nl80211UseMfp, Nl80211WpaVersions,
};

/// User-facing configuration for `NL80211_CMD_CONNECT`,
/// `NL80211_CMD_AUTHENTICATE` and `NL80211_CMD_ASSOCIATE`.
///
/// The three commands share this configuration but use different subsets
/// of its fields. See [`Self::build`] for the command-specific rules.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Nl80211ConnectParsed {
    /// Interface index (`NL80211_ATTR_IFINDEX`).
    pub if_index: Option<u32>,
    /// SSID to connect, authenticate or associate with
    /// (`NL80211_ATTR_SSID`).
    pub ssid: Option<Nl80211Ssid>,
    /// BSSID of the target AP (`NL80211_ATTR_MAC`).
    pub mac: Option<[u8; ETH_ALEN]>,
    /// BSSID of the currently associated AP for reassociation
    /// (`NL80211_ATTR_PREV_BSSID`).
    pub prev_bssid: Option<[u8; ETH_ALEN]>,
    /// Channel frequency in MHz (`NL80211_ATTR_WIPHY_FREQ`).
    pub frequency: Option<u32>,
    /// Authentication type (`NL80211_ATTR_AUTH_TYPE`).
    pub auth_type: Option<Nl80211AuthType>,
    /// Enabled WPA/RSN version(s) (`NL80211_ATTR_WPA_VERSIONS`).
    pub wpa_versions: Option<Nl80211WpaVersions>,
    /// Unicast (pairwise) cipher suite(s)
    /// (`NL80211_ATTR_CIPHER_SUITES_PAIRWISE`).
    pub ciphers_pairwise: Option<Vec<Ieee80211CipherSuite>>,
    /// Group (broadcast/multicast) cipher suite
    /// (`NL80211_ATTR_CIPHER_SUITE_GROUP`).
    pub cipher_group: Option<Ieee80211CipherSuite>,
    /// Authentication and Key Management (AKM) suite(s)
    /// (`NL80211_ATTR_AKM_SUITES`).
    pub akm_suites: Option<Vec<Ieee80211AkmSuite>>,
    /// Whether the target BSS is privacy-enabled (`NL80211_ATTR_PRIVACY`).
    pub privacy: Option<bool>,
    /// Management frame protection mode (`NL80211_ATTR_USE_MFP`).
    pub use_mfp: Option<Nl80211UseMfp>,
    /// Whether userspace controls the IEEE 802.1X port
    /// (`NL80211_ATTR_CONTROL_PORT`).
    pub control_port: Option<bool>,
    /// EtherType of control port frames
    /// (`NL80211_ATTR_CONTROL_PORT_ETHERTYPE`).
    pub control_port_ethertype: Option<EthernetProtocol>,
    /// Whether control port frames are sent over nl80211
    /// (`NL80211_ATTR_CONTROL_PORT_OVER_NL80211`).
    pub control_port_over_nl80211: Option<bool>,
    /// Whether control port frames with a custom EtherType are sent
    /// unencrypted (`NL80211_ATTR_CONTROL_PORT_NO_ENCRYPT`).
    pub control_port_no_encrypt: Option<bool>,
    /// Whether the requesting socket owns the connection
    /// (`NL80211_ATTR_SOCKET_OWNER`).
    pub socket_owner: Option<bool>,
    /// Whether userspace performs authentication externally
    /// (`NL80211_ATTR_EXTERNAL_AUTH_SUPPORT`).
    pub external_auth_support: Option<bool>,
    /// Extra information element(s) (`NL80211_ATTR_IE`).
    pub ie: Option<Vec<u8>>,
    /// Authentication data for `NL80211_CMD_AUTHENTICATE` (e.g. the SAE
    /// commit or confirm body).
    pub auth_data: Option<Vec<u8>>,
}

impl Nl80211ConnectParsed {
    /// Create a configuration for `if_index` and `ssid`.
    ///
    /// All supported commands require both fields. Other fields start
    /// unset and can be assigned directly.
    pub fn new(if_index: u32, ssid: impl Into<Nl80211Ssid>) -> Self {
        Self {
            if_index: Some(if_index),
            ssid: Some(ssid.into()),
            ..Default::default()
        }
    }

    /// Build a single netlink message for `cmd`.
    ///
    /// All three commands require `if_index` and `ssid`. `Connect` requires
    /// a non-empty SSID. `Authenticate` and `Associate` additionally require
    /// `mac` and `frequency`.
    ///
    /// - `Authenticate` requires `auth_type`, which determines whether
    ///   `auth_data` is required or forbidden. It rejects `prev_bssid`,
    ///   WPA/RSN, privacy, management frame protection, control port,
    ///   `socket_owner` and `external_auth_support` settings.
    /// - `Connect` and `Associate` reject `auth_data` and validate the security
    ///   and control port settings. `Associate` rejects `auth_type` and
    ///   `external_auth_support`.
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
            Nl80211Command::Connect
            | Nl80211Command::Authenticate
            | Nl80211Command::Associate => (),
            _ => {
                return Err(Nl80211Error::invalid_input(format!(
                    "`Nl80211ConnectParsed` can not build `{cmd:?}`, expecting \
                     `Connect`, `Authenticate` or `Associate`"
                )));
            }
        }

        let if_index = self.if_index.ok_or_else(|| {
            Nl80211Error::invalid_input("`if_index` is required")
        })?;
        let ssid = self
            .ssid
            .as_ref()
            .ok_or_else(|| Nl80211Error::invalid_input("`ssid` is required"))?;
        validate_ssid("ssid", ssid)?;
        if cmd == Nl80211Command::Connect && ssid.as_bytes().is_empty() {
            return Err(Nl80211Error::invalid_input(
                "`ssid` can not be empty for `NL80211_CMD_CONNECT`",
            ));
        }

        let mut attributes = vec![
            Nl80211Attr::IfIndex(if_index),
            Nl80211Attr::Ssid(ssid.clone()),
        ];

        if let Some(mac) = self.mac {
            attributes.push(Nl80211Attr::Mac(mac));
        }
        if let Some(frequency) = self.frequency {
            attributes.push(Nl80211Attr::WiphyFreq(frequency));
        }

        match cmd {
            Nl80211Command::Connect => {
                if self.auth_data.is_some() {
                    return Err(Nl80211Error::invalid_input(
                        "`auth_data` is not valid for `NL80211_CMD_CONNECT`",
                    ));
                }
                if let Some(auth_type) = self.auth_type {
                    attributes.push(Nl80211Attr::AuthType(auth_type));
                }
                if let Some(prev_bssid) = self.prev_bssid {
                    attributes.push(Nl80211Attr::PrevBssid(prev_bssid));
                }
                if let Some(ie) = self.ie.as_ref() {
                    attributes.push(Nl80211Attr::Ie(ie.clone()));
                }
                self.push_crypto_attributes(cmd, &mut attributes)?;
                self.push_control_port_attributes(cmd, &mut attributes)?;
                if self.external_auth_support == Some(true) {
                    attributes.push(Nl80211Attr::ExternalAuthSupport);
                }
            }
            Nl80211Command::Authenticate => {
                reject_fields(
                    "NL80211_CMD_AUTHENTICATE",
                    &[
                        ("prev_bssid", self.prev_bssid.is_some()),
                        ("wpa_versions", self.wpa_versions.is_some()),
                        ("ciphers_pairwise", self.ciphers_pairwise.is_some()),
                        ("cipher_group", self.cipher_group.is_some()),
                        ("akm_suites", self.akm_suites.is_some()),
                        ("privacy", self.privacy.is_some()),
                        ("use_mfp", self.use_mfp.is_some()),
                        ("control_port", self.control_port.is_some()),
                        (
                            "control_port_ethertype",
                            self.control_port_ethertype.is_some(),
                        ),
                        (
                            "control_port_over_nl80211",
                            self.control_port_over_nl80211.is_some(),
                        ),
                        (
                            "control_port_no_encrypt",
                            self.control_port_no_encrypt.is_some(),
                        ),
                        ("socket_owner", self.socket_owner.is_some()),
                        (
                            "external_auth_support",
                            self.external_auth_support.is_some(),
                        ),
                    ],
                )?;
                if self.mac.is_none() {
                    return Err(Nl80211Error::invalid_input(
                        "`mac` is required for `NL80211_CMD_AUTHENTICATE`",
                    ));
                }
                if self.frequency.is_none() {
                    return Err(Nl80211Error::invalid_input(
                        "`frequency` is required for \
                         `NL80211_CMD_AUTHENTICATE`",
                    ));
                }
                let auth_type = self.auth_type.ok_or_else(|| {
                    Nl80211Error::invalid_input(
                        "`auth_type` is required for \
                         `NL80211_CMD_AUTHENTICATE`",
                    )
                })?;
                attributes.push(Nl80211Attr::AuthType(auth_type));

                let auth_data_required = matches!(
                    auth_type,
                    Nl80211AuthType::Sae
                        | Nl80211AuthType::FilsSk
                        | Nl80211AuthType::FilsSkPfs
                        | Nl80211AuthType::FilsPk
                        | Nl80211AuthType::Eppke
                        | Nl80211AuthType::Ieee8021x
                );
                if auth_data_required && self.auth_data.is_none() {
                    return Err(Nl80211Error::invalid_input(format!(
                        "`auth_data` is required for authentication type \
                         {auth_type:?}"
                    )));
                }
                if !auth_data_required && self.auth_data.is_some() {
                    return Err(Nl80211Error::invalid_input(format!(
                        "`auth_data` is not valid for authentication type \
                         {auth_type:?}"
                    )));
                }
                if let Some(auth_data) = self.auth_data.as_ref() {
                    attributes.push(Nl80211Attr::AuthData(auth_data.clone()));
                }
                if let Some(ie) = self.ie.as_ref() {
                    attributes.push(Nl80211Attr::Ie(ie.clone()));
                }
            }
            Nl80211Command::Associate => {
                reject_fields(
                    "NL80211_CMD_ASSOCIATE",
                    &[
                        ("auth_data", self.auth_data.is_some()),
                        ("auth_type", self.auth_type.is_some()),
                        (
                            "external_auth_support",
                            self.external_auth_support.is_some(),
                        ),
                    ],
                )?;
                if self.mac.is_none() {
                    return Err(Nl80211Error::invalid_input(
                        "`mac` is required for `NL80211_CMD_ASSOCIATE`",
                    ));
                }
                if self.frequency.is_none() {
                    return Err(Nl80211Error::invalid_input(
                        "`frequency` is required for `NL80211_CMD_ASSOCIATE`",
                    ));
                }
                if let Some(prev_bssid) = self.prev_bssid {
                    attributes.push(Nl80211Attr::PrevBssid(prev_bssid));
                }
                if let Some(ie) = self.ie.as_ref() {
                    attributes.push(Nl80211Attr::Ie(ie.clone()));
                }
                self.push_crypto_attributes(cmd, &mut attributes)?;
                self.push_control_port_attributes(cmd, &mut attributes)?;
            }
            _ => unreachable!("checked above"),
        }

        attributes.sort_unstable_by_key(|attr| attr.kind_bare());
        Ok(attributes)
    }

    fn push_crypto_attributes(
        &self,
        cmd: Nl80211Command,
        attributes: &mut Vec<Nl80211Attr>,
    ) -> Result<(), Nl80211Error> {
        let has_security = self.wpa_versions.is_some()
            || self.ciphers_pairwise.is_some()
            || self.cipher_group.is_some()
            || self.akm_suites.is_some()
            || self.use_mfp.is_some();
        if self.privacy == Some(false) && has_security {
            return Err(Nl80211Error::invalid_input(
                "`privacy` can not be false when WPA/RSN attributes are set",
            ));
        }

        if let Some(versions) = self.wpa_versions {
            if versions.is_empty() {
                return Err(Nl80211Error::invalid_input(
                    "`wpa_versions` can not be empty",
                ));
            }
            attributes.push(Nl80211Attr::WpaVersions(versions));
        }
        if let Some(ciphers) = self.ciphers_pairwise.as_ref() {
            if ciphers.is_empty() {
                return Err(Nl80211Error::invalid_input(
                    "`ciphers_pairwise` can not be empty",
                ));
            }
            if cmd == Nl80211Command::Associate && ciphers.len() > 1 {
                return Err(Nl80211Error::invalid_input(
                    "`ciphers_pairwise` can hold only one cipher for \
                     `NL80211_CMD_ASSOCIATE`",
                ));
            }
            if cmd == Nl80211Command::Connect && ciphers.len() > 5 {
                return Err(Nl80211Error::invalid_input(
                    "`ciphers_pairwise` can hold at most 5 ciphers for \
                     `NL80211_CMD_CONNECT`",
                ));
            }
            attributes.push(Nl80211Attr::CipherSuitesPairwise(ciphers.clone()));
        }
        if let Some(cipher) = self.cipher_group {
            attributes.push(Nl80211Attr::CipherSuiteGroup(cipher));
        }
        if let Some(akms) = self.akm_suites.as_ref() {
            if akms.is_empty() {
                return Err(Nl80211Error::invalid_input(
                    "`akm_suites` can not be empty",
                ));
            }
            attributes.push(Nl80211Attr::AkmSuites(akms.clone()));
        }

        let wpa3 = self.requires_wpa3_mfp();
        if wpa3 {
            if let Some(mfp) = self.use_mfp {
                if mfp != Nl80211UseMfp::Required {
                    return Err(Nl80211Error::invalid_input(format!(
                        "WPA3 requires management frame protection, but \
                         `use_mfp` is {mfp:?}"
                    )));
                }
            }
            attributes.push(Nl80211Attr::UseMfp(Nl80211UseMfp::Required));
            for cipher in self.ciphers_pairwise.iter().flatten() {
                if is_legacy_wpa3_cipher(*cipher) {
                    return Err(Nl80211Error::invalid_input(format!(
                        "WPA3 does not allow cipher {cipher:?}"
                    )));
                }
            }
            if let Some(cipher) = self.cipher_group {
                if is_legacy_wpa3_cipher(cipher) {
                    return Err(Nl80211Error::invalid_input(format!(
                        "WPA3 does not allow group cipher {cipher:?}"
                    )));
                }
            }
        } else if let Some(mfp) = self.use_mfp {
            if cmd == Nl80211Command::Associate
                && mfp == Nl80211UseMfp::Optional
            {
                return Err(Nl80211Error::invalid_input(
                    "`NL80211_CMD_ASSOCIATE` only accepts `use_mfp` of `No` \
                     or `Required`",
                ));
            }
            attributes.push(Nl80211Attr::UseMfp(mfp));
        }

        if self.privacy == Some(true)
            || (self.privacy.is_none() && has_security)
        {
            attributes.push(Nl80211Attr::Privacy);
        }
        Ok(())
    }

    fn push_control_port_attributes(
        &self,
        cmd: Nl80211Command,
        attributes: &mut Vec<Nl80211Attr>,
    ) -> Result<(), Nl80211Error> {
        let over_nl80211 = self.control_port_over_nl80211 == Some(true);
        let no_encrypt = self.control_port_no_encrypt == Some(true);
        let has_control_port_attrs = self.control_port == Some(true)
            || self.control_port_ethertype.is_some()
            || over_nl80211
            || no_encrypt;
        if self.control_port == Some(false) && has_control_port_attrs {
            return Err(Nl80211Error::invalid_input(
                "`control_port` can not be false when other control port \
                 attributes are set",
            ));
        }
        if no_encrypt && self.control_port_ethertype.is_none() {
            return Err(Nl80211Error::invalid_input(
                "`control_port_no_encrypt` requires `control_port_ethertype`",
            ));
        }

        let needs_socket_owner = over_nl80211
            || (cmd == Nl80211Command::Connect
                && self.external_auth_support == Some(true));
        if needs_socket_owner && self.socket_owner == Some(false) {
            return Err(Nl80211Error::invalid_input(
                "`socket_owner` can not be false when control port over \
                 nl80211 or external authentication is enabled",
            ));
        }

        if has_control_port_attrs {
            attributes.push(Nl80211Attr::ControlPort);
        }
        if let Some(ethertype) = self.control_port_ethertype {
            attributes.push(Nl80211Attr::ControlPortEthertype(ethertype));
        }
        if over_nl80211 {
            attributes.push(Nl80211Attr::ControlPortOverNl80211);
        }
        if no_encrypt {
            attributes.push(Nl80211Attr::ControlPortNoEncrypt);
        }
        if self.socket_owner == Some(true) || needs_socket_owner {
            attributes.push(Nl80211Attr::SocketOwner);
        }
        Ok(())
    }

    fn requires_wpa3_mfp(&self) -> bool {
        let wpa3_version = self
            .wpa_versions
            .is_some_and(|v| v.contains(Nl80211WpaVersions::Wpa3));
        let wpa3_akm = self.akm_suites.as_ref().is_some_and(|akms| {
            akms.iter().any(|akm| {
                matches!(
                    akm,
                    Ieee80211AkmSuite::Sae
                        | Ieee80211AkmSuite::FtSae
                        | Ieee80211AkmSuite::Owe
                        | Ieee80211AkmSuite::SaeGroupDependentHash
                        | Ieee80211AkmSuite::FtSaeGroupDependentHash
                )
            })
        });
        wpa3_version
            || wpa3_akm
            || matches!(self.auth_type, Some(Nl80211AuthType::Sae))
    }
}

fn is_legacy_wpa3_cipher(cipher: Ieee80211CipherSuite) -> bool {
    matches!(
        cipher,
        Ieee80211CipherSuite::Tkip
            | Ieee80211CipherSuite::Wep40
            | Ieee80211CipherSuite::Wep104
    )
}

impl From<&[Nl80211Attr]> for Nl80211ConnectParsed {
    fn from(attrs: &[Nl80211Attr]) -> Self {
        let mut ret = Self::default();
        for attr in attrs {
            match attr {
                Nl80211Attr::IfIndex(v) => ret.if_index = Some(*v),
                Nl80211Attr::Ssid(v) => ret.ssid = Some(v.clone()),
                Nl80211Attr::Mac(v) => ret.mac = Some(*v),
                Nl80211Attr::PrevBssid(v) => ret.prev_bssid = Some(*v),
                Nl80211Attr::WiphyFreq(v) => ret.frequency = Some(*v),
                Nl80211Attr::AuthType(v) => ret.auth_type = Some(*v),
                Nl80211Attr::WpaVersions(v) => ret.wpa_versions = Some(*v),
                Nl80211Attr::CipherSuitesPairwise(v) => {
                    ret.ciphers_pairwise = Some(v.clone())
                }
                Nl80211Attr::CipherSuiteGroup(v) => ret.cipher_group = Some(*v),
                Nl80211Attr::AkmSuites(v) => ret.akm_suites = Some(v.clone()),
                Nl80211Attr::Privacy => ret.privacy = Some(true),
                Nl80211Attr::UseMfp(v) => ret.use_mfp = Some(*v),
                Nl80211Attr::ControlPort => ret.control_port = Some(true),
                Nl80211Attr::ControlPortEthertype(v) => {
                    ret.control_port_ethertype = Some(*v)
                }
                Nl80211Attr::ControlPortOverNl80211 => {
                    ret.control_port_over_nl80211 = Some(true)
                }
                Nl80211Attr::ControlPortNoEncrypt => {
                    ret.control_port_no_encrypt = Some(true)
                }
                Nl80211Attr::SocketOwner => ret.socket_owner = Some(true),
                Nl80211Attr::ExternalAuthSupport => {
                    ret.external_auth_support = Some(true)
                }
                Nl80211Attr::Ie(v) => ret.ie = Some(v.clone()),
                Nl80211Attr::AuthData(v) => ret.auth_data = Some(v.clone()),
                _ => {
                    log::debug!(
                        "Ignoring unsupported connect attribute {attr:?}"
                    );
                }
            }
        }
        ret
    }
}

impl From<Vec<Nl80211Attr>> for Nl80211ConnectParsed {
    fn from(attrs: Vec<Nl80211Attr>) -> Self {
        Self::from(attrs.as_slice())
    }
}

impl From<&Nl80211Message> for Nl80211ConnectParsed {
    fn from(msg: &Nl80211Message) -> Self {
        Self::from(msg.attributes.as_slice())
    }
}

impl From<Nl80211Message> for Nl80211ConnectParsed {
    fn from(msg: Nl80211Message) -> Self {
        Self::from(msg.attributes.as_slice())
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::EthernetProtocol;

    use super::*;

    const BSSID: [u8; ETH_ALEN] = [0x02, 0x00, 0x00, 0x00, 0x01, 0x00];

    fn wpa3_config() -> Nl80211ConnectParsed {
        Nl80211ConnectParsed {
            if_index: Some(7),
            ssid: Some(Nl80211Ssid::from("Test-WIFI")),
            mac: Some(BSSID),
            frequency: Some(5180),
            auth_type: Some(Nl80211AuthType::Sae),
            wpa_versions: Some(Nl80211WpaVersions::Wpa3),
            ciphers_pairwise: Some(vec![Ieee80211CipherSuite::Ccmp128]),
            cipher_group: Some(Ieee80211CipherSuite::Ccmp128),
            akm_suites: Some(vec![Ieee80211AkmSuite::Sae]),
            privacy: Some(true),
            ..Default::default()
        }
    }

    #[test]
    fn build_connect_round_trips_through_parsed() {
        let config = wpa3_config();
        let msg = config.build(Nl80211Command::Connect).unwrap();
        assert_eq!(msg.cmd, Nl80211Command::Connect);
        assert!(
            msg.attributes
                .contains(&Nl80211Attr::UseMfp(Nl80211UseMfp::Required))
        );
        let parsed = Nl80211ConnectParsed::from(&msg);
        assert_eq!(
            parsed,
            Nl80211ConnectParsed {
                use_mfp: Some(Nl80211UseMfp::Required),
                ..config
            }
        );
        assert_eq!(parsed.build(Nl80211Command::Connect).unwrap(), msg);
    }

    #[test]
    fn wpa3_requires_mfp() {
        let mut config = wpa3_config();
        config.use_mfp = Some(Nl80211UseMfp::No);
        let err = config.build(Nl80211Command::Connect).unwrap_err();
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);
    }

    #[test]
    fn wpa3_rejects_tkip() {
        let mut config = wpa3_config();
        config.ciphers_pairwise = Some(vec![Ieee80211CipherSuite::Tkip]);
        let err = config.build(Nl80211Command::Connect).unwrap_err();
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);
    }

    #[test]
    fn control_port_over_nl80211_requires_socket_owner() {
        let mut config = Nl80211ConnectParsed {
            if_index: Some(7),
            ssid: Some(Nl80211Ssid::from("Test-WIFI")),
            control_port: Some(true),
            control_port_ethertype: Some(EthernetProtocol::Pae),
            control_port_over_nl80211: Some(true),
            ..Default::default()
        };
        let msg = config.build(Nl80211Command::Connect).unwrap();
        assert!(msg.attributes.contains(&Nl80211Attr::SocketOwner));

        config.socket_owner = Some(false);
        let err = config.build(Nl80211Command::Connect).unwrap_err();
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);
    }

    #[test]
    fn control_port_no_encrypt_requires_ethertype() {
        let config = Nl80211ConnectParsed {
            if_index: Some(7),
            ssid: Some(Nl80211Ssid::from("Test-WIFI")),
            control_port_no_encrypt: Some(true),
            ..Default::default()
        };
        let err = config.build(Nl80211Command::Connect).unwrap_err();
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);
    }

    #[test]
    fn authenticate_requires_auth_data_for_sae() {
        let mut config = Nl80211ConnectParsed {
            if_index: Some(7),
            ssid: Some(Nl80211Ssid::from("Test-WIFI")),
            mac: Some(BSSID),
            frequency: Some(5180),
            auth_type: Some(Nl80211AuthType::Sae),
            ..Default::default()
        };
        let err = config.build(Nl80211Command::Authenticate).unwrap_err();
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);

        config.auth_data = Some(vec![0x11; 102]);
        let msg = config.build(Nl80211Command::Authenticate).unwrap();
        assert!(
            msg.attributes
                .contains(&Nl80211Attr::AuthData(vec![0x11; 102]))
        );
    }

    #[test]
    fn authenticate_rejects_connect_only_fields() {
        let mut config = wpa3_config();
        config.auth_data = Some(vec![0x11; 102]);
        let err = config.build(Nl80211Command::Authenticate).unwrap_err();
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);

        let mut config = Nl80211ConnectParsed {
            if_index: Some(7),
            ssid: Some(Nl80211Ssid::from("Test-WIFI")),
            mac: Some(BSSID),
            frequency: Some(5180),
            auth_type: Some(Nl80211AuthType::OpenSystem),
            socket_owner: Some(true),
            ..Default::default()
        };
        let err = config.build(Nl80211Command::Authenticate).unwrap_err();
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);

        config.socket_owner = None;
        config.external_auth_support = Some(true);
        let err = config.build(Nl80211Command::Authenticate).unwrap_err();
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);
    }

    #[test]
    fn associate_rejects_auth_only_fields() {
        let config = Nl80211ConnectParsed {
            if_index: Some(7),
            ssid: Some(Nl80211Ssid::from("Test-WIFI")),
            mac: Some(BSSID),
            frequency: Some(2412),
            auth_type: Some(Nl80211AuthType::OpenSystem),
            ..Default::default()
        };
        let err = config.build(Nl80211Command::Associate).unwrap_err();
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);

        let config = Nl80211ConnectParsed {
            if_index: Some(7),
            ssid: Some(Nl80211Ssid::from("Test-WIFI")),
            mac: Some(BSSID),
            frequency: Some(2412),
            external_auth_support: Some(true),
            ..Default::default()
        };
        let err = config.build(Nl80211Command::Associate).unwrap_err();
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);
    }

    #[test]
    fn authenticate_rejects_auth_data_for_open_system() {
        let config = Nl80211ConnectParsed {
            if_index: Some(7),
            ssid: Some(Nl80211Ssid::from("Test-WIFI")),
            mac: Some(BSSID),
            frequency: Some(2412),
            auth_type: Some(Nl80211AuthType::OpenSystem),
            auth_data: Some(vec![0x11; 16]),
            ..Default::default()
        };
        let err = config.build(Nl80211Command::Authenticate).unwrap_err();
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);
    }

    #[test]
    fn associate_rejects_optional_mfp_and_multiple_ciphers() {
        let mut config = Nl80211ConnectParsed {
            if_index: Some(7),
            ssid: Some(Nl80211Ssid::from("Test-WIFI")),
            mac: Some(BSSID),
            frequency: Some(2412),
            use_mfp: Some(Nl80211UseMfp::Optional),
            ..Default::default()
        };
        let err = config.build(Nl80211Command::Associate).unwrap_err();
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);

        config.use_mfp = None;
        config.ciphers_pairwise = Some(vec![
            Ieee80211CipherSuite::Ccmp128,
            Ieee80211CipherSuite::Gcmp128,
        ]);
        let err = config.build(Nl80211Command::Associate).unwrap_err();
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);
    }

    #[test]
    fn rejects_missing_required_fields() {
        let err = Nl80211ConnectParsed::default()
            .build(Nl80211Command::Connect)
            .unwrap_err();
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);

        let config = Nl80211ConnectParsed {
            if_index: Some(7),
            ..Default::default()
        };
        let err = config.build(Nl80211Command::Connect).unwrap_err();
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);
    }

    #[test]
    fn rejects_ssid_over_32_bytes() {
        let config = Nl80211ConnectParsed {
            if_index: Some(7),
            ssid: Some(Nl80211Ssid::from(vec![b'a'; 33])),
            ..Default::default()
        };
        let err = config.build(Nl80211Command::Connect).unwrap_err();
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);
    }

    #[test]
    fn rejects_unsupported_command() {
        let config = wpa3_config();
        let err = config.build(Nl80211Command::GetScan).unwrap_err();
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);
    }

    #[test]
    fn oversized_attribute_is_reported_as_invalid_input() {
        let config = Nl80211ConnectParsed {
            if_index: Some(7),
            ssid: Some(Nl80211Ssid::from("Test-WIFI")),
            ie: Some(vec![0u8; u16::MAX as usize]),
            ..Default::default()
        };
        let err = config.build(Nl80211Command::Connect).unwrap_err();
        assert_eq!(err.kind(), crate::ErrorKind::InvalidInput);
    }
}
