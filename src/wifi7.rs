// SPDX-License-Identifier: MIT

// WIFI 7(802.11be) specific data types

use netlink_packet_core::{
    DecodeError, Emitable, EncodeError, append_bytes, append_u8,
};

const EHT_MAC_CAP_INFO_LEN: usize = 2;

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Ieee80211EhtMacCapInfo(pub [u8; EHT_MAC_CAP_INFO_LEN]);

// TODO: Failed to get WIFI7(802.11be) SPEC PDF, hence no parsing functions
impl Ieee80211EhtMacCapInfo {
    pub const LENGTH: usize = EHT_MAC_CAP_INFO_LEN;

    pub fn new(value: &[u8]) -> Self {
        let mut data = [0u8; Self::LENGTH];
        if value.len() > Self::LENGTH {
            data.copy_from_slice(&value[..Self::LENGTH]);
        } else {
            data[..value.len()].copy_from_slice(value)
        }
        Self(data)
    }
}

impl Emitable for Ieee80211EhtMacCapInfo {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        append_bytes(out, &self.0);
        Ok(())
    }
}

const EHT_PHY_CAP_INFO_LEN: usize = 9;

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Ieee80211EhtPhyCapInfo(pub [u8; EHT_PHY_CAP_INFO_LEN]);

impl Ieee80211EhtPhyCapInfo {
    pub const LENGTH: usize = EHT_PHY_CAP_INFO_LEN;

    pub fn new(value: &[u8]) -> Self {
        let mut data = [0u8; Self::LENGTH];
        if value.len() > Self::LENGTH {
            data.copy_from_slice(&value[..Self::LENGTH]);
        } else {
            data[..value.len()].copy_from_slice(value)
        }
        Self(data)
    }
}

impl Emitable for Ieee80211EhtPhyCapInfo {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        append_bytes(out, &self.0);
        Ok(())
    }
}

/// MCS/NSS support for 20 MHz-only STA.
// Kernel data type: `struct ieee80211_eht_mcs_nss_supp_20mhz_only`
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Ieee80211EhtMcsNssSuppOnly20Mhz {
    /// MCS 0 - 7
    pub rx_tx_mcs7_max_nss: u8,
    /// MCS 8 - 9
    pub rx_tx_mcs9_max_nss: u8,
    /// MCS 10 - 11
    pub rx_tx_mcs11_max_nss: u8,
    /// MCS 12 - 13
    pub rx_tx_mcs13_max_nss: u8,
}

impl Ieee80211EhtMcsNssSuppOnly20Mhz {
    pub const LENGTH: usize = 4;

    pub fn parse(buf: &[u8]) -> Self {
        Self {
            rx_tx_mcs7_max_nss: *buf.first().unwrap_or(&0),
            rx_tx_mcs9_max_nss: *buf.get(1).unwrap_or(&0),
            rx_tx_mcs11_max_nss: *buf.get(2).unwrap_or(&0),
            rx_tx_mcs13_max_nss: *buf.get(3).unwrap_or(&0),
        }
    }
}

impl Emitable for Ieee80211EhtMcsNssSuppOnly20Mhz {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        append_u8(out, self.rx_tx_mcs7_max_nss);
        append_u8(out, self.rx_tx_mcs9_max_nss);
        append_u8(out, self.rx_tx_mcs11_max_nss);
        append_u8(out, self.rx_tx_mcs13_max_nss);
        Ok(())
    }
}

// Kernel data type: `struct ieee80211_eht_mcs_nss_supp_bw`
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Ieee80211EhtMcsNssSuppBw {
    /// MCS 8 - 9
    pub rx_tx_mcs9_max_nss: u8,
    /// MCS 10 - 11
    pub rx_tx_mcs11_max_nss: u8,
    /// MCS 12 - 13
    pub rx_tx_mcs13_max_nss: u8,
}

impl Ieee80211EhtMcsNssSuppBw {
    pub const LENGTH: usize = 3;

    pub fn parse(buf: &[u8]) -> Self {
        Self {
            rx_tx_mcs9_max_nss: *buf.first().unwrap_or(&0),
            rx_tx_mcs11_max_nss: *buf.get(1).unwrap_or(&0),
            rx_tx_mcs13_max_nss: *buf.get(2).unwrap_or(&0),
        }
    }
}

impl Emitable for Ieee80211EhtMcsNssSuppBw {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        append_u8(out, self.rx_tx_mcs9_max_nss);
        append_u8(out, self.rx_tx_mcs11_max_nss);
        append_u8(out, self.rx_tx_mcs13_max_nss);
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Ieee80211EhtMcsNssSuppMoreThan20Mhz {
    pub mhz_80: Ieee80211EhtMcsNssSuppBw,
    pub mhz_160: Ieee80211EhtMcsNssSuppBw,
    pub mhz_320: Ieee80211EhtMcsNssSuppBw,
}

impl Ieee80211EhtMcsNssSuppMoreThan20Mhz {
    pub const LENGTH: usize = Ieee80211EhtMcsNssSuppBw::LENGTH * 3;

    pub fn parse(buf: &[u8]) -> Self {
        Self {
            mhz_80: Ieee80211EhtMcsNssSuppBw::parse(buf),
            mhz_160: Ieee80211EhtMcsNssSuppBw::parse(
                &buf[Ieee80211EhtMcsNssSuppBw::LENGTH..],
            ),
            mhz_320: Ieee80211EhtMcsNssSuppBw::parse(
                &buf[Ieee80211EhtMcsNssSuppBw::LENGTH * 2..],
            ),
        }
    }
}

impl Emitable for Ieee80211EhtMcsNssSuppMoreThan20Mhz {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        self.mhz_80.emit(out)?;
        self.mhz_160.emit(out)?;
        self.mhz_320.emit(out)?;
        Ok(())
    }
}

// Kernel data type: `struct ieee80211_eht_mcs_nss_supp`
///  EHT max supported NSS per MCS
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Ieee80211EhtMcsNssSupp {
    Only20Mhz(Ieee80211EhtMcsNssSuppOnly20Mhz),
    MoreThan20Mhz(Ieee80211EhtMcsNssSuppMoreThan20Mhz),
    /// This other might be removed once 802.11be standard published
    Other(Vec<u8>),
}

impl Emitable for Ieee80211EhtMcsNssSupp {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        match self {
            Self::Only20Mhz(v) => v.emit(out),
            Self::MoreThan20Mhz(v) => v.emit(out),
            Self::Other(v) => {
                append_bytes(out, v);
                Ok(())
            }
        }
    }
}

impl Ieee80211EhtMcsNssSupp {
    pub fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        match buf.len() {
            Ieee80211EhtMcsNssSuppOnly20Mhz::LENGTH => {
                Ok(Self::Only20Mhz(Ieee80211EhtMcsNssSuppOnly20Mhz::parse(buf)))
            }
            Ieee80211EhtMcsNssSuppMoreThan20Mhz::LENGTH => {
                Ok(Self::MoreThan20Mhz(
                    Ieee80211EhtMcsNssSuppMoreThan20Mhz::parse(buf),
                ))
            }
            // The kernel's ieee80211_eht_mcs_nss_size() also emits one,
            // two, or four bandwidth records (3, 6, or 12 octets).
            3 | 6 | 12 => Ok(Self::Other(buf.to_vec())),
            _ => Err(format!(
                "Invalid NL80211_BAND_IFTYPE_ATTR_EHT_CAP_MCS_SET data, \
                 expecting 3, 4, 6, 9, or 12 bytes, but got {}",
                buf.len()
            )
            .into()),
        }
    }
}

const IEEE80211_EHT_PPE_THRES_MAX_LEN: usize = 32;

/// PPE thresholds
// TODO: write passing function
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Ieee80211EhtPpeThres(pub [u8; IEEE80211_EHT_PPE_THRES_MAX_LEN]);

impl Ieee80211EhtPpeThres {
    pub const LENGTH: usize = IEEE80211_EHT_PPE_THRES_MAX_LEN;

    pub fn new(value: &[u8]) -> Self {
        let mut data = [0u8; Self::LENGTH];
        if value.len() > Self::LENGTH {
            data.copy_from_slice(&value[..Self::LENGTH]);
        } else {
            data[..value.len()].copy_from_slice(value)
        }
        Self(data)
    }
}

impl Emitable for Ieee80211EhtPpeThres {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        append_bytes(out, &self.0);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::Ieee80211EhtMcsNssSupp;

    #[test]
    fn parses_all_kernel_eht_mcs_set_sizes() {
        for size in [3, 4, 6, 9, 12] {
            assert!(
                Ieee80211EhtMcsNssSupp::parse(&vec![0xff; size]).is_ok(),
                "size {size} must be accepted"
            );
        }
        assert!(Ieee80211EhtMcsNssSupp::parse(&[0; 5]).is_err());
    }
}
