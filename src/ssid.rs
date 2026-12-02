// SPDX-License-Identifier: MIT

/// IEEE 802.11 SSID octets.
///
/// SSIDs are arbitrary binary strings. [`as_str`](Self::as_str) provides a
/// UTF-8 view when one exists.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Nl80211Ssid(Vec<u8>);

impl Nl80211Ssid {
    pub fn new(value: impl AsRef<[u8]>) -> Self {
        Self(value.as_ref().to_vec())
    }

    pub fn as_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.0).ok()
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for Nl80211Ssid {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl From<Vec<u8>> for Nl80211Ssid {
    fn from(value: Vec<u8>) -> Self {
        Self(value)
    }
}

impl From<&[u8]> for Nl80211Ssid {
    fn from(value: &[u8]) -> Self {
        Self(value.to_vec())
    }
}

impl From<String> for Nl80211Ssid {
    fn from(value: String) -> Self {
        Self(value.into_bytes())
    }
}

impl From<&str> for Nl80211Ssid {
    fn from(value: &str) -> Self {
        Self(value.as_bytes().to_vec())
    }
}

impl From<Nl80211Ssid> for Vec<u8> {
    fn from(value: Nl80211Ssid) -> Self {
        value.0
    }
}
