// SPDX-License-Identifier: MIT

mod connect;

pub use self::connect::Nl80211ConnectParsed;

use netlink_packet_core::Nla;

use crate::{
    Nl80211Attr, Nl80211Command, Nl80211Error, Nl80211Message, Nl80211Ssid,
};

/// Maximum length of an IEEE 802.11 SSID in octets.
pub(crate) const MAX_SSID_LEN: usize = 32;

pub(crate) fn validate_ssid(
    field: &str,
    ssid: &Nl80211Ssid,
) -> Result<(), Nl80211Error> {
    let len = ssid.as_bytes().len();
    if len > MAX_SSID_LEN {
        return Err(Nl80211Error::invalid_input(format!(
            "`{field}` can not be longer than {MAX_SSID_LEN} bytes, but holds \
             {len} bytes"
        )));
    }
    Ok(())
}

pub(crate) fn build_message(
    cmd: Nl80211Command,
    attributes: Vec<Nl80211Attr>,
) -> Result<Nl80211Message, Nl80211Error> {
    for attr in &attributes {
        let mut buf = Vec::new();
        attr.emit(&mut buf).map_err(|e| {
            Nl80211Error::invalid_input(format!(
                "Netlink attribute kind {} can not be encoded: {e}",
                attr.kind_bare()
            ))
        })?;
    }
    Ok(Nl80211Message::new(cmd, attributes))
}
