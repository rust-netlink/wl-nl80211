// SPDX-License-Identifier: MIT

mod bss;
mod connect;
mod iface;
mod key;
mod scan;
mod wiphy;

pub use self::{
    bss::Nl80211BssParsed, connect::Nl80211ConnectParsed,
    iface::Nl80211InterfaceParsed, key::Nl80211KeyParsed,
    scan::Nl80211ScanParsed, wiphy::Nl80211WiphyParsed,
};

use netlink_packet_core::Nla;

use crate::{
    Nl80211Attr, Nl80211Command, Nl80211Error, Nl80211Message, Nl80211Ssid,
};

/// Maximum length of an interface name, `IFNAMSIZ` from
/// `include/uapi/linux/if.h` includes the trailing NUL byte.
pub(crate) const IFNAMSIZ: usize = 16;

/// Maximum length of an IEEE 802.11 SSID in octets.
pub(crate) const MAX_SSID_LEN: usize = 32;

pub(crate) fn validate_ifname(
    field: &str,
    value: &str,
) -> Result<(), Nl80211Error> {
    if value.len() >= IFNAMSIZ {
        return Err(Nl80211Error::invalid_input(format!(
            "`{field}` can not be longer than {} bytes, but `{value}` holds \
             {} bytes",
            IFNAMSIZ - 1,
            value.len()
        )));
    }
    if value.contains('\0') {
        return Err(Nl80211Error::invalid_input(format!(
            "`{field}` can not hold a NUL byte, the kernel would use the name \
             in front of it"
        )));
    }
    Ok(())
}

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

pub(crate) fn check_attributes(
    attributes: &[Nl80211Attr],
) -> Result<(), Nl80211Error> {
    for attr in attributes {
        let mut buf = Vec::new();
        attr.emit(&mut buf).map_err(|e| {
            Nl80211Error::invalid_input(format!(
                "Netlink attribute kind {} can not be encoded: {e}",
                attr.kind_bare()
            ))
        })?;
    }
    Ok(())
}

pub(crate) fn build_message(
    cmd: Nl80211Command,
    attributes: Vec<Nl80211Attr>,
) -> Result<Nl80211Message, Nl80211Error> {
    check_attributes(&attributes)?;
    Ok(Nl80211Message::new(cmd, attributes))
}

pub(crate) fn reject_fields(
    command: &str,
    fields: &[(&str, bool)],
) -> Result<(), Nl80211Error> {
    for (field, present) in fields {
        if *present {
            return Err(Nl80211Error::invalid_input(format!(
                "`{field}` is not valid for `{command}`"
            )));
        }
    }
    Ok(())
}
