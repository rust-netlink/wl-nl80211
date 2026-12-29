// SPDX-License-Identifier: MIT

use crate::parsed::validate_ifname;
use crate::{
    Nl80211Attr, Nl80211AttrsBuilder, Nl80211Command, Nl80211Error,
    Nl80211Handle, Nl80211Iftype, Nl80211InterfaceDeleteRequest,
    Nl80211InterfaceGetRequest, Nl80211InterfaceNewRequest,
    Nl80211InterfaceParsed, Nl80211InterfaceSetRequest,
    Nl80211InterfaceVendorRequest, Nl80211WiphySetRequest,
};

/// A handle for interface management commands (`iw dev`).
#[derive(Debug, Clone)]
pub struct Nl80211InterfaceHandle(Nl80211Handle);

/// Builder for `NL80211_CMD_SET_INTERFACE` attributes.
#[derive(Debug)]
pub struct Nl80211Interface;

impl Nl80211Interface {
    /// Change properties of the interface
    pub fn new(if_index: u32) -> Nl80211AttrsBuilder<Self> {
        Nl80211AttrsBuilder::<Self>::new().if_index(if_index)
    }
}

impl Nl80211AttrsBuilder<Nl80211Interface> {
    /// Change the interface type
    /// (equivalent to `iw dev type <type>`)
    pub fn interface_type(self, r#type: Nl80211Iftype) -> Self {
        self.replace(Nl80211Attr::Iftype(r#type))
    }
}

/// Builder for attributes used in [`Nl80211InterfaceHandle::add`]
#[derive(Debug)]
pub struct Nl80211NewInterface;

impl Nl80211NewInterface {
    /// Construct a builder with the required attrs for
    /// [`Nl80211InterfaceHandle::add`]
    pub fn new(
        wiphy_id: u32,
        if_type: Nl80211Iftype,
        if_name: String,
    ) -> Nl80211AttrsBuilder<Self> {
        Nl80211AttrsBuilder::<Self>::new()
            .replace(Nl80211Attr::Wiphy(wiphy_id))
            .replace(Nl80211Attr::Iftype(if_type))
            .replace(Nl80211Attr::IfName(if_name))
    }
}

/// Builder for attributes used in [`Nl80211InterfaceHandle::vendor`]
#[derive(Debug)]
pub struct Nl80211Vendor;

impl Nl80211Vendor {
    /// Construct a builder with the required attrs for
    /// [`Nl80211InterfaceHandle::vendor`].
    ///
    /// To target a particular interface, add [`Nl80211Attr::IfIndex`] (see also
    /// [`Nl80211AttrsBuilder::if_index`]).
    pub fn new(
        vendor_id: u32,
        vendor_subcmd: u32,
        data: Vec<u8>,
    ) -> Nl80211AttrsBuilder<Self> {
        Nl80211AttrsBuilder::<Self>::new()
            .replace(Nl80211Attr::VendorId(vendor_id))
            .replace(Nl80211Attr::VendorSubcmd(vendor_subcmd))
            .replace(Nl80211Attr::VendorData(data))
    }
}

impl Nl80211InterfaceHandle {
    /// Create an interface handle sharing the underlying connection.
    pub fn new(handle: Nl80211Handle) -> Self {
        Nl80211InterfaceHandle(handle)
    }

    /// Retrieve the wireless interfaces
    /// (equivalent to `iw dev`)
    pub fn get(
        &self,
        attributes: Vec<Nl80211Attr>,
    ) -> Nl80211InterfaceGetRequest {
        Nl80211InterfaceGetRequest::new(self.0.clone(), attributes)
    }

    /// Retrieve all wireless interfaces as parsed configurations.
    ///
    /// Retry the dump on [`Nl80211Error::IncompleteDump`]. No partial
    /// results are returned.
    pub async fn dump_parsed(
        &self,
    ) -> Result<Vec<Nl80211InterfaceParsed>, Nl80211Error> {
        self.get(Vec::new()).execute_parsed().await
    }

    /// Retrieve one interface by index without dumping all interfaces.
    ///
    /// Kernel errors are propagated. A successful request with no interface
    /// reply returns [`Nl80211Error::NotFound`].
    pub async fn get_parsed(
        &self,
        if_index: u32,
    ) -> Result<Nl80211InterfaceParsed, Nl80211Error> {
        self.get(vec![Nl80211Attr::IfIndex(if_index)])
            .execute_parsed()
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| {
                Nl80211Error::NotFound(format!(
                    "wireless interface index {if_index} not found"
                ))
            })
    }

    /// Set wireless interfaces attributes
    pub fn set(
        &self,
        attributes: Vec<Nl80211Attr>,
    ) -> Nl80211InterfaceSetRequest {
        Nl80211InterfaceSetRequest::new(self.0.clone(), attributes)
    }

    /// Retrieve one interface by name.
    ///
    /// The kernel only addresses `NL80211_CMD_GET_INTERFACE` by interface
    /// index or wdev id, so this dumps the interfaces and matches
    /// `NL80211_ATTR_IFNAME`.
    ///
    /// Returns [`Nl80211Error::IncompleteDump`] if the dump is interrupted or
    /// messages are lost; retry the lookup.
    pub async fn get_by_name(
        &self,
        if_name: &str,
    ) -> Result<Nl80211InterfaceParsed, Nl80211Error> {
        validate_ifname("if_name", if_name)?;
        self.dump_parsed()
            .await?
            .into_iter()
            .find(|iface| iface.if_name.as_deref() == Some(if_name))
            .ok_or_else(|| {
                Nl80211Error::NotFound(format!(
                    "wireless interface `{if_name}` not found"
                ))
            })
    }

    /// Apply the interface configuration.
    ///
    /// `NL80211_CMD_SET_INTERFACE` applies the interface type and 4-address
    /// mode. When a transmit power setting or level is present, a following
    /// `NL80211_CMD_SET_WIPHY` applies it. The MAC address is only used by
    /// `NL80211_CMD_NEW_INTERFACE` and is not changed on an existing
    /// interface.
    pub async fn set_parsed(
        &self,
        parsed: Nl80211InterfaceParsed,
    ) -> Result<(), Nl80211Error> {
        let mut set_iface_config = parsed.clone();
        set_iface_config.mac = None;
        set_iface_config.wiphy = None;
        set_iface_config.tx_power_setting = None;
        set_iface_config.tx_power_level = None;
        let set_iface = set_iface_config.build(Nl80211Command::SetInterface)?;
        let set_wiphy = if parsed.tx_power_setting.is_some()
            || parsed.tx_power_level.is_some()
        {
            Some(parsed.build(Nl80211Command::SetWiphy)?)
        } else {
            None
        };

        Nl80211InterfaceSetRequest::new(self.0.clone(), set_iface.attributes)
            .execute()
            .await?;

        if let Some(msg) = set_wiphy {
            Nl80211WiphySetRequest::new(self.0.clone(), msg.attributes)
                .execute()
                .await?;
        }
        Ok(())
    }

    /// Add a new wireless interface.
    ///
    /// To construct `attributes` via a builder, see [`Nl80211NewInterface`].
    ///
    /// Per [nl80211.h](https://github.com/torvalds/linux/blob/v6.17/include/uapi/linux/nl80211.h#L374),
    /// the required attributes are:.
    ///
    /// - [`Nl80211Attr::Wiphy`]
    /// - [`Nl80211Attr::Iftype`]
    /// - [`Nl80211Attr::IfName`]
    pub fn add(
        &self,
        attributes: Vec<Nl80211Attr>,
    ) -> Nl80211InterfaceNewRequest {
        Nl80211InterfaceNewRequest::new(self.0.clone(), attributes)
    }

    /// Delete a wireless interface.
    ///
    /// To construct `attributes` via a builder, see [`Nl80211Interface`].
    ///
    /// Per [nl80211.h](https://github.com/torvalds/linux/blob/v6.17/include/uapi/linux/nl80211.h#L380),
    /// the required attributes are:
    ///
    /// - [`Nl80211Attr::IfIndex`] (see also [`Nl80211AttrsBuilder::if_index`])
    pub fn delete(
        &self,
        attributes: Vec<Nl80211Attr>,
    ) -> Nl80211InterfaceDeleteRequest {
        Nl80211InterfaceDeleteRequest::new(self.0.clone(), attributes)
    }

    /// Send a vendor-specific command.
    ///
    /// To construct `attributes` via a builder, see [`Nl80211Vendor`].
    ///
    /// Per [nl802.11h](https://github.com/torvalds/linux/blob/v6.17/include/uapi/linux/nl80211.h#L1020),
    /// the required attributes are:
    ///
    /// - [`Nl80211Attr::VendorId`]
    /// - [`Nl80211Attr::VendorSubcmd`]
    /// - [`Nl80211Attr::VendorData`]
    ///
    /// To target a particular interface, add [`Nl80211Attr::IfIndex`] (see also
    /// [`Nl80211AttrsBuilder::if_index`]).
    pub fn vendor(
        &self,
        attributes: Vec<Nl80211Attr>,
    ) -> Nl80211InterfaceVendorRequest {
        Nl80211InterfaceVendorRequest::new(self.0.clone(), attributes)
    }
}
