// SPDX-License-Identifier: MIT

use netlink_packet_core::{NLM_F_ACK, NLM_F_REQUEST};

use crate::{
    Ieee80211CapabilityInfo, Ieee80211ElementHeCap, Ieee80211ElementHtCap,
    Nl80211Attr, Nl80211AttrsBuilder, Nl80211Command, Nl80211Error,
    Nl80211Handle, Nl80211Message, Nl80211StaFlagUpdate, nl80211_execute_ack,
};

macro_rules! station_builder {
    ($name:ident, $req:ident, $cmd:expr, $doc:literal, $req_doc:literal) => {
        #[doc = $doc]
        #[derive(Debug)]
        pub struct $name;

        impl $name {
            /// Start building the request for `if_index` and station `mac`.
            pub fn new(
                if_index: u32,
                mac: [u8; 6],
            ) -> Nl80211AttrsBuilder<Self> {
                Nl80211AttrsBuilder::<Self>::new()
                    .if_index(if_index)
                    .replace(Nl80211Attr::Mac(mac))
            }
        }

        #[doc = $req_doc]
        #[derive(Debug, Clone)]
        pub struct $req {
            handle: Nl80211Handle,
            attributes: Vec<Nl80211Attr>,
        }

        impl $req {
            pub(crate) fn new(
                handle: Nl80211Handle,
                attributes: Vec<Nl80211Attr>,
            ) -> Self {
                Self { handle, attributes }
            }

            /// Send the station request.
            pub async fn execute(self) -> Result<(), Nl80211Error> {
                let Self { handle, attributes } = self;
                nl80211_execute_ack(
                    &handle,
                    Nl80211Message::new($cmd, attributes),
                    NLM_F_REQUEST | NLM_F_ACK,
                )
                .await
            }
        }
    };
}

macro_rules! station_params_builder {
    ($name:ident) => {
        impl Nl80211AttrsBuilder<$name> {
            /// Association ID (`NL80211_ATTR_STA_AID`).
            pub fn aid(self, aid: u16) -> Self {
                self.replace(Nl80211Attr::StaAid(aid))
            }

            /// Listen interval (`NL80211_ATTR_STA_LISTEN_INTERVAL`).
            pub fn listen_interval(self, interval: u16) -> Self {
                self.replace(Nl80211Attr::StaListenInterval(interval))
            }

            /// Supported rates (`NL80211_ATTR_STA_SUPPORTED_RATES`).
            pub fn supported_rates(self, rates: Vec<u8>) -> Self {
                self.replace(Nl80211Attr::StaSupportedRates(rates))
            }

            /// Station capabilities (`NL80211_ATTR_STA_CAPABILITY`).
            pub fn capability(self, capability: u16) -> Self {
                self.replace(Nl80211Attr::StaCapability(
                    Ieee80211CapabilityInfo::from_bits_retain(capability),
                ))
            }

            /// Station flags mask/set (`NL80211_ATTR_STA_FLAGS2`).
            pub fn flags2(self, update: Nl80211StaFlagUpdate) -> Self {
                self.replace(Nl80211Attr::StaFlags2(update))
            }

            /// Extended capabilities (`NL80211_ATTR_STA_EXT_CAPABILITY`).
            pub fn ext_capability(self, capabilities: Vec<u8>) -> Self {
                self.replace(Nl80211Attr::StaExtCapability(capabilities))
            }

            /// Supported channels (`NL80211_ATTR_STA_SUPPORTED_CHANNELS`).
            pub fn supported_channels(self, channels: Vec<u8>) -> Self {
                self.replace(Nl80211Attr::StaSupportedChannels(channels))
            }

            /// Supported operating classes
            /// (`NL80211_ATTR_STA_SUPPORTED_OPER_CLASSES`).
            pub fn supported_oper_classes(self, classes: Vec<u8>) -> Self {
                self.replace(Nl80211Attr::StaSupportedOperClasses(classes))
            }

            /// HT Capabilities element body (`NL80211_ATTR_HT_CAPABILITY`).
            pub fn ht_capability(
                self,
                capabilities: Ieee80211ElementHtCap,
            ) -> Self {
                self.replace(Nl80211Attr::HtCapability(capabilities))
            }

            /// HE Capabilities element body without the Element ID Extension
            /// octet (`NL80211_ATTR_HE_CAPABILITY`).
            pub fn he_capability(
                self,
                capabilities: Ieee80211ElementHeCap,
            ) -> Self {
                self.replace(Nl80211Attr::HeCapability(capabilities))
            }
        }
    };
}

station_builder!(
    Nl80211StationAdd,
    Nl80211StationAddRequest,
    Nl80211Command::NewStation,
    "Builder for `NL80211_CMD_NEW_STATION`.",
    "Sends an `NL80211_CMD_NEW_STATION` request."
);
station_builder!(
    Nl80211StationSet,
    Nl80211StationSetRequest,
    Nl80211Command::SetStation,
    "Builder for `NL80211_CMD_SET_STATION`.",
    "Sends an `NL80211_CMD_SET_STATION` request."
);
station_builder!(
    Nl80211StationDel,
    Nl80211StationDelRequest,
    Nl80211Command::DelStation,
    "Builder for `NL80211_CMD_DEL_STATION`.",
    "Sends an `NL80211_CMD_DEL_STATION` request."
);

station_params_builder!(Nl80211StationAdd);
station_params_builder!(Nl80211StationSet);
