// SPDX-License-Identifier: MIT

macro_rules! try_nl80211 {
    ($msg:expr, $request:expr) => {{
        use netlink_packet_core::{NetlinkMessage, NetlinkPayload};
        use $crate::Nl80211Error;

        match $msg {
            Ok(msg) => {
                let (header, payload) = msg.into_parts();
                match payload {
                    NetlinkPayload::InnerMessage(msg) => msg,
                    NetlinkPayload::Error(err) => {
                        return Err(Nl80211Error::from_netlink_error(
                            err,
                            Some($request),
                        ));
                    }
                    _ => {
                        return Err(Nl80211Error::unexpected_message(
                            NetlinkMessage::new(header, payload),
                        ));
                    }
                }
            }
            Err(e) => {
                return Err(Nl80211Error::from(e));
            }
        }
    }};
}
