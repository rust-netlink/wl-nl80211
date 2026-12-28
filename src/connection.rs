// SPDX-License-Identifier: MIT

use genetlink::{GenlMulticastGroup, RawGenlMessage};
use netlink_proto::{Connection, NetlinkUnsolicitedStream};
use netlink_sys::AsyncSocket;

use crate::{Nl80211Error, Nl80211Handle};

const NL80211_FAMILY_NAME: &str = "nl80211";

/// Multicast groups of the nl80211 family.
///
/// Mirrors the kernel `NL80211_MULTICAST_GROUP_*` names; the numeric group
/// IDs are dynamic per system and resolved at
/// [`new_multicast_connection`] time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Nl80211MulticastGroup {
    /// `config` group: interface/connection configuration events.
    Config,
    /// `scan` group: scan and scheduled scan notifications.
    Scan,
    /// `regulatory` group: regulatory domain change events.
    Regulatory,
    /// `mlme` group: management frame and association events.
    Mlme,
    /// `vendor` group: vendor-specific events.
    Vendor,
    /// `nan` group: NAN (Neighbor Awareness Networking) events.
    Nan,
    /// `testmode` group: testmode events.
    Testmode,
}

impl Nl80211MulticastGroup {
    /// The kernel group name, as used by the `CTRL_CMD_GETFAMILY` reply.
    pub fn name(self) -> &'static str {
        match self {
            Nl80211MulticastGroup::Config => "config",
            Nl80211MulticastGroup::Scan => "scan",
            Nl80211MulticastGroup::Regulatory => "regulatory",
            Nl80211MulticastGroup::Mlme => "mlme",
            Nl80211MulticastGroup::Vendor => "vendor",
            Nl80211MulticastGroup::Nan => "nan",
            Nl80211MulticastGroup::Testmode => "testmode",
        }
    }
}

impl From<Nl80211MulticastGroup> for GenlMulticastGroup {
    fn from(group: Nl80211MulticastGroup) -> Self {
        Self::new(NL80211_FAMILY_NAME, group.name())
    }
}

/// Create a new nl80211 connection using the default Tokio socket.
///
/// Returns the connection future, an [`Nl80211Handle`] for sending requests,
/// and the stream of unsolicited messages. Spawn or await the connection
/// future for requests to be processed.
#[cfg(feature = "tokio_socket")]
#[allow(clippy::type_complexity)]
pub fn new_connection() -> Result<
    (
        Connection<RawGenlMessage>,
        Nl80211Handle,
        NetlinkUnsolicitedStream<RawGenlMessage>,
    ),
    Nl80211Error,
> {
    new_connection_with_socket()
}

/// Create a new nl80211 connection joined to the given multicast groups,
/// equivalent to `iw event`.
///
/// The nl80211 multicast group IDs are resolved asynchronously through the
/// kernel's `nlctrl` family before the connection is created. Use a dedicated
/// connection for events instead of reusing the one issuing requests: an
/// event (e.g. `NEW_SCAN_RESULTS`) can be emitted by the kernel before the
/// requesting socket starts listening on the group (see the iw source for
/// details).
///
/// # Errors
///
/// Returns [`Nl80211Error::NotFound`] when the nl80211 family or one of the
/// requested multicast groups is not available.
#[cfg(feature = "tokio_socket")]
#[allow(clippy::type_complexity)]
pub async fn new_multicast_connection(
    groups: &[Nl80211MulticastGroup],
) -> Result<
    (
        Connection<RawGenlMessage>,
        Nl80211Handle,
        NetlinkUnsolicitedStream<RawGenlMessage>,
    ),
    Nl80211Error,
> {
    new_multicast_connection_with_socket(groups).await
}

/// Create a new nl80211 connection using the specified async socket type.
///
/// Returns the connection future, an [`Nl80211Handle`] for sending requests,
/// and the stream of unsolicited messages.
#[allow(clippy::type_complexity)]
pub fn new_connection_with_socket<S>() -> Result<
    (
        Connection<RawGenlMessage, S>,
        Nl80211Handle,
        NetlinkUnsolicitedStream<RawGenlMessage>,
    ),
    Nl80211Error,
>
where
    S: AsyncSocket,
{
    let (mut conn, handle, messages) = genetlink::new_connection_with_socket()?;
    // The kernel reports an interrupted or failed dump in NLMSG_DONE;
    // forward successful Done messages too so dump streams can inspect the
    // header flags before ending.
    conn.set_forward_done(true);
    Ok((conn, Nl80211Handle::new(handle), messages))
}

/// Variant of [`new_multicast_connection`] that allows specifying a socket
/// type to use for async handling.
#[allow(clippy::type_complexity)]
pub async fn new_multicast_connection_with_socket<S>(
    groups: &[Nl80211MulticastGroup],
) -> Result<
    (
        Connection<RawGenlMessage, S>,
        Nl80211Handle,
        NetlinkUnsolicitedStream<RawGenlMessage>,
    ),
    Nl80211Error,
>
where
    S: AsyncSocket,
{
    let genl_groups: Vec<GenlMulticastGroup> =
        groups.iter().copied().map(Into::into).collect();
    let (mut conn, handle, messages) =
        genetlink::new_connection_with_socket_and_multicast_groups::<S>(
            &genl_groups,
        )
        .await?;
    // See `new_connection_with_socket`: dump termination messages must be
    // forwarded to inspect `NLM_F_DUMP_INTR`.
    conn.set_forward_done(true);
    Ok((conn, Nl80211Handle::new(handle), messages))
}
