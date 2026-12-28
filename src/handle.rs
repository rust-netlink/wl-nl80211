// SPDX-License-Identifier: MIT

use futures_core::{Stream, TryStream};
use futures_util::{
    FutureExt, StreamExt, TryStreamExt,
    future::{self, Either, err},
};
use genetlink::{GenetlinkHandle, RawGenlMessage};
use netlink_packet_core::{NLM_F_DUMP_INTR, NetlinkMessage, NetlinkPayload};
use netlink_packet_generic::GenlMessage;
use netlink_proto::ConnectionHandle;

use crate::{
    Nl80211ConnectionHandle, Nl80211Error, Nl80211InterfaceHandle,
    Nl80211MacAclRequest, Nl80211Message, Nl80211RadarDetectRequest,
    Nl80211RegHandle, Nl80211ScanHandle, Nl80211StartApRequest,
    Nl80211StationAddRequest, Nl80211StationDelRequest, Nl80211StationHandle,
    Nl80211StationSetRequest, Nl80211StopApRequest, Nl80211SurveyHandle,
    Nl80211WiphyHandle,
};

/// A handle for issuing nl80211 generic-netlink requests.
///
/// Cloning the handle is cheap and shares the underlying connection and
/// generic-netlink family ID cache.
#[derive(Clone, Debug)]
pub struct Nl80211Handle {
    handle: GenetlinkHandle,
}

impl From<GenetlinkHandle> for Nl80211Handle {
    fn from(handle: GenetlinkHandle) -> Self {
        Nl80211Handle { handle }
    }
}

impl From<ConnectionHandle<RawGenlMessage>> for Nl80211Handle {
    fn from(handle: ConnectionHandle<RawGenlMessage>) -> Self {
        Self::from(GenetlinkHandle::from(handle))
    }
}

impl Nl80211Handle {
    pub(crate) fn new(handle: GenetlinkHandle) -> Self {
        Self::from(handle)
    }

    /// Access interface operations (equivalent to `iw dev`).
    pub fn interface(&self) -> Nl80211InterfaceHandle {
        Nl80211InterfaceHandle::new(self.clone())
    }

    /// Access station operations (equivalent to `iw dev DEVICE station`).
    pub fn station(&self) -> Nl80211StationHandle {
        Nl80211StationHandle::new(self.clone())
    }

    /// Access wiphy operations (equivalent to `iw phy`).
    pub fn wiphy(&self) -> Nl80211WiphyHandle {
        Nl80211WiphyHandle::new(self.clone())
    }

    /// Access scan operations (equivalent to `iw dev DEVICE scan`).
    pub fn scan(&self) -> Nl80211ScanHandle {
        Nl80211ScanHandle::new(self.clone())
    }

    /// Access connection and station security operations (equivalent to
    /// `iw dev DEVICE connect` / `disconnect` and related commands).
    pub fn connection(&self) -> Nl80211ConnectionHandle {
        Nl80211ConnectionHandle::new(self.clone())
    }

    /// Access survey operations (equivalent to `iw dev DEVICE survey dump`).
    pub fn survey(&self) -> Nl80211SurveyHandle {
        Nl80211SurveyHandle::new(self.clone())
    }

    /// Access regulatory-domain operations (equivalent to `iw reg get` /
    /// `iw reg set`).
    pub fn reg(&self) -> Nl80211RegHandle {
        Nl80211RegHandle::new(self.clone())
    }

    /// Start an access point (`NL80211_CMD_START_AP`). The attributes are
    /// normally produced by [`crate::Nl80211StartAp`].
    pub fn start_ap(
        &self,
        attributes: Vec<crate::Nl80211Attr>,
    ) -> Nl80211StartApRequest {
        Nl80211StartApRequest::new(self.clone(), attributes)
    }

    /// Stop an access point (`NL80211_CMD_STOP_AP`). The attributes are
    /// normally produced by [`crate::Nl80211StopAp`].
    pub fn stop_ap(
        &self,
        attributes: Vec<crate::Nl80211Attr>,
    ) -> Nl80211StopApRequest {
        Nl80211StopApRequest::new(self.clone(), attributes)
    }

    /// Add a station to an AP interface (`NL80211_CMD_NEW_STATION`).
    pub fn station_add(
        &self,
        attributes: Vec<crate::Nl80211Attr>,
    ) -> Nl80211StationAddRequest {
        Nl80211StationAddRequest::new(self.clone(), attributes)
    }

    /// Modify a station (`NL80211_CMD_SET_STATION`).
    pub fn station_set(
        &self,
        attributes: Vec<crate::Nl80211Attr>,
    ) -> Nl80211StationSetRequest {
        Nl80211StationSetRequest::new(self.clone(), attributes)
    }

    /// Delete a station (`NL80211_CMD_DEL_STATION`).
    pub fn station_del(
        &self,
        attributes: Vec<crate::Nl80211Attr>,
    ) -> Nl80211StationDelRequest {
        Nl80211StationDelRequest::new(self.clone(), attributes)
    }

    /// Configure the station MAC ACL (`NL80211_CMD_SET_MAC_ACL`).
    pub fn set_mac_acl(
        &self,
        attributes: Vec<crate::Nl80211Attr>,
    ) -> Nl80211MacAclRequest {
        Nl80211MacAclRequest::new(self.clone(), attributes)
    }

    /// Start DFS channel availability check
    /// (`NL80211_CMD_RADAR_DETECT`).
    pub fn radar_detect(
        &self,
        attributes: Vec<crate::Nl80211Attr>,
    ) -> Nl80211RadarDetectRequest {
        Nl80211RadarDetectRequest::new(self.clone(), attributes)
    }

    /// Send a raw nl80211 request and return the response stream.
    ///
    /// The generic-netlink family ID is resolved automatically when needed.
    /// Failures before the request is sent and errors yielded by the response
    /// stream are mapped to [`Nl80211Error`].
    ///
    /// Every reply header is checked for `NLM_F_DUMP_INTR`, interrupted and
    /// overrun replies yield [`Nl80211Error::IncompleteDump`], and successful
    /// `NLMSG_DONE` terminators are consumed.
    pub async fn request(
        &self,
        message: NetlinkMessage<GenlMessage<Nl80211Message>>,
    ) -> Result<
        impl Stream<
            Item = Result<
                NetlinkMessage<GenlMessage<Nl80211Message>>,
                Nl80211Error,
            >,
        > + use<>,
        Nl80211Error,
    > {
        let request_for_error = message.clone();
        let stream_request = message.clone();
        self.handle
            .request(message)
            .await
            .map(move |stream| {
                let stream = stream.map(move |item| {
                    item.map_err(|e| {
                        Nl80211Error::from_genetlink_error(
                            e,
                            Some(&stream_request),
                        )
                    })
                });
                normalize_response_stream(stream)
            })
            .map_err(|e| {
                Nl80211Error::from_genetlink_error(e, Some(&request_for_error))
            })
    }
}

/// Check response headers and protocol termination messages.
///
/// Every reply header is checked for `NLM_F_DUMP_INTR`, including
/// `NLMSG_DONE`, because the kernel may set the flag only on the final
/// message. Overrun replies become [`Nl80211Error::IncompleteDump`] and
/// successful `NLMSG_DONE` terminators are consumed so raw request streams
/// keep ending when a dump completes.
fn normalize_response_stream<S>(
    stream: S,
) -> impl Stream<
    Item = Result<NetlinkMessage<GenlMessage<Nl80211Message>>, Nl80211Error>,
> + Send
where
    S: Stream<
            Item = Result<
                NetlinkMessage<GenlMessage<Nl80211Message>>,
                Nl80211Error,
            >,
        > + Send,
{
    stream.filter_map(|reply| {
        let item = match reply {
            Err(err) => Some(Err(err)),
            Ok(message) => {
                let (header, payload) = message.into_parts();
                if header.flags & NLM_F_DUMP_INTR != 0 {
                    Some(Err(Nl80211Error::IncompleteDump))
                } else if matches!(
                    &payload,
                    NetlinkPayload::Done(done)
                        if done.code.is_none_or(|code| code == 0)
                ) {
                    None
                } else if matches!(&payload, NetlinkPayload::Overrun(_)) {
                    Some(Err(Nl80211Error::IncompleteDump))
                } else {
                    Some(Ok(NetlinkMessage::new(header, payload)))
                }
            }
        };
        future::ready(item)
    })
}

pub(crate) async fn nl80211_execute(
    handle: &Nl80211Handle,
    nl80211_msg: Nl80211Message,
    header_flags: u16,
) -> impl TryStream<Ok = GenlMessage<Nl80211Message>, Error = Nl80211Error> + use<>
{
    let mut nl_msg =
        NetlinkMessage::from(GenlMessage::from_payload(nl80211_msg));

    nl_msg.header.flags = header_flags;

    let request = nl_msg.clone();
    match handle.request(nl_msg).await {
        Ok(response) => Either::Left(response.filter_map(move |msg| {
            future::ready(try_nl80211!(msg, &request).transpose())
        })),
        Err(e) => Either::Right(
            err::<GenlMessage<Nl80211Message>, Nl80211Error>(e).into_stream(),
        ),
    }
}

/// Execute a request whose only outcome is success or failure. The response
/// stream is drained so kernel errors are surfaced before returning.
pub(crate) async fn nl80211_execute_ack(
    handle: &Nl80211Handle,
    nl80211_msg: Nl80211Message,
    header_flags: u16,
) -> Result<(), Nl80211Error> {
    let mut stream = nl80211_execute(handle, nl80211_msg, header_flags).await;
    while stream.try_next().await?.is_some() {}
    Ok(())
}
