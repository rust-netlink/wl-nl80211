// SPDX-License-Identifier: MIT

use std::{
    cell::RefCell,
    collections::VecDeque,
    io,
    sync::Mutex,
    task::{Context, Poll},
};

use futures_util::{StreamExt, TryStreamExt};
use wl_nl80211::{
    Nl80211Attr, Nl80211Command, Nl80211Error, Nl80211InterfaceHandle,
    Nl80211Message,
    packet_core::{
        DoneMessage, Emitable, NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_MULTIPART,
        NetlinkHeader, NetlinkMessage, NetlinkPayload,
    },
    packet_generic::{
        GenlCtrlAttr, GenlCtrlCmd, GenlCtrlMessage, GenlHeader, GenlMessage,
    },
    sys::{AsyncSocket, Socket, SocketAddr},
};

const FAMILY_ID: u16 = 0x2a;
type NetlinkMsg = NetlinkMessage<GenlMessage<Nl80211Message>>;

thread_local! {
    static PENDING_REPLIES: RefCell<Vec<NetlinkMsg>> =
        const { RefCell::new(Vec::new()) };
    static LAST_REQUEST: RefCell<Option<NetlinkMsg>> =
        const { RefCell::new(None) };
}

struct FakeSocket {
    inner: Socket,
    replies: Mutex<Vec<NetlinkMsg>>,
    incoming: Mutex<VecDeque<Vec<u8>>>,
}

impl FakeSocket {
    fn with_replies(replies: Vec<NetlinkMsg>) {
        LAST_REQUEST.set(None);
        PENDING_REPLIES.with(|pending| *pending.borrow_mut() = replies);
    }
}

impl AsyncSocket for FakeSocket {
    fn socket_ref(&self) -> &Socket {
        &self.inner
    }

    fn new(protocol: i32) -> io::Result<Self> {
        let inner = Socket::new(protocol)?;
        let replies = PENDING_REPLIES
            .with(|pending| std::mem::take(&mut *pending.borrow_mut()));
        Ok(Self {
            inner,
            replies: Mutex::new(replies),
            incoming: Mutex::default(),
        })
    }

    fn from_socket(socket: Socket) -> io::Result<Self> {
        Ok(Self {
            inner: socket,
            replies: Mutex::default(),
            incoming: Mutex::default(),
        })
    }

    fn poll_send(
        &self,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_send_to(
        &self,
        cx: &mut Context<'_>,
        buf: &[u8],
        _addr: &SocketAddr,
    ) -> Poll<io::Result<usize>> {
        let sequence = u32::from_ne_bytes(buf[8..12].try_into().unwrap());
        let message_type = u16::from_ne_bytes(buf[4..6].try_into().unwrap());
        if message_type == GenlCtrlMessage::FAMILY_ID {
            let ctrl = GenlMessage::from_payload(GenlCtrlMessage::new(
                GenlCtrlCmd::NewFamily,
                vec![
                    GenlCtrlAttr::FamilyName("nl80211".to_string()),
                    GenlCtrlAttr::FamilyId(FAMILY_ID),
                ],
            ));
            let mut reply = NetlinkMessage::from(ctrl);
            reply.header.sequence_number = sequence;
            let mut datagram = Vec::new();
            reply.emit(&mut datagram).unwrap();
            self.incoming.lock().unwrap().push_back(datagram);
        } else {
            LAST_REQUEST.set(Some(NetlinkMsg::deserialize(buf).unwrap()));
            for mut reply in self.replies.lock().unwrap().drain(..) {
                reply.header.sequence_number = sequence;
                let mut datagram = Vec::new();
                reply.emit(&mut datagram).unwrap();
                self.incoming.lock().unwrap().push_back(datagram);
            }
        }
        cx.waker().wake_by_ref();
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_recv(
        &self,
        _cx: &mut Context<'_>,
        _buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Pending
    }

    fn poll_recv_from(
        &self,
        _cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<(usize, SocketAddr)>> {
        let Some(datagram) = self.incoming.lock().unwrap().pop_front() else {
            return Poll::Pending;
        };
        buf[..datagram.len()].copy_from_slice(&datagram);
        Poll::Ready(Ok((datagram.len(), SocketAddr::new(0, 0))))
    }

    fn poll_recv_from_full(
        &self,
        _cx: &mut Context<'_>,
    ) -> Poll<io::Result<(Vec<u8>, SocketAddr)>> {
        Poll::Pending
    }
}

fn interface_message(if_index: u32) -> NetlinkMsg {
    let cmd = Nl80211Command::NewInterface;
    let payload = Nl80211Message::new(
        cmd,
        vec![
            Nl80211Attr::IfIndex(if_index),
            Nl80211Attr::IfName(format!("wlan{if_index}")),
        ],
    );
    let mut message = NetlinkMessage::from(GenlMessage::new(
        GenlHeader {
            cmd: u8::from(cmd),
            version: 0,
        },
        payload,
        FAMILY_ID,
    ));
    message.header.flags = NLM_F_MULTIPART;
    message
}

fn done_message() -> NetlinkMsg {
    let mut message = NetlinkMessage::new(
        NetlinkHeader::default(),
        NetlinkPayload::Done(DoneMessage::empty()),
    );
    message.header.flags = NLM_F_MULTIPART;
    message
}

fn iface_handle(replies: Vec<NetlinkMsg>) -> Nl80211InterfaceHandle {
    FakeSocket::with_replies(replies);
    let (connection, handle, _messages) =
        wl_nl80211::new_connection_with_socket::<FakeSocket>()
            .expect("failed to create fake nl80211 connection");
    tokio::spawn(connection);
    handle.interface()
}

async fn iface_dump(
    replies: Vec<NetlinkMsg>,
) -> Vec<Result<GenlMessage<Nl80211Message>, Nl80211Error>> {
    let stream = iface_handle(replies).get(Vec::new()).execute().await;
    let mut stream = Box::pin(stream.into_stream());
    let mut replies = Vec::new();
    while let Some(reply) = stream.next().await {
        replies.push(reply);
    }
    replies
}

#[tokio::test]
async fn data_replies_are_yielded_and_successful_done_is_skipped() {
    let replies = iface_dump(vec![interface_message(1), done_message()]).await;

    assert_eq!(replies.len(), 1);
    assert!(replies[0].is_ok());
}

#[tokio::test]
async fn interrupted_data_reply_is_not_yielded() {
    let mut reply = interface_message(1);
    reply.header.flags |= NLM_F_DUMP_INTR;

    let replies = iface_dump(vec![reply, done_message()]).await;

    assert_eq!(replies.len(), 1);
    assert!(matches!(replies[0], Err(Nl80211Error::IncompleteDump)));
}

#[tokio::test]
async fn interrupted_done_is_reported_after_data() {
    let mut done = done_message();
    done.header.flags |= NLM_F_DUMP_INTR;

    let replies = iface_dump(vec![interface_message(1), done]).await;

    assert_eq!(replies.len(), 2);
    assert!(replies[0].is_ok());
    assert!(matches!(replies[1], Err(Nl80211Error::IncompleteDump)));
}

#[tokio::test]
async fn overrun_is_reported_as_incomplete_dump() {
    let overrun = NetlinkMessage::new(
        NetlinkHeader::default(),
        NetlinkPayload::Overrun(Vec::new()),
    );

    let replies = iface_dump(vec![overrun]).await;

    assert_eq!(replies.len(), 1);
    assert!(matches!(replies[0], Err(Nl80211Error::IncompleteDump)));
}

#[tokio::test]
async fn parsed_dump_returns_all_interfaces() {
    let handle = iface_handle(vec![
        interface_message(2),
        interface_message(7),
        done_message(),
    ]);
    let interfaces = handle.dump_parsed().await.unwrap();
    assert_eq!(interfaces.len(), 2);
    assert_eq!(interfaces[0].if_index, Some(2));
    assert_eq!(interfaces[1].if_name.as_deref(), Some("wlan7"));
    let request = LAST_REQUEST.take().unwrap();
    assert_eq!(request.header.flags & NLM_F_DUMP, NLM_F_DUMP);
}

#[tokio::test]
async fn parsed_get_targets_one_interface() {
    let mut reply = interface_message(7);
    reply.header.flags = 0;
    let iface = iface_handle(vec![reply]).get_parsed(7).await.unwrap();
    assert_eq!(iface.if_name.as_deref(), Some("wlan7"));

    let request = LAST_REQUEST.take().unwrap();
    assert_eq!(request.header.flags & NLM_F_DUMP, 0);
    let NetlinkPayload::InnerMessage(msg) = request.payload else {
        panic!("expected a generic netlink request");
    };
    assert_eq!(msg.payload.cmd, Nl80211Command::GetInterface);
    assert_eq!(msg.payload.attributes, vec![Nl80211Attr::IfIndex(7)]);
}

#[tokio::test]
async fn parsed_get_without_a_reply_is_not_found() {
    let handle = iface_handle(vec![done_message()]);
    assert!(matches!(
        handle.get_parsed(7).await,
        Err(Nl80211Error::NotFound(_))
    ));
}

#[tokio::test]
async fn interrupted_done_invalidates_parsed_interfaces_and_name_matches() {
    let mut done = done_message();
    done.header.flags |= NLM_F_DUMP_INTR;
    let replies = vec![interface_message(1), done];
    assert!(matches!(
        iface_handle(replies.clone()).dump_parsed().await,
        Err(Nl80211Error::IncompleteDump)
    ));
    assert!(matches!(
        iface_handle(replies).get_by_name("wlan1").await,
        Err(Nl80211Error::IncompleteDump)
    ));
}
