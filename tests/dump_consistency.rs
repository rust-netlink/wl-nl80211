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
    Nl80211Attr, Nl80211Command, Nl80211Error, Nl80211Message,
    packet_core::{
        DoneMessage, Emitable, NLM_F_DUMP_INTR, NLM_F_MULTIPART, NetlinkHeader,
        NetlinkMessage, NetlinkPayload,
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
}

struct FakeSocket {
    inner: Socket,
    replies: Mutex<Vec<NetlinkMsg>>,
    incoming: Mutex<VecDeque<Vec<u8>>>,
}

impl FakeSocket {
    fn with_replies(replies: Vec<NetlinkMsg>) {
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

fn inner_message() -> NetlinkMsg {
    let cmd = Nl80211Command::GetInterface;
    let payload = Nl80211Message::new(cmd, vec![Nl80211Attr::IfIndex(1)]);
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

async fn iface_dump(
    replies: Vec<NetlinkMsg>,
) -> Vec<Result<GenlMessage<Nl80211Message>, Nl80211Error>> {
    FakeSocket::with_replies(replies);
    let (connection, handle, _messages) =
        wl_nl80211::new_connection_with_socket::<FakeSocket>()
            .expect("failed to create fake nl80211 connection");
    tokio::spawn(connection);
    let stream = handle.interface().get(Vec::new()).execute().await;
    let mut stream = Box::pin(stream.into_stream());
    let mut replies = Vec::new();
    while let Some(reply) = stream.next().await {
        replies.push(reply);
    }
    replies
}

#[tokio::test]
async fn data_replies_are_yielded_and_successful_done_is_skipped() {
    let replies = iface_dump(vec![inner_message(), done_message()]).await;

    assert_eq!(replies.len(), 1);
    assert!(replies[0].is_ok());
}

#[tokio::test]
async fn interrupted_data_reply_is_not_yielded() {
    let mut reply = inner_message();
    reply.header.flags |= NLM_F_DUMP_INTR;

    let replies = iface_dump(vec![reply, done_message()]).await;

    assert_eq!(replies.len(), 1);
    assert!(matches!(replies[0], Err(Nl80211Error::IncompleteDump)));
}

#[tokio::test]
async fn interrupted_done_is_reported_after_data() {
    let mut done = done_message();
    done.header.flags |= NLM_F_DUMP_INTR;

    let replies = iface_dump(vec![inner_message(), done]).await;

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
