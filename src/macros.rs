// SPDX-License-Identifier: MIT

macro_rules! try_nl80211 {
    ($msg:expr, $request:expr) => {{
        use netlink_packet_core::{
            NLM_F_DUMP_INTR, NetlinkMessage, NetlinkPayload,
        };
        use $crate::Nl80211Error;

        match $msg {
            Ok(msg) => {
                let (header, payload) = msg.into_parts();
                if header.flags & NLM_F_DUMP_INTR != 0 {
                    Err(Nl80211Error::IncompleteDump)
                } else {
                    match payload {
                        NetlinkPayload::InnerMessage(msg) => Ok(Some(msg)),
                        NetlinkPayload::Done(done)
                            if done.code.is_none_or(|code| code == 0) =>
                        {
                            Ok(None)
                        }
                        NetlinkPayload::Error(err) => {
                            Err(Nl80211Error::from_netlink_error(
                                err,
                                Some($request),
                            ))
                        }
                        NetlinkPayload::Overrun(_) => {
                            Err(Nl80211Error::IncompleteDump)
                        }
                        _ => Err(Nl80211Error::from_unexpected_message(
                            NetlinkMessage::new(header, payload),
                        )),
                    }
                }
            }
            Err(e) => Err(Nl80211Error::from(e)),
        }
    }};
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{
        DoneMessage, NLM_F_DUMP_INTR, NetlinkHeader, NetlinkMessage,
        NetlinkPayload,
    };
    use netlink_packet_generic::GenlMessage;

    use crate::{Nl80211Attr, Nl80211Command, Nl80211Error, Nl80211Message};

    type NetlinkMsg = NetlinkMessage<GenlMessage<Nl80211Message>>;

    fn inner_message() -> NetlinkMsg {
        NetlinkMessage::from(GenlMessage::from_payload(Nl80211Message::new(
            Nl80211Command::GetInterface,
            vec![Nl80211Attr::IfIndex(1)],
        )))
    }

    fn request() -> NetlinkMsg {
        inner_message()
    }

    fn parse(
        message: NetlinkMsg,
        request: &NetlinkMsg,
    ) -> Result<Option<GenlMessage<Nl80211Message>>, Nl80211Error> {
        try_nl80211!(Ok::<_, Nl80211Error>(message), request)
    }

    #[test]
    fn try_nl80211_yields_inner_message_and_skips_successful_done() {
        let request = request();

        let result = parse(inner_message(), &request).unwrap();
        assert!(result.is_some());

        let result = parse(
            NetlinkMessage::new(
                NetlinkHeader::default(),
                NetlinkPayload::Done(DoneMessage::empty()),
            ),
            &request,
        )
        .unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn try_nl80211_rejects_interrupted_reply() {
        let request = request();
        let mut message = inner_message();
        message.header.flags |= NLM_F_DUMP_INTR;

        let result = parse(message, &request);

        assert!(matches!(result, Err(Nl80211Error::IncompleteDump)));
    }

    #[test]
    fn try_nl80211_rejects_interrupted_done() {
        let request = request();
        let mut message = NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::Done(DoneMessage::empty()),
        );
        message.header.flags |= NLM_F_DUMP_INTR;

        let result = parse(message, &request);

        assert!(matches!(result, Err(Nl80211Error::IncompleteDump)));
    }

    #[test]
    fn try_nl80211_reports_overrun_as_incomplete_dump() {
        let request = request();
        let message = NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::Overrun(Vec::new()),
        );

        let result = parse(message, &request);

        assert!(matches!(result, Err(Nl80211Error::IncompleteDump)));
    }
}
