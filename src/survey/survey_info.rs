// SPDX-License-Identifier: MIT

// Most documentation comments are copied and modified from linux kernel
// include/uapi/linux/nl80211.h which is holding these license disclaimer:
/*
 * 802.11 netlink interface public header
 *
 * Copyright 2006-2010 Johannes Berg <johannes@sipsolutions.net>
 * Copyright 2008 Michael Wu <flamingice@sourmilk.net>
 * Copyright 2008 Luis Carlos Cobo <luisca@cozybit.com>
 * Copyright 2008 Michael Buesch <m@bues.ch>
 * Copyright 2008, 2009 Luis R. Rodriguez <lrodriguez@atheros.com>
 * Copyright 2008 Jouni Malinen <jouni.malinen@atheros.com>
 * Copyright 2008 Colin McCabe <colin@cozybit.com>
 * Copyright 2015-2017	Intel Deutschland GmbH
 * Copyright (C) 2018-2024 Intel Corporation
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */
use std::fmt::Debug;

use netlink_packet_core::{
    DecodeError, DefaultNla, EncodeError, ErrorContext, Nla, NlaBuffer,
    Parseable, append_bytes, append_u8, append_u32, append_u64, parse_i8,
    parse_u32, parse_u64,
};

const NL80211_SURVEY_INFO_FREQUENCY: u16 = 1;
const NL80211_SURVEY_INFO_NOISE: u16 = 2;
// const NL80211_SURVEY_INFO_IN_USE: u16 = 3;
const NL80211_SURVEY_INFO_TIME: u16 = 4;
const NL80211_SURVEY_INFO_TIME_BUSY: u16 = 5;
const NL80211_SURVEY_INFO_TIME_EXT_BUSY: u16 = 6;
const NL80211_SURVEY_INFO_TIME_RX: u16 = 7;
const NL80211_SURVEY_INFO_TIME_TX: u16 = 8;
// const NL80211_SURVEY_INFO_TIME_SCAN: u16 = 9;
// const NL80211_SURVEY_INFO_PAD: u16 = 10;
// const NL80211_SURVEY_INFO_TIME_BSS_RX: u16 = 11;
// const NL80211_SURVEY_INFO_FREQUENCY_OFFSET: u16 = 12;

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Nl80211SurveyInfo {
    // Center frequency of channel in MHz
    Frequency(u32),
    /// Noise level of channel (dBm)
    Noise(i8),
    /// Amount of time (in ms) that the radio was turned on (on channel or
    /// globally)
    ActiveTime(u64),
    /// Amount of the time the primary channel was sensed busy (either due to
    /// activity or energy detect)
    BusyTime(u64),
    /// Amount of time the extension channel was sensed busy
    ExtensionBusyTime(u64),
    /// Amount of time the radio spent receiving data (on channel or globally)
    TimeRx(u64),
    /// Amount of time the radio spent transmitting data (on channel or
    /// globally)
    TimeTx(u64),
    Other(DefaultNla),
}

impl Nla for Nl80211SurveyInfo {
    fn kind(&self) -> u16 {
        match self {
            Self::Frequency(_) => NL80211_SURVEY_INFO_FREQUENCY,
            Self::Noise(_) => NL80211_SURVEY_INFO_NOISE,
            Self::ActiveTime(_) => NL80211_SURVEY_INFO_TIME,
            Self::BusyTime(_) => NL80211_SURVEY_INFO_TIME_BUSY,
            Self::ExtensionBusyTime(_) => NL80211_SURVEY_INFO_TIME_EXT_BUSY,
            Self::TimeRx(_) => NL80211_SURVEY_INFO_TIME_RX,
            Self::TimeTx(_) => NL80211_SURVEY_INFO_TIME_TX,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        #[allow(clippy::cast_sign_loss)]
        match self {
            Self::Frequency(d) => append_u32(out, *d),
            Self::Noise(d) => append_u8(out, *d as u8),
            Self::ActiveTime(d)
            | Self::BusyTime(d)
            | Self::ExtensionBusyTime(d)
            | Self::TimeRx(d)
            | Self::TimeTx(d) => append_u64(out, *d),
            Self::Other(attr) => append_bytes(out, attr.value()),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for Nl80211SurveyInfo {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind() {
            NL80211_SURVEY_INFO_FREQUENCY => {
                let err_msg = format!(
                    "Invalid NL80211_SURVEY_INFO_FREQUENCY value {payload:?}"
                );
                Self::Frequency(parse_u32(payload).context(err_msg)?)
            }
            NL80211_SURVEY_INFO_NOISE => {
                let err_msg = format!(
                    "Invalid NL80211_SURVEY_INFO_NOISE value {payload:?}"
                );
                // In kernel level, this is treated as a u8, but `iw` and the
                // real word treat this as a two's complement
                // 8bit singed integer.
                Self::Noise(parse_i8(payload).context(err_msg)?)
            }
            NL80211_SURVEY_INFO_TIME => {
                let err_msg = format!(
                    "Invalid {} value {payload:?}",
                    stringify!(NL80211_SURVEY_INFO_TIME),
                );
                Self::ActiveTime(parse_u64(payload).context(err_msg)?)
            }
            NL80211_SURVEY_INFO_TIME_BUSY => {
                let err_msg = format!(
                    "Invalid {} value {payload:?}",
                    stringify!(NL80211_SURVEY_INFO_TIME_BUSY),
                );
                Self::BusyTime(parse_u64(payload).context(err_msg)?)
            }
            NL80211_SURVEY_INFO_TIME_EXT_BUSY => {
                let err_msg = format!(
                    "Invalid {} value {payload:?}",
                    stringify!(NL80211_SURVEY_INFO_TIME_EXT_BUSY),
                );
                Self::ExtensionBusyTime(parse_u64(payload).context(err_msg)?)
            }
            NL80211_SURVEY_INFO_TIME_RX => {
                let err_msg = format!(
                    "Invalid {} value {payload:?}",
                    stringify!(NL80211_SURVEY_INFO_TIME_RX),
                );
                Self::TimeRx(parse_u64(payload).context(err_msg)?)
            }
            NL80211_SURVEY_INFO_TIME_TX => {
                let err_msg = format!(
                    "Invalid {} value {payload:?}",
                    stringify!(NL80211_SURVEY_INFO_TIME_TX),
                );
                Self::TimeTx(parse_u64(payload).context(err_msg)?)
            }
            _ => Self::Other(
                DefaultNla::parse(buf).context("invalid NLA (unknown kind)")?,
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{Nla, NlaBuffer, Parseable};

    use super::Nl80211SurveyInfo;

    fn parse(kind: u16, value: u64) -> Nl80211SurveyInfo {
        let attr = netlink_packet_core::DefaultNla::new(
            kind,
            value.to_ne_bytes().to_vec(),
        );
        let mut bytes = Vec::new();
        attr.emit(&mut bytes).expect("emit survey info");
        Nl80211SurveyInfo::parse(&NlaBuffer::new(&bytes).expect("NLA buffer"))
            .expect("parse survey info")
    }

    #[test]
    fn keeps_survey_rx_and_tx_attributes_distinct() {
        assert_eq!(parse(7, 11), Nl80211SurveyInfo::TimeRx(11));
        assert_eq!(parse(8, 22), Nl80211SurveyInfo::TimeTx(22));
    }
}
