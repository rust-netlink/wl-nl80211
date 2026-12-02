# Rust crate for Linux wireless nl80211 netlink interface

This crate provides the nl80211 connection, handle and request APIs. The
underlying generic netlink message, attribute and IEEE 802.11 frame packet
types are provided by the
[`netlink-packet-nl80211`](https://crates.io/crates/netlink-packet-nl80211)
crate and re-exported here for compatibility.
