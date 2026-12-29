# Rust crate for Linux wireless nl80211 netlink interface

`wl-nl80211` provides an asynchronous Rust API for the Linux wireless
`nl80211` generic netlink family. It handles connection setup, request
execution, multicast subscriptions, and conversion of kernel messages into
high-level `Nl80211Event` values.

The underlying generic netlink message, attribute, command, and IEEE 802.11
frame packet types are provided by the
[`netlink-packet-nl80211`](https://crates.io/crates/netlink-packet-nl80211)
crate and re-exported here for compatibility.

## Features

- Interface operations, including parsed dumps, lookup by index or name,
  creation, deletion, configuration, and vendor commands.
- Wiphy dump and configuration operations, plus parsed wiphy capabilities.
- Scan triggering, scan result dumps, scheduled scan management, and parsed
  scan configurations and BSS results.
- Station dumps, targeted station gets, survey dumps, and access point
  station management.
- Authentication, association, connect and disconnect, external
  authentication, frame registration, control-port frames, PMKSA
  management, and parsed connection configurations.
- Access point start and stop operations, AP isolation, and station HT/HE
  capabilities.
- Regulatory-domain management, DFS radar detection, and station MAC ACLs.
- CQM, `NEW_KEY` and `SET_KEY`, rekey offload, and WoWLAN requests.
- Multicast subscriptions for config, scan, regulatory, MLME, vendor, NAN,
  and testmode events, with typed disconnect, radar, regulatory, station
  deletion, and connection events.
- Typed attribute construction with `Nl80211AttrsBuilder`, including
  replace, append, remove, and sorted output.
- Parsed interface and key configuration models with validating builders.
- Asynchronous sockets for Tokio through the default `tokio_socket`
  feature, or runtimes that drive `async-io` through the `async_io` feature.
- Re-exports of `genetlink`, the netlink packet and protocol crates, and
  public nl80211 packet types.
- Rust 1.85 or newer.

## Quick example

Add the crate and the dependencies used by this example:

```toml
[dependencies]
futures-util = "0.3"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
wl-nl80211 = "1.0.0-rc3"
```

The default feature uses a Tokio socket. The following program dumps all
wireless interfaces:

```rust,no_run
use futures_util::stream::TryStreamExt;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (connection, handle, _) = wl_nl80211::new_connection()?;
    tokio::spawn(connection);

    let mut interfaces = handle.interface().get(Vec::new()).execute().await;
    while let Some(message) = interfaces.try_next().await? {
        println!("{message:#?}");
    }

    Ok(())
}
```

Operations that modify wireless state generally require `CAP_NET_ADMIN`,
usually provided by running the program as root. For async I/O support, disable
default features and enable `async_io`:

```toml
[dependencies]
wl-nl80211 = { version = "1.0.0-rc3", default-features = false, features = ["async_io"] }
```

Use `new_connection_with_socket()` and
`new_multicast_connection_with_socket()` with a compatible async socket.
Additional runnable examples are available in the `examples` directory.

## Contact

- Crate github issue
- Use Matrix room: [`#rust-netlink:fedora.im`][matrix_room_url]

[matrix_room_url]: https://app.element.io/#/room/#rust-netlink:fedora.im
