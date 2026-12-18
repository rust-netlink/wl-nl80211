// SPDX-License-Identifier: MIT

#![cfg(feature = "tokio_socket")]

//! Integration tests exercising the nl80211 kernel API.
//!
//! These tests need `CAP_NET_ADMIN`, the `mac80211_hwsim` module and the
//! `iw` and `ip` tools. They create and remove temporary wireless interfaces,
//! therefore they are `#[ignore]`d by default. Build the test binary as an
//! unprivileged user and run it as root, for example:
//!
//! ```bash
//! cargo test --test nl80211_kernel --no-run
//! sudo ./target/debug/deps/nl80211_kernel-* --ignored --nocapture
//! ```

use std::process::{Command, Stdio};

use futures_util::TryStreamExt;

use wl_nl80211::{
    ErrorKind, Nl80211Handle, Nl80211IfaceParsed, Nl80211Iftype,
    Nl80211ScanParsed, Nl80211Ssid, Nl80211WiphyParsed,
};

/// Interface used by the parsed interface and scan tests.
const IFACE_NAME: &str = "nltest0";

/// Test wireless interface, removed on drop.
struct TestIface(String);

impl TestIface {
    fn create(phy: &str, name: &str) -> Self {
        let _ = Command::new("iw")
            .args(["dev", name, "del"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        run(
            "iw",
            &["phy", phy, "interface", "add", name, "type", "station"],
        );
        run("ip", &["link", "set", name, "up"]);
        Self(name.to_string())
    }
}

impl Drop for TestIface {
    fn drop(&mut self) {
        let _ = Command::new("iw")
            .args(["dev", &self.0, "del"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn run(program: &str, args: &[&str]) {
    let status = Command::new(program)
        .args(args)
        .status()
        .unwrap_or_else(|e| panic!("failed to run `{program}`: {e}"));
    assert!(status.success(), "command `{program} {args:?}` failed");
}

async fn connect() -> Nl80211Handle {
    let (connection, handle, _) =
        wl_nl80211::new_connection().expect("failed to open netlink socket");
    tokio::spawn(connection);
    handle
}

async fn first_wiphy(handle: &Nl80211Handle) -> Nl80211WiphyParsed {
    let wiphys = handle
        .wiphy()
        .get_parsed()
        .await
        .expect("failed to dump wiphys");
    wiphys
        .into_iter()
        .next()
        .expect("mac80211_hwsim provided no wiphy")
}

fn phy_name(wiphy: &Nl80211WiphyParsed) -> String {
    wiphy.wiphy_name.clone().unwrap_or_else(|| {
        format!(
            "phy{}",
            wiphy.wiphy.expect("wiphy has neither name nor index")
        )
    })
}

#[tokio::test]
#[ignore = "needs root and mac80211_hwsim"]
async fn wiphy_get_parsed_coalesces_split_dump() {
    let handle = connect().await;
    let wiphys = handle
        .wiphy()
        .get_parsed()
        .await
        .expect("failed to dump wiphys");
    assert!(!wiphys.is_empty());

    let wiphy = wiphys
        .iter()
        .find(|wiphy| wiphy.wiphy.is_some())
        .expect("no wiphy with an index");
    assert!(wiphy.wiphy_name.is_some());
    assert!(!wiphy.supported_commands.is_empty());
    assert!(!wiphy.bands.is_empty());
    assert!(wiphy.max_num_scan_ssids.is_some());

    // Split band chunks must have been merged into one entry per band.
    let band_count = wiphy.bands.len();
    let mut kinds: Vec<_> = wiphy.bands.iter().map(|band| band.kind).collect();
    kinds.dedup();
    assert_eq!(kinds.len(), band_count);

    // The coalesced model can be built and parsed again unchanged.
    let attrs = wiphy.build().expect("failed to build wiphy attributes");
    assert_eq!(Nl80211WiphyParsed::from(attrs), *wiphy);
}

#[tokio::test]
#[ignore = "needs root and mac80211_hwsim"]
async fn iface_get_by_name_and_set_parsed_round_trip() {
    let handle = connect().await;
    let wiphy = first_wiphy(&handle).await;
    let _iface = TestIface::create(&phy_name(&wiphy), IFACE_NAME);

    let parsed = handle
        .interface()
        .get_by_name(IFACE_NAME)
        .await
        .expect("failed to get interface by name");
    assert_eq!(parsed.if_name.as_deref(), Some(IFACE_NAME));
    assert_eq!(parsed.iftype, Some(Nl80211Iftype::Station));
    let if_index = parsed.if_index.expect("interface has no ifindex");

    // Apply the transmit power via NL80211_CMD_SET_WIPHY.
    let mut config = parsed.clone();
    config.tx_power_level = Some(1000);
    handle
        .interface()
        .set_parsed(config)
        .await
        .expect("failed to set interface transmit power");

    // Change the interface type while the link is down.
    run("ip", &["link", "set", IFACE_NAME, "down"]);
    let mut config = handle
        .interface()
        .get_by_name(IFACE_NAME)
        .await
        .expect("failed to get interface after tx power update");
    config.iftype = Some(Nl80211Iftype::Monitor);
    handle
        .interface()
        .set_parsed(config)
        .await
        .expect("failed to set monitor type");
    run("ip", &["link", "set", IFACE_NAME, "up"]);
    let parsed = handle
        .interface()
        .get_by_name(IFACE_NAME)
        .await
        .expect("failed to get monitor interface");
    assert_eq!(parsed.iftype, Some(Nl80211Iftype::Monitor));

    // Switch back to station mode for the scan.
    run("ip", &["link", "set", IFACE_NAME, "down"]);
    let mut config: Nl80211IfaceParsed = parsed;
    config.iftype = Some(Nl80211Iftype::Station);
    handle
        .interface()
        .set_parsed(config)
        .await
        .expect("failed to restore station type");
    run("ip", &["link", "set", IFACE_NAME, "up"]);

    let mut scan = Nl80211ScanParsed::default();
    scan.if_index = Some(if_index);
    scan.ssids = Some(vec![Nl80211Ssid::default()]);
    let request = handle
        .scan()
        .trigger_parsed_with_wiphy(scan, &wiphy)
        .expect("failed to build scan request");
    let mut stream = request.execute().await;
    while stream
        .try_next()
        .await
        .expect("scan request failed")
        .is_some()
    {}
    let _bss = handle
        .scan()
        .dump_parsed(if_index)
        .await
        .expect("failed to dump parsed BSS entries");

    let err = handle
        .interface()
        .get_by_name("nltest-missing")
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotFound);
}
