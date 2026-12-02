// SPDX-License-Identifier: MIT

use netlink_packet_core::Emitable;

use crate::Nl80211ExtFeature::{
    AssocFrameEncryption, BeaconRateEht, BeaconRateHt, Eppke, FastRoamOffload,
    FourWayHandshakeStaPsk, Ieee8021xAuth, ProbeAp, RocAddrFilter,
    SetKeyLtfSeed, UpdateBeacon,
};
use crate::feature::{Nl80211ExtFeature, Nl80211ExtFeatures};

#[test]
fn parses_all_bits_in_each_extended_feature_byte() {
    let parsed =
        Nl80211ExtFeatures::parse(&[0x80, 0x80, 0, 0, 0, 0, 0, 0, 0, 0x80])
            .unwrap();

    assert_eq!(
        vec![
            BeaconRateHt,
            FourWayHandshakeStaPsk,
            Nl80211ExtFeature::Other(79),
        ],
        parsed.0
    );
}

#[test]
fn parses_features_added_after_spp_amsdu() {
    let mut payload = vec![0u8; Nl80211ExtFeatures::CURRENT_LENGTH];
    for index in 69..=77 {
        payload[index / 8] |= 1 << (index % 8);
    }

    let parsed = Nl80211ExtFeatures::parse(&payload).unwrap();
    assert_eq!(
        vec![
            BeaconRateEht,
            Eppke,
            AssocFrameEncryption,
            Ieee8021xAuth,
            RocAddrFilter,
            SetKeyLtfSeed,
            ProbeAp,
            FastRoamOffload,
            UpdateBeacon,
        ],
        parsed.0
    );
}

#[test]
fn retains_unknown_feature_indices() {
    let parsed =
        Nl80211ExtFeatures::parse(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0xc0]).unwrap();

    assert_eq!(
        vec![Nl80211ExtFeature::Other(78), Nl80211ExtFeature::Other(79),],
        parsed.0
    );
}

#[test]
fn emission_grows_for_current_and_future_features() {
    let features = vec![
        Nl80211ExtFeature::SppAmsduSupport,
        Nl80211ExtFeature::UpdateBeacon,
        Nl80211ExtFeature::Other(80),
    ];
    let mut data = Vec::new();

    Nl80211ExtFeatures::from(&features).emit(&mut data).unwrap();

    assert_eq!(11, data.len());
    assert_eq!(1 << 4, data[8]);
    assert_eq!(1 << 5, data[9]);
    assert_eq!(1 << 0, data[10]);
    assert_eq!(features, Nl80211ExtFeatures::parse(&data).unwrap().0);
}

#[test]
fn emission_rejects_indices_that_do_not_fit_an_nla() {
    let features = vec![Nl80211ExtFeature::Other(u32::MAX)];
    let mut data = Vec::new();

    assert!(Nl80211ExtFeatures::from(&features).emit(&mut data).is_err());
}
