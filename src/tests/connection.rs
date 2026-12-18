// SPDX-License-Identifier: MIT

use crate::{Nl80211MulticastGroup, genl::GenlMulticastGroup};

#[test]
fn multicast_group_names_and_genl_conversion() {
    for (group, name) in [
        (Nl80211MulticastGroup::Config, "config"),
        (Nl80211MulticastGroup::Scan, "scan"),
        (Nl80211MulticastGroup::Regulatory, "regulatory"),
        (Nl80211MulticastGroup::Mlme, "mlme"),
        (Nl80211MulticastGroup::Vendor, "vendor"),
        (Nl80211MulticastGroup::Nan, "nan"),
        (Nl80211MulticastGroup::Testmode, "testmode"),
    ] {
        assert_eq!(name, group.name());
        let genl_group = GenlMulticastGroup::from(group);
        assert_eq!("nl80211", genl_group.family_name());
        assert_eq!(name, genl_group.group_name());
    }
}
