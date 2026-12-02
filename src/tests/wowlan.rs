// SPDX-License-Identifier: MIT

use crate::{Nl80211Attr, Nl80211Wowlan, Nl80211WowlanTriggersSupport};

// The `Nl80211Wowlan` builder produces the attribute list for a
// `NL80211_CMD_SET_WOWLAN` request.
#[test]
fn test_wowlan_request_builder() {
    let attrs = Nl80211Wowlan::new(12)
        .triggers(vec![
            Nl80211WowlanTriggersSupport::Disconnect,
            Nl80211WowlanTriggersSupport::GtkRekeyFailure,
        ])
        .build();
    assert_eq!(
        attrs,
        vec![
            Nl80211Attr::IfIndex(12),
            Nl80211Attr::WowlanTriggers(vec![
                Nl80211WowlanTriggersSupport::Disconnect,
                Nl80211WowlanTriggersSupport::GtkRekeyFailure,
            ]),
        ]
    );
}
