// SPDX-License-Identifier: MIT

use crate::{Nl80211Attr, Nl80211Reg};

#[test]
fn test_reg_set_builder() {
    assert_eq!(
        vec![Nl80211Attr::RegAlpha2(*b"CN")],
        Nl80211Reg::new(*b"CN").build()
    );
}
