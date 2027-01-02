// SPDX-License-Identifier: MIT

use std::collections::HashMap;
use std::marker::PhantomData;

use netlink_packet_core::{NLA_TYPE_MASK, Nla};

use crate::{Nl80211Attr, Nl80211Ssid};

/// Builder for nl80211 attribute lists typed by the request builder `T`.
#[derive(Debug)]
pub struct Nl80211AttrsBuilder<T> {
    attribute_map: HashMap<u16, Vec<Nl80211Attr>>,
    _phantom: PhantomData<T>,
}

impl<T> Default for Nl80211AttrsBuilder<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Nl80211AttrsBuilder<T> {
    /// Create an empty attribute builder.
    pub fn new() -> Self {
        Self {
            attribute_map: HashMap::new(),
            _phantom: PhantomData,
        }
    }

    /// Add Nl80211Attr by removing other Nl80211Attr holding the same
    /// attribute kind.
    pub fn replace(self, attr: Nl80211Attr) -> Self {
        let mut ret = self;
        ret.attribute_map.insert(attr.kind_bare(), vec![attr]);
        ret
    }

    /// Append an attribute of the given kind, preserving attributes added
    /// earlier with the same kind.
    pub fn append(self, attr: Nl80211Attr) -> Self {
        let mut ret = self;
        ret.attribute_map
            .entry(attr.kind_bare())
            .or_default()
            .push(attr);
        ret
    }

    /// Remove all attributes matching the bare netlink attribute kind `kind`.
    pub fn remove(self, kind: u16) -> Self {
        let mut ret = self;
        // Accept both bare and flag-bearing attribute kinds.
        ret.attribute_map.remove(&(kind & NLA_TYPE_MASK));
        ret
    }

    /// Return attributes sorted by bare netlink attribute kind, preserving
    /// insertion order within the same kind.
    pub fn build(self) -> Vec<Nl80211Attr> {
        let mut data = self;
        let mut ret: Vec<Nl80211Attr> = Vec::new();
        for (_, mut v) in data.attribute_map.drain() {
            ret.append(&mut v)
        }

        ret.sort_by_key(|a| a.kind_bare());
        ret
    }

    /// Mutate the attributes stored for the bare kind `kind`, creating an
    /// empty list when none exists yet.
    pub(crate) fn update_attr(
        mut self,
        kind: u16,
        update: impl FnOnce(&mut Vec<Nl80211Attr>),
    ) -> Self {
        update(self.attribute_map.entry(kind).or_default());
        self
    }

    /// Set the interface index (`NL80211_ATTR_IFINDEX`).
    pub fn if_index(self, if_index: u32) -> Self {
        self.replace(Nl80211Attr::IfIndex(if_index))
    }

    /// Set the SSID (`NL80211_ATTR_SSID`), replacing any previous SSID.
    pub fn ssid(self, ssid: Nl80211Ssid) -> Self {
        self.replace(Nl80211Attr::Ssid(ssid))
    }
}

/// Replace a nested attribute with the same bare kind, inserting it in
/// canonical order according to `rank`.
pub(crate) fn replace_nested_attr<A: Nla>(
    nested: &mut Vec<A>,
    attr: A,
    rank: impl Fn(&A) -> u8,
) {
    let kind = attr.kind_bare();
    nested.retain(|existing| existing.kind_bare() != kind);
    let new_rank = rank(&attr);
    let index = nested
        .iter()
        .position(|existing| rank(existing) > new_rank)
        .unwrap_or(nested.len());
    nested.insert(index, attr);
}

/// Remove all nested attributes matching the bare kind `kind`.
pub(crate) fn remove_nested_attr<A: Nla>(nested: &mut Vec<A>, kind: u16) {
    nested.retain(|existing| existing.kind_bare() != kind);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Nl80211Attr;

    #[test]
    fn ssid_replaces_existing_ssid() {
        let attrs = Nl80211AttrsBuilder::<()>::new()
            .ssid(Nl80211Ssid::new("first").unwrap())
            .ssid(Nl80211Ssid::new("second").unwrap())
            .build();

        assert_eq!(
            vec![Nl80211Attr::Ssid(Nl80211Ssid::new("second").unwrap())],
            attrs
        );
    }

    #[test]
    fn build_preserves_append_order_within_a_kind() {
        let mut builder = Nl80211AttrsBuilder::<()>::new();
        for index in 0..40 {
            builder = builder
                .append(Nl80211Attr::VendorId(index))
                .append(Nl80211Attr::VendorSubcmd(index));
        }
        let attrs = builder.build();

        let ids: Vec<u32> = attrs
            .iter()
            .filter_map(|attr| match attr {
                Nl80211Attr::VendorId(value) => Some(*value),
                _ => None,
            })
            .collect();
        let subcmds: Vec<u32> = attrs
            .iter()
            .filter_map(|attr| match attr {
                Nl80211Attr::VendorSubcmd(value) => Some(*value),
                _ => None,
            })
            .collect();

        let expected: Vec<u32> = (0..40).collect();
        assert_eq!(expected, ids);
        assert_eq!(expected, subcmds);
    }
}
