# TODO

No outstanding tasks.

## Notes

- Configurations whose netlink attribute does not fit in the 64 KiB NLA
  limit are rejected with `ErrorKind::InvalidInput`; the modeled nl80211
  commands do not accept configurations split over multiple messages.
