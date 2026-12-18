# Vendored ReKernel-X (phase3 align stage5)

Source: https://github.com/myflavor/ReKernel-X, v1.6 tip
`8c217319` (`LKM-Source/`). The previous single-file local
implementation (`rekernel_x.c`) is deleted wholesale and rewritten
in the upstream split: `rkx_genl.c`, `rkx_free_async.c`,
`rkx_frozen.c`, `rkx_netfilter.c`, `rkx_netuid.c`, `rkx_log.h`,
plus `rkx_main.c`/`rkx_event.c` for the built-in entry/reporters
and `rkx_legacy.c` for the local superset below. Protocol constants
(cmd/attr numbers, family `rekernel_x2` v1, group `events`,
strategies 1/2/3, event/binder types, 140-byte token, parcel offset
16) are aligned item-by-item with upstream `rkx.h`.

Not ported: upstream vendor-hook/kprobe reporters
(`rkx_binder.c`, `rkx_signal.c`, `rkx_binder_kp.c`,
`rkx_binder_alloc.c`) — the built-in wiring points already exist in
`drivers/android/binder.c` and `kernel/signal.c`, including the
free-buffer-full report. 4.19 adaptation: genl policy is per-op
(`genl_family.policy` does not exist yet), same validation.

Local superset / deviations retained and registered:
- Legacy Freezer transport (`rkx_legacy.c`): raw netlink unit
  22..25, unicast port 100, ASCII payload, `/proc/rekernel/<unit>`.
  Upstream ships genl only.
- Command gate: genl and legacy commands require uid 0 or
  <= 2000 (`RKX_MAX_SYSTEM_UID`). The multicast group itself has no
  `cap_sys_admin`, aligning with upstream (previously set locally).
- Monitored/app uid gate: network events and legacy monitor
  commands only apply to uids >= 10000 (`RKX_MIN_APP_UID`); binder
  reporting keeps its existing uid gates in binder.c.
- Event rate limiting in `rkx_event.c` (local hardening; sync
  binder/signal path gets a higher burst).
- No-rule free-async default is BY_CODE (retained semantics).
- Frozen predicates split by name: `rkx_is_frozen_strict()`
  (upstream `rkx_frozen.c` form) gates free-async drops;
  `rkx_is_frozen_report()` (wider) is reporting-only.
