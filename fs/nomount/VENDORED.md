# Vendored NoMount kernel part

Source: https://github.com/maxsteeel/NoMount, tag `v2.4.0`,
commit `950d2ca6193d26fcd460e39397c31758e04d06ae`, `kernel/src/`
copied verbatim to `fs/nomount/` plus `kernel/LICENSE`.
Protocol version 24 (`NOMOUNT_BASE_VERSION "24"`), paired with the
installed v2.4.0 metamodule userspace (enablement is a separate
userspace step).

Local deviations:
- `Kconfig`: `CONFIG_NOMOUNT` defaults to `n` (upstream `y`) so it is
  enabled only explicitly from kebab_defconfig.
- `Makefile`: dropped `-O3 -fno-stack-protector` from ccflags.
  The upstream getattr request-mask probe is kept verbatim.
- `nomount.h`: `nm_debug`/`nm_info` logging macros made no-op
  (info-level log cleanup); error logging kept.

No local VFS wiring: integration is only `fs/Kconfig` source,
`fs/Makefile` obj and the defconfig line (separate commits).
`nm_key_preparse()` returning `-ECANCELED` after the CAP_SYS_ADMIN
check is upstream design (payload processed via the keyring side
channel), not a bug to fix.
