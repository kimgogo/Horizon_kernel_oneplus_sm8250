# Vendored SukiSU-Nova driver

Source: https://github.com/SukiSU-Nova/SukiSU-Nova, `builtin` branch,
commit `4bec532dd447e2852aa8932afa768255350c103a` (2026-11-16), `kernel/`
directory copied verbatim except for the local adaptations below.
`setup.sh` (upstream clone/pull integration script) is not vendored.

Manager pairing: package `com.sukisu.nova`, v3.0.0 line.
UAPI version: 6 (`KERNEL_SU_UAPI_VERSION` in `include/uapi/supercall.h`).
Driver version: 30691, full string `v3.0.0-4bec532d@builtin`.

Local adaptations:

- `Makefile`: upstream derives the driver version from the GitHub API and
  local git history at build time. Pinned deterministically instead
  (30691 = 30000 + 4692 pinned-HEAD commit count - 4001, upstream
  VERSION_BASE/VERSION_OFFSET at the pinned commit); no network at build.
- `Kconfig`: `CONFIG_KSU` and `CONFIG_KSU_SUSFS` default to `n` (upstream
  defaults both to `y`) so the driver is only enabled explicitly from the
  device defconfig, and SUSFS is never pulled in by default. SUSFS also
  requires its separate kernel-side core, which is not in this tree.
- `kernel_includes.h`: `<linux/static_call.h>` (5.10+) include guarded
  by version; nothing in the driver uses static calls on 4.19.
- `CONFIG_KPM` keeps its upstream default `n`; enabling it would select
  `KALLSYMS_ALL`.

Integration is by manual hooks in the core kernel (execveat, faccessat,
stat, reboot, vfs_read, newfstat return), per the non-SUSFS signatures of
this pinned driver. No kprobes, no SUSFS inline hooks.
