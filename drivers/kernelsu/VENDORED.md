# Vendored SukiSU-Nova driver

Source: Forgejo `shirkneko/SukiSU` (git.nya.shirkneko.top:20003),
`builtin` branch, commit `c776d8abddc2e67a4cfed5f2b6acff0f6869ada1`
(2026-12-17), fetched 2026-12-24. `kernel/` copied verbatim except
local adaptations below and in the following commits on this branch.
Upstream `setup.sh` is vendored verbatim for provenance and is never
run; integration is the in-tree drivers/Makefile + drivers/Kconfig
wiring already in this tree.

Manager pairing: package `com.sukisu.nova`, v3.0.1 (35204-7).
UAPI version: 7 (`KERNEL_SU_UAPI_VERSION`).
Driver version: 35204, full string `v3.0.1-c776d8ab@builtin`.

Deviation, approved by David 2026-12-24: the vendored tree is the
`builtin` branch of 2026-12-17, which predates and is not contained
in the v3.0.1 tag (2026-12-21, main line, no legacy/compat layout).
The label claims UAPI7 pairing with the v3.0.1 manager, not tag
provenance. 35204 = 30000 + 4208 (main commit count at fetch time,
upstream's own REPO_BRANCH=main formula) + 996, matching the manager
number exactly. Upstream main kernel commits after the builtin tip
are not cherry-picked in this round (two already have equivalents in
builtin; the TIF-marks refactor touches main-only files absent from
this layout). Remove this deviation when upstream ships a builtin
tree at or past the paired release.

Build-pin adaptations in this commit:
- `kbuild-config/version.mk`: deterministic version pin (above); the
  upstream curl-to-Forgejo and git probes are deleted. No network at
  build time.
- `Kconfig`: `CONFIG_KSU` and `CONFIG_KPM` default to `n` (upstream
  `y`) so both are only enabled explicitly from kebab_defconfig.
  Upstream KPM help text kept.
- `include/uapi/`: upstream is a symlink to the repo-root `uapi/`,
  which breaks in-tree; the 7 headers (app_profile, extension,
  feature, manager, selinux, sulog, supercall) are materialized as
  real files from the same commit's repo-root `uapi/`.

Obsolete local deviations, removed because upstream now carries the
real function (removal conditions met, do not reapply):
- stop_machine sepolicy fix for <5.10: upstream legacy sepolicy now
  builds a private policydb copy and publishes via COW fastpath or
  security_load_policy(), no stop_machine.
- SUSFS sepolicy recording gate >=5.10: recording consumer now exists
  on 4.19 (feature/selinux_hide_susfs.c + fs/susfs.c sink); recording
  runs on 4.19.
- KSU_CAN_USE_KPM CONFIG_KPM-driven gate: upstream now enables KPM
  on >=3.10, including 4.19; upstream gate kept verbatim.

KP host (KPM correctly integrated, not degraded; David 2026-12-24):
- Source: Forgejo `shirkneko/SukiSU_KernelPatch_patch`, `main`
  commit `79f1460fbdb1607c9dc38ae8a90d0f7f090e8511` (2026-12-21,
  unreleased main, recorded decision; version file still 0.14.0 in
  both old and new host, do not relabel). Self-built kpimg injected
  into the kernel Image (KPM_INLINE form); no .kpm embedded, no .kpm
  loaded. Loading a .kpm needs separate approval.
- Toolchain: Arm GNU Toolchain 12.2.Rel1 aarch64-none-elf
  (tarball sha256
  62d66e0ad7bd7f2a183d236ee301a5c73c737c886c7944aa4f39415aab528daf),
  `make -C kernel TARGET_COMPILE=<...>/aarch64-none-elf- kpimg`;
  kptools from the same tree, host gcc, static. Only the kpimg and
  kptools targets are built; signing/payload tools are not part of
  the package flow.
- kpimg sha256
  b41d26e1a3540801ecbb84328045efc2c42aaeda7b7045d9914748550fe1c6af
  (378096B, compile time "07:15:36 Dec 24 2026" embedded via
  __TIME__/__DATE__, not byte-reproducible; hash is per-package
  record), empty superkey/root_key (inject with no -s/-S; empty is
  not open: auth rejects empty input and has no caller, APatch
  supercall/su/android_user installs are cut in the host), zero
  embedded .kpm.
- kptools sha256
  d6f7d65c08c9a31db24eedc680ca72819cc3f37b418d3fb35a6d345d8af984a5.
  Inject: `kptools -p -i Image -k kpimg -o oImage` (no -s); verify
  `-l` patched=true / extra num=0 and `-u` round-trip restore
  byte-identical to the pre-inject Image.
- Local kpimg fixes in kpimg-patches/, both still needed at
  79f1460f, remove when upstream merges equivalents (upstream kpimg
  without these CrashDumps on this device):
  - alias-disable.patch sha256
    d66dd87d10979a7e689294a4d0a3f011792cf613affbf6918ce09b8e8d167454
    (alias PTE change without TLBI corrupted copy_process on
    4.19/MODULES=n; carry is the kver<5.0 early return before the
    alias vmalloc, alias_pte stays 0).
  - restore_map.patch sha256
    aea89dba8f793814184bc6aee1043cc2d1074aed4c4f7d51f3eb5c56de0d7a73
    (rebased on the new upstream align_floor + per-page clip loop:
    CONT_PTE group prot flip + group-range TLBI mirroring
    modify_entry_kernel, plus the 1-3 byte copy tail upstream's
    4-byte loop drops).
- Host selinux_hide/avc_mode are off by dead caller (report_user_event
  has no caller); the policy-load capture hook
  (selinux_sepolicy_boot_init) is active and only captures/serializes
  policy blobs. Pre-flash: /data/adb/ap/config must be absent or carry
  no selinux_mode, and /data/adb/kpm contents recorded.
- Host-ready does not mean .kpm safe to load; config persistence
  across reboot, before-init availability and real COMMANDS catalog
  are unproven until a .kpm load test under separate approval.

Local carries (following commits on this branch; each cites the
audit #59 form, remove only when upstream reaches the same function):
- selinux_hide status page under SUSFS: this tree's SUSFS v2.4.0 has
  no fake_status consumer, so ksu_init_hook_sel_handle_status_ops_open()
  is also called in the SUSFS arm64 init branch. Removal condition:
  tree SUSFS serves fake_status itself.
- Hidden-type list: lsposed_file and adbroot registered alongside
  ksu/ksu_file (upstream comments adbroot out, lsposed_file absent).
  Removal condition: upstream registers both.
- transaction/validatetrans feeding: the poisoned full-length kernel
  copy is fed to stock via set_fs(KERNEL_DS) and stock's ret returned
  untouched; allocation/copy failure feeds a must-fault pointer
  (fail-closed), never the original user buffer. PAIR queries require
  a decimal class token before filtering; /user filters only the
  context token, never the username. Upstream filter, timing work,
  seqno rewrite and poison spelling kept. Removal condition: upstream
  adopts kernel-copy feeding with fail-closed behaviour.
- adb_root SUSFS entry: exact paths /apex/com.android.adbd/bin/adbd
  and /system/bin/adbd (Havoc-OS Android 11) behind an euid 0/2000
  gate, narrower than upstream by design. Removal condition: upstream
  matches exact paths with the euid gate.
- NOPRINTK narrowed to info level (notice/info/debug/devel);
  pr_warn/pr_err/printk kept so sepolicy/KPM failures stay visible.
  Removal condition: upstream narrows NOPRINTK the same way.
- Seccomp filter mode via managed mark (separate commit, local
  redesign 07e9bd1ce adapted): manager/root-allowed tasks keep their
  seccomp filter; TIF_KSU_MANAGED mark plus UID recheck identifies
  managed tasks, selinux_hide exempts them at every gate site,
  escape_to_root still disables seccomp for the root shell, manager
  reboot magic gets the narrow bypass in kernel/seccomp.c (already
  in tree). Removal condition: upstream keeps filter mode with an
  equivalent managed-task identification.
