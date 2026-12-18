# Vendored SukiSU-Nova driver (phase3 align stage1)

Source: https://github.com/SukiSU-Nova/SukiSU-Nova, `builtin-new` branch,
commit `5a3ec4145059ed2c4f22c70a16a28a616e104c33` (2026-11-16),
fetched 2026-12-18. `kernel/` copied verbatim except local adaptations
below. Upstream `setup.sh` is not used for integration.

Manager pairing: package `com.sukisu.nova`, v3.0.0.
UAPI version: 6 (`KERNEL_SU_UAPI_VERSION`).
Driver version: 30686, full string `v3.0.0-5a3ec414@builtin-new`.
30686 = 30000 + 4687 (commit count of vendored builtin-new HEAD,
GitHub API at fetch time) - 4001, per upstream VERSION_BASE/VERSION_OFFSET.
Note: upstream Makefile derives the count from the `main` branch over the
network; the GitHub mirror's main count (4008) does not describe the
vendored builtin-new tree, so the vendored branch count is used instead,
matching the previous vendor precedent. No network at build time.

Local adaptations:
- `Makefile`: deterministic driver version (above), no git/network probing.
- `Kconfig`: `CONFIG_KSU` defaults to `n` (upstream `y`) so the driver is
  only enabled explicitly from kebab_defconfig. `CONFIG_KSU_SUSFS` already
  defaults to `n` upstream at this commit.
- `selinux/rules.c`: stop_machine sepolicy fix for <5.10 (separate commit).

Stage1 config: LSM security hooks + ARM64 branch-link sucompat;
SUSFS/KPM/BBG/NoMount/ReKernel/MEMCG off.

- align stage4 deviation: SUSFS sepolicy recording hooks gated to >=5.10
  (4.19 apply_kernelsu_rules runs under stop_machine, selinux_hide
  consumer is >=5.10 only). Remove gate when consumer exists on 4.19.
- align stage8 deviation: KSU_CAN_USE_KPM gate changed from upstream
  >=5.10 to CONFIG_KPM-driven so the KPM bridge builds on 4.19
  (bridge code already has pre-5.0 compat branches). CONFIG_KPM=y
  selects KALLSYMS_ALL (symbol surface cost accepted by David
  2026-12-18). KP host: ShirkNeko/SukiSU_KernelPatch_patch HEAD
  1c5b608916357ac86a94cc736e235db1fac4a29d (unreleased ABI2,
  accepted by David), kpimg built with Arm GNU Toolchain
  12.2.Rel1 aarch64-none-elf, injected with kptools from same tree.
  Remove deviation if upstream enables KPM below 5.10.
