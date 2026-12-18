# Vendored: Baseband-guard (BBG)

- Upstream repo: https://github.com/vc-teahouse/Baseband-guard
- Branch: main
- Commit: 48d9fdea643bcb41d204541400e9d8656b97a54f
- Upstream commit date: 2026-11-23
- Vendored: 2026-12-18 (phase3 align stage2)

Real files only: setup.sh, docs/, .github/ and sepatch.txt are not
vendored (sepatch.txt content is applied to security/selinux/Makefile).
LICENSE kept. All vendored sources verbatim upstream, including
tracing/kernel_compat.h and the allowlist in blkdev_helper.c.

Local Makefile deviation only: upstream git-based version lookup and
shallow-fetch removed; COMMIT_SHA := 48d9fdea and REPO_LINK hardcoded.
Upstream compatibility probes (file_ioctl_compat, selinux_state,
selinux_cred, block device API, DEFINE_LSM/CONFIG_LSM check) kept
verbatim. This 4.19 tree has no DEFINE_LSM and no CONFIG_LSM symbol,
so BBG registers via security_initcall; do not add CONFIG_LSM.

Wiring: security/Kconfig sources this Kconfig before endmenu;
security/Makefile appends obj-$(CONFIG_BBG) += baseband-guard/ at the
very end (file_permission hook list order); SELinux objsec.h carries
bbg_cred + bbg_tracing.h (real copy of tracing/tracing.h) and
security/selinux/Makefile carries the DEFINE_LSM probe, same as old
stage6 commit 683d8e421.

Local deviation (stage2-fix): tracing/tracing.c SID resolution caches
only on success and retries failed lookups on next execve. Upstream
48d9fdea caches -EINVAL permanently; ksu/magisk domains are injected
after policy load, so the first execve poisoned the cache and BBG
never marked root processes (upstream issue #89, unfixed on main).
Drop this deviation when upstream merges an equivalent fix.
