# SPDX-License-Identifier: GPL-2.0-only
#
# Build identity, upstream kernel version/type and the hook mode banner.
# Included from kernel/Kbuild after MDIR is resolved.

REPO_OWNER  := shirkneko
REPO_NAME   := SukiSU
REPO_BRANCH := main

VERSION_BASE   := 30000
VERSION_OFFSET := 996

# Local pin (see VENDORED.md): deterministic identity, no build-time
# network or git probing. 35204 = 30000 + 4208 (main commit count at
# fetch time, upstream REPO_BRANCH=main formula) + 996, matching the
# v3.0.1 manager (35204-7). The vendored tree is builtin c776d8ab
# (2026-12-17), which predates the v3.0.1 tag (2026-12-21); the full
# string records that pairing honestly.
KSU_VERSION      := 35204
KSU_VERSION_FULL := v3.0.1-c776d8ab@builtin
$(info -- $(REPO_NAME) version: $(KSU_VERSION) [$(KSU_VERSION_FULL)])

CFLAGS_core/init.o += -DKSU_VERSION=$(KSU_VERSION)
CFLAGS_core/init.o += -DKSU_VERSION_FULL=\"$(KSU_VERSION_FULL)\"

KERNEL_VERSION := $(VERSION).$(PATCHLEVEL)
KERNEL_TYPE := Non-GKI
# Check for GKI 2.0 (5.10+ or 6.x+)
ifneq ($(shell test \( $(VERSION) -ge 5 -a $(PATCHLEVEL) -ge 10 \) -o $(VERSION) -ge 6; echo $$?),0)
# Check for GKI 1.0 (5.4)
ifeq ($(shell test $(VERSION)-$(PATCHLEVEL) = 5-4; echo $$?),0)
KERNEL_TYPE := GKI 1.0
endif
else
KERNEL_TYPE := GKI 2.0
endif
$(info -- KERNEL_VERSION: $(KERNEL_VERSION))
$(info -- KERNEL_TYPE: $(KERNEL_TYPE))

ifeq ($(CONFIG_KSU_SUSFS), y)
$(info -- $(REPO_NAME): using SUSFS_INLINE_HOOK)
else ifeq ($(CONFIG_KSU_HACK_ARM64_BRANCH_LINK), y)
$(info -- $(REPO_NAME): using ARM64_BRANCH_LINK)
else ifeq ($(CONFIG_KSU_TAMPER_SYSCALL_TABLE), y)
$(info -- $(REPO_NAME): using TAMPER_SYSCALL_TABLE)
else ifeq ($(CONFIG_KSU_KPROBES_KSUD), y)
$(info -- $(REPO_NAME): using KPROBES_KSUD)
else
$(info -- $(REPO_NAME): using Unknown)
endif
