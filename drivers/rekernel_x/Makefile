# SPDX-License-Identifier: GPL-2.0-only
rekernel_x-y := rkx_main.o rkx_genl.o rkx_legacy.o rkx_event.o \
		rkx_netuid.o rkx_free_async.o rkx_frozen.o rkx_netfilter.o

obj-$(CONFIG_REKERNEL_X) += rekernel_x.o

ccflags-y += -DRKX_VERSION=\"1.6\"
