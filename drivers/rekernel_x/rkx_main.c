/*
 * Copyright (c) 2026 myflavor <admin@myflv.cn>. All rights reserved.
 * Based on Re-Kernel project by nep_timeline@outlook.com.
 * File: rkx_main.c — built-in entry & transport wiring.
 *
 * Upstream rkx.c registers vendor-hook/kprobe reporters; here the
 * binder/signal wiring points are built into binder.c/signal.c, so
 * init only brings up the transports and netfilter hooks.  The log
 * reports each transport as it actually registered; events dispatch
 * only if at least one transport is really available.
 */

#include "rkx_log.h"
#include "rkx.h"
#include <linux/printk.h>
#include <linux/module.h>
#include <linux/init.h>

static int __init rkx_init(void)
{
	int legacy_ret, genl_ret, nf_ret;

	rkx_log_info("starting...\n");
	rkx_log_info("Version %s |  by myflavor, Sakion Team\n", RKX_VERSION);

	rkx_init_net_uid();
	rkx_init_free_async();

	legacy_ret = rkx_register_legacy();
	genl_ret = rkx_register_genl();
	nf_ret = rkx_register_netfilter();
	if (nf_ret != RKX_SUCCESS)
		rkx_log_warn("netfilter hooks unavailable\n");

	rkx_log_info("legacy unit transport %s, genl %s %s, nf hooks %s\n",
		     legacy_ret == RKX_SUCCESS ? "ready" : "unavailable",
		     RKX_GENL_FAMILY_NAME,
		     genl_ret == RKX_SUCCESS ? "ready" : "unavailable",
		     nf_ret == RKX_SUCCESS ? "ready" : "unavailable");
	return 0;
}
late_initcall(rkx_init);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("ReKernel/ReKernel-X tombstone event reporting");
