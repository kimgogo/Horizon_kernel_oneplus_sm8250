/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Event core: reporters called from the built-in binder/signal
 * wiring, dispatched to both transports (legacy superset + genl).
 * Upstream registers vendor-hook/kprobe reporters instead; the
 * built-in wiring points already exist in binder.c/signal.c.
 *
 * Local hardening (registered in VENDORED.md): event rate limiting.
 * Sync binder and signal events use a higher burst so unfreeze
 * notifications are not dropped.
 */

#include "rkx_log.h"
#include "rkx.h"
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/ratelimit.h>
#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/string.h>

static DEFINE_RATELIMIT_STATE(rkx_ratelimit, HZ, 200);
static DEFINE_RATELIMIT_STATE(rkx_ratelimit_sync, HZ, 1000);

bool rkx_transport_ready(void)
{
	return rkx_legacy_ready() || rkx_genl_ready();
}

void rkx_dispatch_event(struct rkx_event *event, bool sync_path)
{
	if (!rkx_transport_ready())
		return;
	if (!__ratelimit(sync_path ? &rkx_ratelimit_sync : &rkx_ratelimit))
		return;
	rkx_legacy_dispatch(event);
	if (rkx_genl_ready())
		rkx_genl_send(event);
}

void rkx_report_binder(int type, int oneway, int from_pid,
		       unsigned int from_uid, int target_pid,
		       unsigned int target_uid, int code,
		       const char *rpc_name)
{
	struct rkx_event event = { .type = RKX_EVT_BINDER };

	event.u.binder.binder_type = type;
	event.u.binder.oneway = oneway;
	event.u.binder.from_pid = from_pid;
	event.u.binder.from_uid = from_uid;
	event.u.binder.target_pid = target_pid;
	event.u.binder.target_uid = target_uid;
	event.u.binder.code = code;
	if (rpc_name)
		strlcpy(event.u.binder.rpc_name, rpc_name,
			sizeof(event.u.binder.rpc_name));
	/* sync transactions/replies are the unfreeze-critical path */
	rkx_dispatch_event(&event, !oneway);
}
EXPORT_SYMBOL_GPL(rkx_report_binder);

void rkx_report_signal(int sig, struct task_struct *dst)
{
	struct rkx_event event = { .type = RKX_EVT_SIGNAL };

	event.u.signal.signal = sig;
	event.u.signal.killer_pid = task_tgid_nr(current);
	event.u.signal.killer_uid = __kuid_val(task_uid(current));
	event.u.signal.dst_pid = task_tgid_nr(dst);
	event.u.signal.dst_uid = __kuid_val(task_uid(dst));
	rkx_dispatch_event(&event, true);
}
EXPORT_SYMBOL_GPL(rkx_report_signal);
