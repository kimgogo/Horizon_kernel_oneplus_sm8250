/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_REKERNEL_X_H
#define _LINUX_REKERNEL_X_H

#include <linux/types.h>

struct task_struct;

/* binder event type (upstream myflavor/ReKernel-X v1.6 rkx.h) */
enum rkx_binder_type {
	RKX_BINDER_TRANSACTION = 1,
	RKX_BINDER_REPLY = 2,
	RKX_BINDER_FREE_BUFFER_FULL = 3,
};

/* free-async strategy (upstream rkx.h) */
enum rkx_free_async_strategy {
	RKX_FREE_ASYNC_SKIP = 1,	/* drop nothing */
	RKX_FREE_ASYNC_BY_CODE = 2,	/* code1 == code2 */
	RKX_FREE_ASYNC_BY_DATA = 3,	/* code1 == code2 && data1 == data2 */
};

#ifdef CONFIG_REKERNEL_X
/*
 * Two frozen predicates, deliberately separate:
 *  - rkx_is_frozen_report(): wide predicate for event reporting, so
 *    an unfreeze notification is not missed.
 *  - rkx_is_frozen_strict(): strict predicate (upstream
 *    rkx_frozen.c form) gating free-async drops, which destroy
 *    queued work.
 */
bool rkx_is_frozen_report(struct task_struct *task);
bool rkx_is_frozen_strict(struct task_struct *task);
void rkx_report_binder(int type, int oneway, int from_pid,
		       unsigned int from_uid, int target_pid,
		       unsigned int target_uid, int code,
		       const char *rpc_name);
void rkx_report_signal(int sig, struct task_struct *dst);
/* Resolved at enqueue time in binder; no rule defaults to BY_CODE. */
int rkx_free_async_strategy(const char *rpc_name, int code);
#else
static inline bool rkx_is_frozen_report(struct task_struct *task)
{ return false; }
static inline bool rkx_is_frozen_strict(struct task_struct *task)
{ return false; }
static inline void rkx_report_binder(int type, int oneway, int from_pid,
				     unsigned int from_uid, int target_pid,
				     unsigned int target_uid, int code,
				     const char *rpc_name) { }
static inline void rkx_report_signal(int sig, struct task_struct *dst) { }
static inline int rkx_free_async_strategy(const char *rpc_name, int code)
{ return RKX_FREE_ASYNC_SKIP; }
#endif

#endif
