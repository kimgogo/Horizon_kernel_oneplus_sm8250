/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_REKERNEL_X_H
#define _LINUX_REKERNEL_X_H

#include <linux/types.h>

struct task_struct;

enum rkx_binder_type {
	RKX_BINDER_TRANSACTION = 1,
	RKX_BINDER_REPLY = 2,
	RKX_BINDER_FREE_BUFFER_FULL = 3,
};

#ifdef CONFIG_REKERNEL_X
bool rkx_is_frozen(struct task_struct *task);
void rkx_report_binder(int type, int oneway, int from_pid, unsigned int from_uid,
		       int target_pid, unsigned int target_uid, int code,
		       const char *rpc_name);
void rkx_report_signal(int sig, struct task_struct *dst);
int rkx_free_async_strategy(const char *rpc_name, int code);
#else
static inline bool rkx_is_frozen(struct task_struct *task) { return false; }
static inline void rkx_report_binder(int type, int oneway, int from_pid,
				     unsigned int from_uid, int target_pid,
				     unsigned int target_uid, int code,
				     const char *rpc_name) { }
static inline void rkx_report_signal(int sig, struct task_struct *dst) { }
static inline int rkx_free_async_strategy(const char *rpc_name, int code)
{ return 1; }
#endif

#endif
