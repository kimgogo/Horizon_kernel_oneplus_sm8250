/*
 * Copyright (c) 2026 myflavor <admin@myflv.cn>. All rights reserved.
 * Based on Re-Kernel project by nep_timeline@outlook.com.
 * File: rkx_frozen.c — frozen state predicates.
 *
 * rkx_is_frozen_strict() follows upstream rkx_frozen.c (4.19 arms of
 * its version checks) and gates free-async drops.
 * rkx_is_frozen_report() is the wider local predicate used only for
 * event reporting, so unfreeze notifications are not missed.  The
 * two are named separately on purpose: reporting may over-fire,
 * dropping queued transactions must not.
 */

#include "rkx_log.h"
#include "rkx.h"
#include <linux/printk.h>
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/freezer.h>
#include <linux/cgroup.h>
#include <linux/sched.h>
#include <linux/sched/jobctl.h>

bool rkx_is_frozen_strict(struct task_struct *task)
{
	if (!task)
		return false;
	if (cgroup_task_frozen(task) || cgroup_task_freeze(task))
		return true;
	if (!task->group_leader)
		return false;
	return frozen(task->group_leader) || freezing(task->group_leader);
}
EXPORT_SYMBOL_GPL(rkx_is_frozen_strict);

bool rkx_is_frozen_report(struct task_struct *task)
{
	struct task_struct *leader;

	if (!task)
		return false;
	if (cgroup_task_frozen(task) || cgroup_freezing(task))
		return true;
	if ((task->jobctl & JOBCTL_TRAP_FREEZE) ||
	    (task->state & __TASK_STOPPED))
		return true;
	leader = task->group_leader;
	if (leader && leader != task &&
	    (cgroup_task_frozen(leader) || cgroup_freezing(leader) ||
	     (leader->jobctl & JOBCTL_TRAP_FREEZE) ||
	     (leader->state & __TASK_STOPPED) ||
	     frozen(leader) || freezing(leader)))
		return true;
	return frozen(task) || freezing(task);
}
EXPORT_SYMBOL_GPL(rkx_is_frozen_report);
