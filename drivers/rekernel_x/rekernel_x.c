// SPDX-License-Identifier: GPL-2.0-only
/*
 * ReKernel / ReKernel-X tombstone event reporting (built-in, 4.19 port).
 *
 * Dual transport, one event core:
 *  - legacy Re:Kernel raw netlink (Freezer): first free unit 22..25,
 *    unicast to port 100, ASCII "type=...;" payload, /proc/rekernel/<unit>
 *  - ReKernel-X generic netlink (NoActive Pro): family "rekernel_x2"
 *    v1, multicast group "events", nested attrs; commands to add/del
 *    network-monitor uids and free-async rules.
 *
 * Hardening vs upstream: genl multicast requires CAP_SYS_ADMIN, genl
 * commands and legacy commands require uid 0 or <= 2000, events are
 * rate limited. Protocol constants follow myflavor/ReKernel-X and
 * Sakion-Team/Re-Kernel.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/list.h>
#include <linux/ratelimit.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/freezer.h>
#include <linux/cgroup.h>
#include <linux/sched.h>
#include <linux/sched/jobctl.h>
#include <linux/cred.h>
#include <linux/rekernel_x.h>
#include <net/sock.h>
#include <net/netlink.h>
#include <net/genetlink.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <net/ip.h>
#include <net/inet_hashtables.h>
#include <net/inet6_hashtables.h>
#include <net/tcp.h>
#include <net/ipv6.h>

#define RKX_LEGACY_MIN		22
#define RKX_LEGACY_MAX		26	/* exclusive: 22..25 */
#define RKX_USER_PORT		100
#define RKX_PACKET_SIZE		256
#define RKX_RPC_SIZE		140
#define RKX_MAX_SYSTEM_UID	2000
#define RKX_MIN_APP_UID		10000

enum rkx_genl_cmd {
	RKX_C_UNSPEC = 0,
	RKX_C_EVENT = 1,
	RKX_C_ADD_MONITOR_NET = 2,
	RKX_C_DEL_MONITOR_NET = 3,
	RKX_C_ADD_FREE_ASYNC = 4,
	RKX_C_DEL_FREE_ASYNC = 5,
	__RKX_C_MAX,
};
#define RKX_C_MAX (__RKX_C_MAX - 1)

enum rkx_genl_attr {
	RKX_A_UNSPEC = 0,
	RKX_A_EVENT = 1,
	RKX_A_BINDER = 10,
	RKX_A_BINDER_TYPE = 11,
	RKX_A_BINDER_ONEWAY = 12,
	RKX_A_BINDER_FROM_PID = 13,
	RKX_A_BINDER_FROM_UID = 14,
	RKX_A_BINDER_TARGET_PID = 15,
	RKX_A_BINDER_TARGET_UID = 16,
	RKX_A_BINDER_CODE = 17,
	RKX_A_BINDER_RPC_NAME = 18,
	RKX_A_SIGNAL = 20,
	RKX_A_SIGNAL_SIGNAL = 21,
	RKX_A_SIGNAL_KILLER_PID = 22,
	RKX_A_SIGNAL_KILLER_UID = 23,
	RKX_A_SIGNAL_DST_PID = 24,
	RKX_A_SIGNAL_DST_UID = 25,
	RKX_A_NETWORK = 30,
	RKX_A_NETWORK_PROTO = 31,
	RKX_A_NETWORK_TARGET_UID = 32,
	RKX_A_NETWORK_DATA_LEN = 33,
	RKX_A_UID = 40,
	RKX_A_FREE_ASYNC_STRATEGY = 41,
	RKX_A_FREE_ASYNC_RPC_NAME = 42,
	RKX_A_FREE_ASYNC_CODE = 43,
	__RKX_A_MAX = 49,
};
#define RKX_A_MAX __RKX_A_MAX

enum rkx_evt_type { RKX_EVT_BINDER = 1, RKX_EVT_SIGNAL, RKX_EVT_NETWORK };

struct rkx_event {
	u8 type;
	union {
		struct {
			u8 binder_type, oneway;
			s32 from_pid, target_pid, code;
			u32 from_uid, target_uid;
			char rpc_name[RKX_RPC_SIZE];
		} binder;
		struct {
			s32 signal, killer_pid, dst_pid;
			u32 killer_uid, dst_uid;
		} signal;
		struct {
			u8 proto;
			u32 target_uid;
			s32 data_len;
		} network;
	} u;
};

static struct sock *rkx_legacy_sock;
static int rkx_legacy_unit = -1;
static bool rkx_ready;

/* Global event rate limit: burst 200, refill 200/s. Sync binder and
 * signal events bypass so unfreeze notifications are not dropped. */
static DEFINE_RATELIMIT_STATE(rkx_ratelimit, HZ, 200);
static DEFINE_RATELIMIT_STATE(rkx_ratelimit_sync, HZ, 1000);
static bool rkx_genl_ready;

static bool rkx_caller_allowed(uid_t uid)
{
	return uid == 0 || uid <= RKX_MAX_SYSTEM_UID;
}

bool rkx_is_frozen(struct task_struct *task)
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
EXPORT_SYMBOL_GPL(rkx_is_frozen);

/* ---------- monitor-net uid set + free-async rules ---------- */
struct rkx_uid_node { struct list_head list; u32 uid; };
static LIST_HEAD(rkx_monitor_uids);
static DEFINE_SPINLOCK(rkx_monitor_lock);

static bool rkx_monitor_contains(u32 uid)
{
	struct rkx_uid_node *n;
	bool found = false;
	unsigned long flags;

	spin_lock_irqsave(&rkx_monitor_lock, flags);
	list_for_each_entry(n, &rkx_monitor_uids, list)
		if (n->uid == uid) { found = true; break; }
	spin_unlock_irqrestore(&rkx_monitor_lock, flags);
	return found;
}

static int rkx_monitor_add(u32 uid)
{
	struct rkx_uid_node *n;
	unsigned long flags;

	if (rkx_monitor_contains(uid))
		return 0;
	n = kmalloc(sizeof(*n), GFP_KERNEL);
	if (!n)
		return -ENOMEM;
	n->uid = uid;
	spin_lock_irqsave(&rkx_monitor_lock, flags);
	{
		struct rkx_uid_node *e;
		int cnt = 0;
		list_for_each_entry(e, &rkx_monitor_uids, list) {
			if (e->uid == uid) {
				spin_unlock_irqrestore(&rkx_monitor_lock, flags);
				kfree(n);
				return 0;
			}
			if (++cnt >= 1024) {
				spin_unlock_irqrestore(&rkx_monitor_lock, flags);
				kfree(n);
				return -ENOSPC;
			}
		}
	}
	list_add(&n->list, &rkx_monitor_uids);
	spin_unlock_irqrestore(&rkx_monitor_lock, flags);
	return 0;
}

static void rkx_monitor_del(u32 uid)
{
	struct rkx_uid_node *n, *tmp;
	unsigned long flags;

	spin_lock_irqsave(&rkx_monitor_lock, flags);
	list_for_each_entry_safe(n, tmp, &rkx_monitor_uids, list)
		if (n->uid == uid) { list_del(&n->list); kfree(n); break; }
	spin_unlock_irqrestore(&rkx_monitor_lock, flags);
}

struct rkx_fa_rule {
	struct list_head list;
	char rpc_name[RKX_RPC_SIZE];
	s32 code;
	u8 strategy;
};
static LIST_HEAD(rkx_fa_rules);
static DEFINE_SPINLOCK(rkx_fa_lock);

int rkx_free_async_strategy(const char *rpc_name, int code)
{
	struct rkx_fa_rule *r;
	/* BY_CODE=2 default with no matching rule; SKIP=1 drops
	 * nothing; BY_DATA=3 is not implemented in binder and
	 * degrades to SKIP there (counted/logged, never BY_CODE). */
	int strategy = 2;
	unsigned long flags;

	if (!rpc_name || !rpc_name[0])
		return strategy;
	spin_lock_irqsave(&rkx_fa_lock, flags);
	list_for_each_entry(r, &rkx_fa_rules, list) {
		if (strcmp(r->rpc_name, rpc_name))
			continue;
		if (r->code == code) { strategy = r->strategy; break; }
		if (r->code == -1)
			strategy = r->strategy;
	}
	spin_unlock_irqrestore(&rkx_fa_lock, flags);
	return strategy;
}
EXPORT_SYMBOL_GPL(rkx_free_async_strategy);

static int rkx_fa_add(const char *rpc, s32 code, u8 strategy)
{
	struct rkx_fa_rule *r;
	unsigned long flags;

	spin_lock_irqsave(&rkx_fa_lock, flags);
	list_for_each_entry(r, &rkx_fa_rules, list)
		if (r->code == code && !strcmp(r->rpc_name, rpc)) {
			r->strategy = strategy;
			spin_unlock_irqrestore(&rkx_fa_lock, flags);
			return 0;
		}
	spin_unlock_irqrestore(&rkx_fa_lock, flags);
	r = kzalloc(sizeof(*r), GFP_KERNEL);
	if (!r)
		return -ENOMEM;
	strlcpy(r->rpc_name, rpc, sizeof(r->rpc_name));
	r->code = code;
	r->strategy = strategy;
	spin_lock_irqsave(&rkx_fa_lock, flags);
	{
		struct rkx_fa_rule *e;
		int cnt = 0;
		list_for_each_entry(e, &rkx_fa_rules, list) {
			if (e->code == code && !strcmp(e->rpc_name, rpc)) {
				e->strategy = strategy;
				spin_unlock_irqrestore(&rkx_fa_lock, flags);
				kfree(r);
				return 0;
			}
			if (++cnt >= 256) {
				spin_unlock_irqrestore(&rkx_fa_lock, flags);
				kfree(r);
				return -ENOSPC;
			}
		}
	}
	list_add(&r->list, &rkx_fa_rules);
	spin_unlock_irqrestore(&rkx_fa_lock, flags);
	return 0;
}

static void rkx_fa_del(const char *rpc, s32 code)
{
	struct rkx_fa_rule *r, *tmp;
	unsigned long flags;

	spin_lock_irqsave(&rkx_fa_lock, flags);
	list_for_each_entry_safe(r, tmp, &rkx_fa_rules, list)
		if (r->code == code && !strcmp(r->rpc_name, rpc)) {
			list_del(&r->list);
			kfree(r);
			break;
		}
	spin_unlock_irqrestore(&rkx_fa_lock, flags);
}

/* ---------- legacy transport ---------- */
static void rkx_legacy_send(const char *msg, size_t len)
{
	struct sk_buff *skb;
	struct nlmsghdr *nlh;

	if (!rkx_legacy_sock)
		return;
	skb = nlmsg_new(len, GFP_ATOMIC);
	if (!skb)
		return;
	nlh = nlmsg_put(skb, 0, 0, rkx_legacy_unit, len, 0);
	if (!nlh) { kfree_skb(skb); return; }
	memcpy(nlmsg_data(nlh), msg, len);
	netlink_unicast(rkx_legacy_sock, skb, RKX_USER_PORT, MSG_DONTWAIT);
}

static void rkx_legacy_dispatch(struct rkx_event *evt)
{
	char buf[RKX_PACKET_SIZE];
	int len = 0;

	switch (evt->type) {
	case RKX_EVT_BINDER: {
		const char *bt = evt->u.binder.binder_type ==
			RKX_BINDER_REPLY ? "reply" :
			evt->u.binder.binder_type ==
			RKX_BINDER_FREE_BUFFER_FULL ? "free_buffer_full" :
			"transaction";
		if (evt->u.binder.oneway)
			len = snprintf(buf, sizeof(buf),
				"type=Binder,bindertype=%s,oneway=1,from_pid=%d,from=%u,target_pid=%d,target=%u,rpc_name=%s,code=%d;",
				bt, evt->u.binder.from_pid, evt->u.binder.from_uid,
				evt->u.binder.target_pid, evt->u.binder.target_uid,
				evt->u.binder.rpc_name, evt->u.binder.code);
		else
			len = snprintf(buf, sizeof(buf),
				"type=Binder,bindertype=%s,oneway=0,from_pid=%d,from=%u,target_pid=%d,target=%u;",
				bt, evt->u.binder.from_pid, evt->u.binder.from_uid,
				evt->u.binder.target_pid, evt->u.binder.target_uid);
		break;
	}
	case RKX_EVT_SIGNAL:
		len = snprintf(buf, sizeof(buf),
			"type=Signal,signal=%d,killer_pid=%d,killer=%u,dst_pid=%d,dst=%u;",
			evt->u.signal.signal, evt->u.signal.killer_pid,
			evt->u.signal.killer_uid, evt->u.signal.dst_pid,
			evt->u.signal.dst_uid);
		break;
	case RKX_EVT_NETWORK:
		len = snprintf(buf, sizeof(buf),
			"type=Network,target=%u,proto=ipv%d,data_len=%d;",
			evt->u.network.target_uid, evt->u.network.proto,
			evt->u.network.data_len);
		break;
	}
	if (len > 0)
		rkx_legacy_send(buf, min_t(size_t, len, sizeof(buf) - 1));
}

static void rkx_legacy_input(struct sk_buff *skb)
{
	struct nlmsghdr *nlh;
	void *data;
	int len;
	s32 cmd;

	if (!rkx_caller_allowed(__kuid_val(NETLINK_CB(skb).creds.uid)))
		return;
	if (skb->len < NLMSG_HDRLEN)
		return;
	nlh = nlmsg_hdr(skb);
	if (nlh->nlmsg_len < NLMSG_HDRLEN)
		return;
	len = min_t(int, nlmsg_len(nlh), skb->len - NLMSG_HDRLEN);
	data = nlmsg_data(nlh);
	if (len >= 12 && !memcmp(data, "#proc_remove", 12))
		return;
	if (len < (int)sizeof(s32))
		return;
	memcpy(&cmd, data, sizeof(cmd));
	if (cmd == 1)
		return;
	if (len >= 2 * (int)sizeof(s32)) {
		s32 uid_s;
		memcpy(&uid_s, (char *)data + sizeof(s32), sizeof(uid_s));
		if (uid_s < RKX_MIN_APP_UID)
			return;
		if (cmd == 2)
			rkx_monitor_add(uid_s);
		else if (cmd == 3)
			rkx_monitor_del(uid_s);
	}
}

/* ---------- genl transport ---------- */
static const struct nla_policy rkx_genl_policy[RKX_A_MAX + 1] = {
	[RKX_A_EVENT] = { .type = NLA_NESTED },
	[RKX_A_UID] = { .type = NLA_U32 },
	[RKX_A_FREE_ASYNC_STRATEGY] = { .type = NLA_U8 },
	[RKX_A_FREE_ASYNC_RPC_NAME] = { .type = NLA_NUL_STRING, .len = 139 },
	[RKX_A_FREE_ASYNC_CODE] = { .type = NLA_S32 },
};

static int rkx_genl_doit(struct sk_buff *skb, struct genl_info *info)
{
	if (!rkx_caller_allowed(__kuid_val(NETLINK_CB(skb).creds.uid)))
		return -EPERM;
	switch (info->genlhdr->cmd) {
	case RKX_C_ADD_MONITOR_NET:
		if (!info->attrs[RKX_A_UID]) return -EINVAL;
		return rkx_monitor_add(nla_get_u32(info->attrs[RKX_A_UID]));
	case RKX_C_DEL_MONITOR_NET:
		if (!info->attrs[RKX_A_UID]) return -EINVAL;
		rkx_monitor_del(nla_get_u32(info->attrs[RKX_A_UID]));
		return 0;
	case RKX_C_ADD_FREE_ASYNC: {
		const char *rpc;
		s32 code;
		u8 strategy;
		if (!info->attrs[RKX_A_FREE_ASYNC_RPC_NAME] ||
		    !info->attrs[RKX_A_FREE_ASYNC_CODE] ||
		    !info->attrs[RKX_A_FREE_ASYNC_STRATEGY])
			return -EINVAL;
		rpc = nla_data(info->attrs[RKX_A_FREE_ASYNC_RPC_NAME]);
		code = nla_get_s32(info->attrs[RKX_A_FREE_ASYNC_CODE]);
		strategy = nla_get_u8(info->attrs[RKX_A_FREE_ASYNC_STRATEGY]);
		if (!rpc[0] || strlen(rpc) >= RKX_RPC_SIZE || code < -1 ||
		    strategy < 1 || strategy > 3)
			return -EINVAL;
		return rkx_fa_add(rpc, code, strategy);
	}
	case RKX_C_DEL_FREE_ASYNC:
		if (!info->attrs[RKX_A_FREE_ASYNC_RPC_NAME] ||
		    !info->attrs[RKX_A_FREE_ASYNC_CODE])
			return -EINVAL;
		rkx_fa_del(nla_data(info->attrs[RKX_A_FREE_ASYNC_RPC_NAME]),
			   nla_get_s32(info->attrs[RKX_A_FREE_ASYNC_CODE]));
		return 0;
	}
	return -EINVAL;
}

static const struct genl_ops rkx_genl_ops[] = {
	{ .cmd = RKX_C_ADD_MONITOR_NET, .policy = rkx_genl_policy,
	  .doit = rkx_genl_doit },
	{ .cmd = RKX_C_DEL_MONITOR_NET, .policy = rkx_genl_policy,
	  .doit = rkx_genl_doit },
	{ .cmd = RKX_C_ADD_FREE_ASYNC, .policy = rkx_genl_policy,
	  .doit = rkx_genl_doit },
	{ .cmd = RKX_C_DEL_FREE_ASYNC, .policy = rkx_genl_policy,
	  .doit = rkx_genl_doit },
};

static const struct genl_multicast_group rkx_mcgrps[] = {
	{ .name = "events", .cap_sys_admin = 1 },
};

static struct genl_family rkx_genl_family = {
	.name = "rekernel_x2",
	.version = 1,
	.maxattr = RKX_A_MAX,
	.ops = rkx_genl_ops,
	.n_ops = ARRAY_SIZE(rkx_genl_ops),
	.mcgrps = rkx_mcgrps,
	.n_mcgrps = ARRAY_SIZE(rkx_mcgrps),
};

static void rkx_genl_dispatch(struct rkx_event *evt)
{
	struct sk_buff *skb;
	void *hdr;
	struct nlattr *outer, *inner;
	int ret;

	skb = genlmsg_new(nla_total_size(256), GFP_ATOMIC);
	if (!skb)
		return;
	hdr = genlmsg_put(skb, 0, 0, &rkx_genl_family, 0, RKX_C_EVENT);
	if (!hdr) { kfree_skb(skb); return; }
	outer = nla_nest_start(skb, RKX_A_EVENT);
	if (!outer) goto err;
	switch (evt->type) {
	case RKX_EVT_BINDER:
		inner = nla_nest_start(skb, RKX_A_BINDER);
		if (!inner) goto err;
		if (nla_put_s32(skb, RKX_A_BINDER_TYPE, evt->u.binder.binder_type) ||
		    nla_put_s32(skb, RKX_A_BINDER_ONEWAY, evt->u.binder.oneway) ||
		    nla_put_s32(skb, RKX_A_BINDER_FROM_PID, evt->u.binder.from_pid) ||
		    nla_put_s32(skb, RKX_A_BINDER_FROM_UID, evt->u.binder.from_uid) ||
		    nla_put_s32(skb, RKX_A_BINDER_TARGET_PID, evt->u.binder.target_pid) ||
		    nla_put_s32(skb, RKX_A_BINDER_TARGET_UID, evt->u.binder.target_uid) ||
		    nla_put_s32(skb, RKX_A_BINDER_CODE, evt->u.binder.code) ||
		    nla_put_string(skb, RKX_A_BINDER_RPC_NAME, evt->u.binder.rpc_name))
			goto err;
		nla_nest_end(skb, inner);
		break;
	case RKX_EVT_SIGNAL:
		inner = nla_nest_start(skb, RKX_A_SIGNAL);
		if (!inner) goto err;
		if (nla_put_s32(skb, RKX_A_SIGNAL_SIGNAL, evt->u.signal.signal) ||
		    nla_put_s32(skb, RKX_A_SIGNAL_KILLER_PID, evt->u.signal.killer_pid) ||
		    nla_put_s32(skb, RKX_A_SIGNAL_KILLER_UID, evt->u.signal.killer_uid) ||
		    nla_put_s32(skb, RKX_A_SIGNAL_DST_PID, evt->u.signal.dst_pid) ||
		    nla_put_s32(skb, RKX_A_SIGNAL_DST_UID, evt->u.signal.dst_uid))
			goto err;
		nla_nest_end(skb, inner);
		break;
	case RKX_EVT_NETWORK:
		inner = nla_nest_start(skb, RKX_A_NETWORK);
		if (!inner) goto err;
		if (nla_put_s32(skb, RKX_A_NETWORK_PROTO, evt->u.network.proto) ||
		    nla_put_s32(skb, RKX_A_NETWORK_TARGET_UID, evt->u.network.target_uid) ||
		    nla_put_s32(skb, RKX_A_NETWORK_DATA_LEN, evt->u.network.data_len))
			goto err;
		nla_nest_end(skb, inner);
		break;
	default:
		goto err;
	}
	nla_nest_end(skb, outer);
	genlmsg_end(skb, hdr);
	ret = genlmsg_multicast(&rkx_genl_family, skb, 0, 0, GFP_ATOMIC);
	(void)ret; /* -ESRCH: no listener, fine */
	return;
err:
	kfree_skb(skb);
}

static void rkx_dispatch(struct rkx_event *evt, bool bypass_ratelimit)
{
	if (!rkx_ready)
		return;
	if (!__ratelimit(bypass_ratelimit ? &rkx_ratelimit_sync :
			 &rkx_ratelimit))
		return;
	rkx_legacy_dispatch(evt);
	if (rkx_genl_ready)
		rkx_genl_dispatch(evt);
}

/* ---------- reporters (called from binder/signal hooks) ---------- */
void rkx_report_binder(int type, int oneway, int from_pid, unsigned int from_uid,
		       int target_pid, unsigned int target_uid, int code,
		       const char *rpc_name)
{
	struct rkx_event evt = { .type = RKX_EVT_BINDER };

	evt.u.binder.binder_type = type;
	evt.u.binder.oneway = oneway;
	evt.u.binder.from_pid = from_pid;
	evt.u.binder.from_uid = from_uid;
	evt.u.binder.target_pid = target_pid;
	evt.u.binder.target_uid = target_uid;
	evt.u.binder.code = code;
	if (rpc_name)
		strlcpy(evt.u.binder.rpc_name, rpc_name,
			sizeof(evt.u.binder.rpc_name));
	/* sync transactions/replies are the unfreeze-critical path */
	rkx_dispatch(&evt, !oneway);
}
EXPORT_SYMBOL_GPL(rkx_report_binder);

void rkx_report_signal(int sig, struct task_struct *dst)
{
	struct rkx_event evt = { .type = RKX_EVT_SIGNAL };

	evt.u.signal.signal = sig;
	evt.u.signal.killer_pid = task_tgid_nr(current);
	evt.u.signal.killer_uid = __kuid_val(task_uid(current));
	evt.u.signal.dst_pid = task_tgid_nr(dst);
	evt.u.signal.dst_uid = __kuid_val(task_uid(dst));
	rkx_dispatch(&evt, true);
}
EXPORT_SYMBOL_GPL(rkx_report_signal);

/* ---------- netfilter network events ---------- */
static unsigned int rkx_nf_hook(void *priv, struct sk_buff *skb,
				const struct nf_hook_state *state)
{
	struct tcphdr *th, _th;
	struct sock *sk = NULL;
	u32 uid;
	int data_len, proto, thoff;
	struct rkx_event evt = { .type = RKX_EVT_NETWORK };

	if (state->pf == NFPROTO_IPV4) {
		const struct iphdr *iph = ip_hdr(skb);
		if (iph->protocol != IPPROTO_TCP)
			return NF_ACCEPT;
		proto = 4;
		thoff = ip_hdrlen(skb);
		th = skb_header_pointer(skb, thoff, sizeof(_th), &_th);
		if (!th)
			return NF_ACCEPT;
		data_len = ntohs(iph->tot_len) - thoff - (th->doff << 2);
		{
			bool refcounted;
			rcu_read_lock();
			sk = __inet_lookup(state->net, &tcp_hashinfo, skb,
				thoff, iph->saddr, th->source, iph->daddr,
				th->dest, inet_iif(skb), 0, &refcounted);
			if (sk && !refcounted) {
				uid = __kuid_val(sk->sk_uid);
				if (th->doff >= 5 && uid >= RKX_MIN_APP_UID &&
				    rkx_monitor_contains(uid) &&
				    (data_len > 0 || th->syn || th->fin ||
				     th->rst)) {
					evt.u.network.proto = proto;
					evt.u.network.target_uid = uid;
					evt.u.network.data_len = data_len;
					rkx_dispatch(&evt, false);
				}
				rcu_read_unlock();
				return NF_ACCEPT;
			}
			rcu_read_unlock();
		}
	} else if (state->pf == NFPROTO_IPV6) {
		const struct ipv6hdr *ip6h = ipv6_hdr(skb);
		__be16 frag_off;
		u8 nexthdr = ip6h->nexthdr;
		int off = ipv6_skip_exthdr(skb, sizeof(*ip6h), &nexthdr,
					   &frag_off);
		if (off < 0 || nexthdr != IPPROTO_TCP)
			return NF_ACCEPT;
		proto = 6;
		thoff = off;
		th = skb_header_pointer(skb, thoff, sizeof(_th), &_th);
		if (!th)
			return NF_ACCEPT;
		data_len = ntohs(ip6h->payload_len) -
			(thoff - sizeof(*ip6h)) - (th->doff << 2);
		{
			bool refcounted;
			rcu_read_lock();
			sk = __inet6_lookup(state->net, &tcp_hashinfo, skb,
				thoff, &ip6h->saddr, th->source, &ip6h->daddr,
				ntohs(th->dest), inet6_iif(skb), 0,
				&refcounted);
			/* listener sockets are not refcounted */
			if (sk && !refcounted) {
				uid = __kuid_val(sk->sk_uid);
				if (th->doff >= 5 && uid >= RKX_MIN_APP_UID &&
				    rkx_monitor_contains(uid)) {
					evt.u.network.proto = proto;
					evt.u.network.target_uid = uid;
					evt.u.network.data_len = data_len;
					if (data_len > 0 || th->syn ||
					    th->fin || th->rst)
						rkx_dispatch(&evt, false);
				}
				rcu_read_unlock();
				return NF_ACCEPT;
			}
			rcu_read_unlock();
		}
	} else {
		return NF_ACCEPT;
	}
	if (!sk)
		return NF_ACCEPT;
	uid = __kuid_val(sk->sk_uid);
	sock_put(sk);
	if (th->doff < 5 || uid < RKX_MIN_APP_UID ||
	    !rkx_monitor_contains(uid))
		return NF_ACCEPT;
	if (data_len <= 0 && !th->syn && !th->fin && !th->rst)
		return NF_ACCEPT;
	evt.u.network.proto = proto;
	evt.u.network.target_uid = uid;
	evt.u.network.data_len = data_len;
	rkx_dispatch(&evt, false);
	return NF_ACCEPT;
}

static struct nf_hook_ops rkx_nf_ops[] = {
	{
		.hook = rkx_nf_hook,
		.pf = NFPROTO_IPV4,
		.hooknum = NF_INET_LOCAL_IN,
		.priority = NF_IP_PRI_SELINUX_LAST + 1,
	},
	{
		.hook = rkx_nf_hook,
		.pf = NFPROTO_IPV6,
		.hooknum = NF_INET_LOCAL_IN,
		.priority = NF_IP6_PRI_SELINUX_LAST + 1,
	},
};

/* ---------- /proc/rekernel/<unit> discovery ---------- */
static int rkx_proc_show(struct seq_file *m, void *v)
{
	seq_printf(m, "%d\n", rkx_legacy_unit);
	return 0;
}
static int rkx_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, rkx_proc_show, NULL);
}
static const struct file_operations rkx_proc_fops = {
	.owner = THIS_MODULE,
	.open = rkx_proc_open,
	.read = seq_read,
	.llseek = seq_lseek,
	.release = single_release,
};

static int __init rkx_init(void)
{
	struct netlink_kernel_cfg cfg = { .input = rkx_legacy_input };
	struct proc_dir_entry *dir;
	char name[8];
	int unit, genl_ret, nf_ret;

	for (unit = RKX_LEGACY_MIN; unit < RKX_LEGACY_MAX; unit++) {
		rkx_legacy_sock = netlink_kernel_create(&init_net, unit, &cfg);
		if (rkx_legacy_sock) {
			rkx_legacy_unit = unit;
			break;
		}
	}
	if (!rkx_legacy_sock)
		pr_warn("rekernel_x: no free legacy netlink unit 22..25\n");

	genl_ret = genl_register_family(&rkx_genl_family);
	if (genl_ret)
		pr_warn("rekernel_x: genl register failed %d\n", genl_ret);
	else
		rkx_genl_ready = true;

	nf_ret = nf_register_net_hooks(&init_net, rkx_nf_ops,
				       ARRAY_SIZE(rkx_nf_ops));
	if (nf_ret)
		pr_warn("rekernel_x: nf hooks failed %d\n", nf_ret);

	if (rkx_legacy_sock) {
		dir = proc_mkdir("rekernel", NULL);
		if (dir) {
			snprintf(name, sizeof(name), "%d", rkx_legacy_unit);
			proc_create(name, 0644, dir, &rkx_proc_fops);
		}
	}
	/* Report only what actually came up: a "ready" log line is
	 * not proof if registration failed above.  Events dispatch
	 * only if at least one transport is really available. */
	rkx_ready = rkx_legacy_sock || rkx_genl_ready;
	pr_info("rekernel_x: legacy unit %d (%s), genl rekernel_x2 %s, nf hooks %s\n",
		rkx_legacy_unit,
		rkx_legacy_sock ? "ready" : "unavailable",
		rkx_genl_ready ? "ready" : "unavailable",
		nf_ret ? "unavailable" : "ready");
	return 0;
}
late_initcall(rkx_init);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("ReKernel/ReKernel-X tombstone event reporting");
