/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Local superset transport: legacy Re:Kernel raw netlink (Freezer).
 * First free unit 22..25, unicast to port 100, ASCII "type=...;"
 * payload, /proc/rekernel/<unit> discovery.  Upstream ReKernel-X
 * ships only the generic-netlink transport; this legacy unit is
 * retained so Freezer-style daemons keep working (VENDORED.md).
 *
 * Local deviations retained: commands require uid 0 or <= 2000,
 * monitored uids must be >= RKX_MIN_APP_UID (10000).
 */

#include "rkx_log.h"
#include "rkx.h"
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include <net/sock.h>
#include <net/netlink.h>

#define RKX_LEGACY_MIN		22
#define RKX_LEGACY_MAX		26	/* exclusive: 22..25 */
#define RKX_USER_PORT		100
#define RKX_PACKET_SIZE		256

static struct sock *rkx_legacy_sock;
static int rkx_legacy_unit = -1;

bool rkx_legacy_ready(void)
{
	return rkx_legacy_sock != NULL;
}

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
	if (!nlh) {
		kfree_skb(skb);
		return;
	}
	memcpy(nlmsg_data(nlh), msg, len);
	netlink_unicast(rkx_legacy_sock, skb, RKX_USER_PORT, MSG_DONTWAIT);
}

void rkx_legacy_dispatch(struct rkx_event *event)
{
	char buf[RKX_PACKET_SIZE];
	int len = 0;

	switch (event->type) {
	case RKX_EVT_BINDER: {
		const char *bt = event->u.binder.binder_type ==
			RKX_BINDER_REPLY ? "reply" :
			event->u.binder.binder_type ==
			RKX_BINDER_FREE_BUFFER_FULL ? "free_buffer_full" :
			"transaction";

		if (event->u.binder.oneway)
			len = snprintf(buf, sizeof(buf),
				"type=Binder,bindertype=%s,oneway=1,from_pid=%d,from=%u,target_pid=%d,target=%u,rpc_name=%s,code=%d;",
				bt, event->u.binder.from_pid,
				event->u.binder.from_uid,
				event->u.binder.target_pid,
				event->u.binder.target_uid,
				event->u.binder.rpc_name,
				event->u.binder.code);
		else
			len = snprintf(buf, sizeof(buf),
				"type=Binder,bindertype=%s,oneway=0,from_pid=%d,from=%u,target_pid=%d,target=%u;",
				bt, event->u.binder.from_pid,
				event->u.binder.from_uid,
				event->u.binder.target_pid,
				event->u.binder.target_uid);
		break;
	}
	case RKX_EVT_SIGNAL:
		len = snprintf(buf, sizeof(buf),
			"type=Signal,signal=%d,killer_pid=%d,killer=%u,dst_pid=%d,dst=%u;",
			event->u.signal.signal, event->u.signal.killer_pid,
			event->u.signal.killer_uid, event->u.signal.dst_pid,
			event->u.signal.dst_uid);
		break;
	case RKX_EVT_NETWORK:
		len = snprintf(buf, sizeof(buf),
			"type=Network,target=%u,proto=ipv%d,data_len=%d;",
			event->u.network.target_uid, event->u.network.proto,
			event->u.network.data_len);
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
			rkx_add_net_uid(uid_s);
		else if (cmd == 3)
			rkx_del_net_uid(uid_s);
	}
}

/* /proc/rekernel/<unit> discovery */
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

int rkx_register_legacy(void)
{
	struct netlink_kernel_cfg cfg = { .input = rkx_legacy_input };
	struct proc_dir_entry *dir;
	char name[8];
	int unit;

	for (unit = RKX_LEGACY_MIN; unit < RKX_LEGACY_MAX; unit++) {
		rkx_legacy_sock = netlink_kernel_create(&init_net, unit,
							&cfg);
		if (rkx_legacy_sock) {
			rkx_legacy_unit = unit;
			break;
		}
	}
	if (!rkx_legacy_sock) {
		rkx_log_warn("no free legacy netlink unit 22..25\n");
		return RKX_ERROR;
	}
	dir = proc_mkdir("rekernel", NULL);
	if (dir) {
		snprintf(name, sizeof(name), "%d", rkx_legacy_unit);
		proc_create(name, 0644, dir, &rkx_proc_fops);
	}
	return RKX_SUCCESS;
}

void rkx_unregister_legacy(void)
{
	if (rkx_legacy_sock) {
		netlink_kernel_release(rkx_legacy_sock);
		rkx_legacy_sock = NULL;
		rkx_legacy_unit = -1;
	}
}
