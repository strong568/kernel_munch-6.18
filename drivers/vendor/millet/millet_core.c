// SPDX-License-Identifier: GPL-2.0-only
/*
 * Millet: tell HyperOS that something happened to an app it has frozen.
 *
 * GreezeManager moves cached apps to the frozen cgroup. The kernel reports a
 * binder call, a fatal signal or a TCP packet for such an app over netlink,
 * and user space thaws it. Nothing is sent before millet_monitor says hello,
 * so other ROMs are not affected.
 *
 * Based on the Millet driver for msm-4.19,
 * Copyright (c) Xiaomi Technologies Co., Ltd. 2019. All rights reserved.
 */

#define pr_fmt(fmt) "millet: " fmt

#include <linux/cgroup.h>
#include <linux/freezer.h>
#include <linux/module.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6.h>
#include <linux/netlink.h>
#include <linux/proc_fs.h>
#include <linux/sched/signal.h>
#include <linux/seq_file.h>
#include <linux/timekeeping.h>
#include <net/inet_sock.h>
#include <net/ip.h>
#include <net/ipv6.h>
#include <net/netlink.h>
#include <net/sock.h>
#include <trace/hooks/binder.h>
#include <trace/hooks/signal.h>

#include "binder_internal.h"
#include "millet.h"

#define PKG_MAX_UID	64
#define WARN_AHEAD_MSGS	3

static unsigned int frozen_uid_min = 10000;
module_param(frozen_uid_min, uint, 0644);
static unsigned long binder_warn_ahead_space = SZ_128K;
module_param(binder_warn_ahead_space, ulong, 0644);

static const char * const millet_names[MILLET_TYPES_NUM] = {
	"NULL", "SIG", "BINDER", "BINDER_STAT", "MEM", "PKG", "HANDSHK",
};

/* The service which listens to each type. */
static const u8 millet_monitor[MILLET_TYPES_NUM] = {
	[SIG_TYPE] = SIG_TYPE,
	[BINDER_TYPE] = BINDER_TYPE,
	[BINDER_ST_TYPE] = BINDER_TYPE,
	[MEM_TYPE] = MEM_TYPE,
	[PKG_TYPE] = PKG_TYPE,
	[HANDSHK_TYPE] = SIG_TYPE,
};

static struct sock *millet_sock;
static u32 millet_port[MILLET_TYPES_NUM];
static atomic64_t millet_sent[MILLET_TYPES_NUM];
static atomic64_t millet_failed[MILLET_TYPES_NUM];

static struct hlist_head *millet_procs;
static struct mutex *millet_procs_lock;

static atomic_t pkg_uid[PKG_MAX_UID];
static atomic_t pkg_count;

static bool millet_listening(unsigned int type)
{
	return READ_ONCE(millet_port[millet_monitor[type]]);
}

static bool millet_frozen(struct task_struct *task)
{
	bool ret;

	if (frozen(task) || freezing(task) || cgroup_task_frozen(task))
		return true;

	/* The freeze was requested, but the task has not stopped yet. */
	rcu_read_lock();
	ret = test_bit(CGRP_FREEZE, &task_dfl_cgroup(task)->flags);
	rcu_read_unlock();
	return ret;
}

/* Callers may hold spinlocks. */
static void millet_send(unsigned int type, unsigned int msg_type,
			struct millet_data *data)
{
	unsigned int monitor = millet_monitor[type];
	u32 port = READ_ONCE(millet_port[monitor]);
	struct timespec64 ts;
	struct nlmsghdr *nlh;
	struct sk_buff *skb;

	/* Port 0 is the kernel itself. */
	if (!port)
		return;

	ktime_get_ts64(&ts);
	data->owner = type;
	data->monitor = monitor;
	data->msg_type = msg_type;
	data->src_port = MILLET_KERNEL_ID;
	data->dst_port = MILLET_USER_ID;
	data->sec = ts.tv_sec;
	data->nsec = ts.tv_nsec;

	skb = nlmsg_new(sizeof(*data), GFP_ATOMIC);
	if (!skb)
		goto fail;

	nlh = nlmsg_put(skb, 0, 0, 0, sizeof(*data), 0);
	if (!nlh) {
		kfree_skb(skb);
		goto fail;
	}
	memcpy(nlmsg_data(nlh), data, sizeof(*data));

	if (nlmsg_unicast(millet_sock, skb, port) < 0)
		goto fail;

	atomic64_inc(&millet_sent[type]);
	return;
fail:
	atomic64_inc(&millet_failed[type]);
}

/* Binder */

static void millet_send_binder(enum millet_binder_event event,
			       struct task_struct *src, int src_tid,
			       struct task_struct *dst,
			       unsigned int flags, unsigned int code)
{
	struct millet_data data = {};

	data.pri[0] = event;
	data.uid = task_uid(dst).val;
	data.trans.caller_uid = task_uid(src).val;
	data.trans.caller_pid = task_pid_nr(src);
	data.trans.caller_tid = src_tid;
	data.trans.dst_pid = task_pid_nr(dst);
	data.trans.tf_oneway = !!(flags & TF_ONE_WAY);
	data.trans.code = code;
	millet_send(BINDER_TYPE, MSG_TO_USER, &data);
}

static void millet_binder_preset(void *unused, struct hlist_head *head,
				 struct mutex *lock, struct binder_proc *proc)
{
	if (READ_ONCE(millet_procs))
		return;

	WRITE_ONCE(millet_procs_lock, lock);
	/* Pairs with the acquire in millet_binder_query() */
	smp_store_release(&millet_procs, head);
}

static void millet_binder_trans(void *unused, struct binder_proc *target,
				struct binder_proc *proc,
				struct binder_thread *thread,
				struct binder_transaction_data *tr)
{
	if (!millet_listening(BINDER_TYPE) ||
	    task_uid(target->tsk).val <= frozen_uid_min ||
	    target->pid == proc->pid || !millet_frozen(target->tsk))
		return;

	millet_send_binder(BINDER_TRANS, proc->tsk, thread->pid, target->tsk,
			   tr->flags, tr->code);
}

static void millet_binder_reply(void *unused, struct binder_proc *target,
				struct binder_proc *proc,
				struct binder_thread *thread,
				struct binder_transaction_data *tr)
{
	if (!millet_listening(BINDER_TYPE) ||
	    task_uid(target->tsk).val > frozen_uid_min ||
	    !millet_frozen(target->tsk))
		return;

	millet_send_binder(BINDER_REPLY, proc->tsk, thread->pid, target->tsk,
			   tr->flags, tr->code);
}

/* Called with the inner lock of @proc held. */
static void millet_binder_wait(void *unused, bool do_proc_work,
			       struct binder_thread *thread,
			       struct binder_proc *proc)
{
	struct binder_transaction *t = thread->transaction_stack;
	struct binder_proc *target;

	if (!t || !millet_listening(BINDER_TYPE))
		return;

	/* Keeps to_proc alive */
	spin_lock(&t->lock);
	target = t->to_proc;
	if (target && !(t->flags & TF_ONE_WAY) && target->pid != proc->pid &&
	    task_uid(target->tsk).val <= frozen_uid_min &&
	    millet_frozen(target->tsk))
		millet_send_binder(BINDER_THREAD_HAS_WORK, proc->tsk,
				   thread->pid, target->tsk, t->flags, t->code);
	spin_unlock(&t->lock);
}

static void millet_binder_alloc(void *unused, size_t size,
				size_t *free_async_space, int is_async,
				bool *should_fail)
{
	struct binder_alloc *alloc;
	struct binder_proc *proc;

	if (!is_async || !millet_listening(BINDER_TYPE))
		return;

	if (*free_async_space >= binder_warn_ahead_space &&
	    *free_async_space >=
	    WARN_AHEAD_MSGS * (size + sizeof(struct binder_buffer)))
		return;

	alloc = container_of(free_async_space, struct binder_alloc,
			     free_async_space);
	proc = container_of(alloc, struct binder_proc, alloc);
	if (proc->tsk && millet_frozen(proc->tsk))
		millet_send_binder(BINDER_BUFF_WARN, current, current->pid,
				   proc->tsk, TF_ONE_WAY, 0);
}

static bool millet_binder_busy(struct binder_proc *proc,
			       struct millet_data *data)
{
	struct binder_thread *thread;
	struct binder_transaction *t;
	struct rb_node *n;
	bool busy = true;

	spin_lock(&proc->inner_lock);
	data->stat.pid = proc->pid;
	if (!list_empty(&proc->todo)) {
		data->stat.reason = BINDER_PROC_IN_BUSY;
		goto out;
	}

	for (n = rb_first(&proc->threads); n; n = rb_next(n)) {
		thread = rb_entry(n, struct binder_thread, rb_node);
		data->stat.tid = thread->pid;
		if (!list_empty(&thread->todo)) {
			data->stat.reason = BINDER_THREAD_IN_BUSY;
			goto out;
		}

		t = thread->transaction_stack;
		if (!t)
			continue;
		spin_lock(&t->lock);
		if (t->to_thread == thread) {
			spin_unlock(&t->lock);
			data->stat.reason = BINDER_IN_TRANSACTION;
			goto out;
		}
		spin_unlock(&t->lock);
	}
	busy = false;
out:
	spin_unlock(&proc->inner_lock);
	return busy;
}

/* User space asks if an app is in the middle of a binder call. */
static void millet_binder_query(int uid)
{
	/* Pairs with the release in millet_binder_preset() */
	struct hlist_head *procs = smp_load_acquire(&millet_procs);
	struct millet_data data;
	struct binder_proc *proc;
	bool idle = true;

	if (!procs)
		return;

	mutex_lock(millet_procs_lock);
	hlist_for_each_entry(proc, procs, proc_node) {
		if (task_uid(proc->tsk).val != uid)
			continue;
		memset(&data, 0, sizeof(data));
		if (!millet_binder_busy(proc, &data))
			continue;
		idle = false;
		data.uid = uid;
		millet_send(BINDER_ST_TYPE, MSG_TO_USER, &data);
	}
	mutex_unlock(millet_procs_lock);

	memset(&data, 0, sizeof(data));
	data.uid = uid;
	data.stat.reason = idle ? BINDER_IN_IDLE : BINDER_IN_BUSY;
	millet_send(BINDER_ST_TYPE, MSG_TO_USER, &data);
}

/* Signals */

static void millet_signal(void *unused, int sig, struct task_struct *killer,
			  struct task_struct *dst)
{
	static int last_pid;
	struct millet_data data = {};
	int pid;

	if (sig != SIGKILL && sig != SIGTERM && sig != SIGABRT &&
	    sig != SIGQUIT)
		return;

	/* SysRq may kill from an interrupt, netlink can't send there. */
	if (!millet_listening(SIG_TYPE) || in_hardirq() || irqs_disabled() ||
	    !millet_frozen(dst))
		return;

	/* One report is enough for all signals to the same app. */
	pid = task_tgid_nr(dst);
	if (READ_ONCE(last_pid) == pid)
		return;
	WRITE_ONCE(last_pid, pid);

	data.uid = task_uid(dst).val;
	data.sig.killed_pid = pid;
	millet_send(SIG_TYPE, MSG_TO_USER, &data);
}

/* Packets: every uid is reported once, then user space has to add it again. */

static void millet_pkg_del(int uid)
{
	int i;

	for (i = 0; i < PKG_MAX_UID; i++)
		if (atomic_cmpxchg(&pkg_uid[i], uid, 0) == uid)
			atomic_dec(&pkg_count);
}

static void millet_pkg_add(int uid)
{
	int i;

	for (i = 0; i < PKG_MAX_UID; i++)
		if (atomic_read(&pkg_uid[i]) == uid)
			return;

	for (i = 0; i < PKG_MAX_UID; i++) {
		if (!atomic_cmpxchg(&pkg_uid[i], 0, uid)) {
			atomic_inc(&pkg_count);
			return;
		}
	}
	pr_warn_ratelimited("no room for uid %d\n", uid);
}

static void millet_pkg_recv(const struct millet_userconf *conf)
{
	int i, uid = conf->pkg.uid;

	switch (conf->pkg.cmd) {
	case ADD_UID:
		if (uid > 0)
			millet_pkg_add(uid);
		break;
	case DEL_UID:
		if (uid > 0)
			millet_pkg_del(uid);
		break;
	case CLEAR_ALL_UID:
		for (i = 0; i < PKG_MAX_UID; i++)
			if (atomic_xchg(&pkg_uid[i], 0))
				atomic_dec(&pkg_count);
		break;
	}
}

static void millet_pkg_report(struct sk_buff *skb)
{
	struct sock *sk = skb_to_full_sk(skb);
	struct millet_data data = {};
	int i, uid;

	if (!sk || !sk_fullsock(sk))
		return;

	uid = from_kuid(&init_user_ns, sk_uid(sk));
	if (uid < (int)frozen_uid_min)
		return;

	for (i = 0; i < PKG_MAX_UID; i++) {
		if (atomic_read(&pkg_uid[i]) != uid ||
		    atomic_cmpxchg(&pkg_uid[i], uid, 0) != uid)
			continue;
		atomic_dec(&pkg_count);
		data.uid = uid;
		data.pkg.owner = uid;
		millet_send(PKG_TYPE, MSG_TO_USER, &data);
		return;
	}
}

static unsigned int millet_ip4_in(void *priv, struct sk_buff *skb,
				  const struct nf_hook_state *state)
{
	if (atomic_read(&pkg_count) > 0 && ip_hdr(skb)->protocol == IPPROTO_TCP)
		millet_pkg_report(skb);
	return NF_ACCEPT;
}

static unsigned int millet_ip6_in(void *priv, struct sk_buff *skb,
				  const struct nf_hook_state *state)
{
	unsigned int off = 0;
	unsigned short frag = 0;

	if (atomic_read(&pkg_count) > 0 &&
	    ipv6_find_hdr(skb, &off, -1, &frag, NULL) == IPPROTO_TCP)
		millet_pkg_report(skb);
	return NF_ACCEPT;
}

static const struct nf_hook_ops millet_nf_ops[] = {
	{
		.hook = millet_ip4_in,
		.pf = NFPROTO_IPV4,
		.hooknum = NF_INET_LOCAL_IN,
		.priority = NF_IP_PRI_SELINUX_LAST + 1,
	}, {
		.hook = millet_ip6_in,
		.pf = NFPROTO_IPV6,
		.hooknum = NF_INET_LOCAL_IN,
		.priority = NF_IP6_PRI_SELINUX_LAST + 1,
	},
};

/* Messages from user space */

static void millet_recv(struct sk_buff *skb)
{
	struct millet_data data = {};
	struct millet_userconf conf;
	struct nlmsghdr *nlh;

	if (from_kuid(&init_user_ns, NETLINK_CREDS(skb)->uid) > 1000)
		return;

	nlh = nlmsg_hdr(skb);
	if (skb->len < NLMSG_HDRLEN || nlh->nlmsg_len > skb->len ||
	    nlmsg_len(nlh) < (int)sizeof(conf))
		return;

	memcpy(&conf, nlmsg_data(nlh), sizeof(conf));
	if (conf.src_port != MILLET_USER_ID ||
	    conf.dst_port != MILLET_KERNEL_ID ||
	    !conf.owner || conf.owner >= MILLET_TYPES_NUM)
		return;

	switch (conf.msg_type) {
	case LOOPBACK_MSG:
		WRITE_ONCE(millet_port[conf.owner], NETLINK_CB(skb).portid);
		millet_send(conf.owner, LOOPBACK_MSG, &data);
		break;
	case MSG_TO_KERN:
		if (conf.owner == BINDER_ST_TYPE)
			millet_binder_query(conf.binder_st.uid);
		else if (conf.owner == PKG_TYPE)
			millet_pkg_recv(&conf);
		else if (conf.owner == HANDSHK_TYPE)
			millet_send(HANDSHK_TYPE, MSG_TO_USER, &data);
		break;
	}
}

static int millet_stat_show(struct seq_file *m, void *v)
{
	int i;

	for (i = 1; i < MILLET_TYPES_NUM; i++)
		seq_printf(m, "%s: port %u, send suc %lld, send fail %lld\n",
			   millet_names[i], READ_ONCE(millet_port[i]),
			   atomic64_read(&millet_sent[i]),
			   atomic64_read(&millet_failed[i]));
	return 0;
}

static int millet_version_show(struct seq_file *m, void *v)
{
	seq_puts(m, "1\n");
	return 0;
}

static int __init millet_init(void)
{
	struct netlink_kernel_cfg cfg = {
		.input = millet_recv,
	};
	struct proc_dir_entry *dir;
	int ret;

	millet_sock = netlink_kernel_create(&init_net, NETLINK_MILLET, &cfg);
	if (!millet_sock)
		return -ENOMEM;

	ret = nf_register_net_hooks(&init_net, millet_nf_ops,
				    ARRAY_SIZE(millet_nf_ops));
	if (ret)
		pr_err("no packet reports: %d\n", ret);

	ret = register_trace_android_vh_binder_preset(millet_binder_preset, NULL) ?:
	      register_trace_android_vh_binder_trans(millet_binder_trans, NULL) ?:
	      register_trace_android_vh_binder_reply(millet_binder_reply, NULL) ?:
	      register_trace_android_vh_binder_wait_for_work(millet_binder_wait, NULL) ?:
	      register_trace_android_vh_binder_alloc_new_buf_locked(millet_binder_alloc, NULL) ?:
	      register_trace_android_vh_do_send_sig_info(millet_signal, NULL);
	if (ret)
		pr_err("no binder or signal reports: %d\n", ret);

	dir = proc_mkdir("millet", NULL);
	proc_create_single("millet_stat", 0444, dir, millet_stat_show);
	proc_create_single("version", 0444, dir, millet_version_show);
	return 0;
}
late_initcall(millet_init);
