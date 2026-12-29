/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Messages between the kernel and /system_ext/bin/millet_monitor of HyperOS.
 * The layout is fixed by libmillet_comm.so: 144 bytes up, 80 bytes down.
 *
 * Copyright (c) Xiaomi Technologies Co., Ltd. 2019. All rights reserved.
 */
#ifndef _VENDOR_MILLET_H
#define _VENDOR_MILLET_H

#include <linux/build_bug.h>
#include <linux/types.h>

#define NETLINK_MILLET		29
#define MILLET_KERNEL_ID	0x12341234
#define MILLET_USER_ID		0xabcddcba
#define MILLET_EXT_LEN		6

enum millet_msg {
	LOOPBACK_MSG = 1,
	MSG_TO_USER,
	MSG_TO_KERN,
};

enum millet_type {
	SIG_TYPE = 1,
	BINDER_TYPE,
	BINDER_ST_TYPE,
	MEM_TYPE,
	PKG_TYPE,
	HANDSHK_TYPE,
	MILLET_TYPES_NUM,
};

enum millet_binder_stat {
	BINDER_IN_IDLE,
	BINDER_IN_BUSY,
	BINDER_THREAD_IN_BUSY,
	BINDER_PROC_IN_BUSY,
	BINDER_IN_TRANSACTION,
};

enum millet_binder_event {
	BINDER_BUFF_WARN,
	BINDER_REPLY,
	BINDER_TRANS,
	BINDER_THREAD_HAS_WORK,
};

enum millet_pkg_cmd {
	ADD_UID = 1,
	DEL_UID,
	CLEAR_ALL_UID,
};

/* The "unused" pointers were kernel addresses, user space never reads them. */
struct millet_data {
	u32 owner;
	u32 monitor;
	u32 msg_type;
	u64 src_port;
	u64 dst_port;
	s32 uid;
	u64 sec;
	s64 nsec;
	u64 pri[MILLET_EXT_LEN];
	union {
		struct {
			u64 unused[2];
			s32 killed_pid;
			u32 reason;
		} sig;
		struct {
			u64 unused;
			s32 pid;
			s32 tid;
			u32 reason;
		} stat;
		struct {
			u64 unused[2];
			s32 caller_uid;
			s32 caller_pid;
			s32 caller_tid;
			s32 dst_pid;
			u8 tf_oneway;
			u32 code;
		} trans;
		struct {
			s32 owner;
			s32 pid;
		} pkg;
	};
};
static_assert(sizeof(struct millet_data) == 144);
static_assert(offsetof(struct millet_data, uid) == 32);
static_assert(offsetof(struct millet_data, sig.killed_pid) == 120);
static_assert(offsetof(struct millet_data, stat.reason) == 120);
static_assert(offsetof(struct millet_data, trans.tf_oneway) == 136);

struct millet_userconf {
	u32 owner;
	u32 msg_type;
	u64 src_port;
	u64 dst_port;
	u64 pri[MILLET_EXT_LEN];
	union {
		u64 data;
		struct {
			u32 cmd;
			s32 uid;
		} pkg;
		struct {
			s32 uid;
		} binder_st;
	};
};
static_assert(sizeof(struct millet_userconf) == 80);

#endif
