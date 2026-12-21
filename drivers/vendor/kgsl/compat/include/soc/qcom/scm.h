/* SPDX-License-Identifier: GPL-2.0-only */
/* Secure (content protection) camera mode is not offered. */
#ifndef _SPECTRA_SCM_H
#define _SPECTRA_SCM_H

#include <linux/firmware/qcom/qcom_scm.h>

struct scm_desc {
	u32 arginfo;
	u64 args[10];
	u64 ret[3];
};
#define SCM_VAL			0
#define SCM_ARGS(n, ...)	(n)
#define SCM_SIP_FNID(s, c)	(((s) << 8) | (c))
#define TZ_SVC_SMMU_PROGRAM	0x15

#define SCM_SVC_IO		0x5
#define SCM_SVC_DCVS		0xD
#define SCM_SVC_MP		0xC
#define SCM_SVC_PWR		0x9
#define SCM_RW			1
#define SCM_RO			0
#define SCM_BUFFER		3
#define SCM_ARGS_IMPL(n, ...)	(n)

static inline bool scm_is_call_available(u32 svc, u32 cmd)
{
	return qcom_scm_legacy_is_call_available(svc, cmd);
}

static inline int scm_call2_atomic(u32 fn, struct scm_desc *desc)
{
	return -EOPNOTSUPP;
}

static inline int scm_call2(u32 fn, struct scm_desc *desc)
{
	return qcom_scm_legacy_call2(fn, desc->arginfo, desc->args, 10, desc->ret);
}

static inline u32 scm_io_read(phys_addr_t addr)
{
	unsigned int val = 0;

	qcom_scm_io_readl(addr, &val);
	return val;
}
#define scm_io_write(addr, val)	qcom_scm_io_writel(addr, val)
#endif
