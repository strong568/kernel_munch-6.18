// SPDX-License-Identifier: GPL-2.0-only
#include <linux/firmware/qcom/qcom_scm.h>
#include <linux/mm.h>
#include <linux/munch_secure.h>
#include <linux/overflow.h>
#include <linux/scatterlist.h>
#include <asm/cacheflush.h>

int hyp_assign_phys(phys_addr_t addr, u64 size, const int *src, int nsrc,
		    const int *dst, const int *perm, int ndst)
{
	struct qcom_scm_vmperm perms[32];
	u64 owners = 0, end;
	int i;

	if (!size || !PAGE_ALIGNED(addr) || !PAGE_ALIGNED(size) ||
	    check_add_overflow(addr, size, &end) || nsrc < 1 || nsrc > 64 ||
	    ndst < 1 || ndst > ARRAY_SIZE(perms))
		return -EINVAL;
	if (!qcom_scm_is_available())
		return -ENODEV;

	for (i = 0; i < nsrc; ++i) {
		if ((unsigned int)src[i] >= 64)
			return -EINVAL;
		owners |= BIT_ULL(src[i]);
	}
	/*
	 * FastRPC gives memory to VMID 37. qcom_scm_assign_mem() cuts the mask
	 * it returns in owners to an int, but nothing here reads it afterwards.
	 */
	for (i = 0; i < ndst; ++i) {
		if ((unsigned int)dst[i] >= 64 || !perm[i] ||
		    (perm[i] & ~QCOM_SCM_PERM_RWX))
			return -EINVAL;
		perms[i].vmid = dst[i];
		perms[i].perm = perm[i];
	}
	return qcom_scm_assign_mem(addr, size, &owners, perms, ndst);
}

static void scrub_segment(struct scatterlist *sg)
{
	void *base = sg_virt(sg);

	memzero_explicit(base, sg->length);
	dcache_clean_inval_poc((unsigned long)base, (unsigned long)base + sg->length);
}

/*
 * Only for exclusive video data. Page tables retain HLOS write access
 * and use hyp_assign_phys directly. Never retry a partially changed list.
 */
int hyp_assign_table(struct sg_table *table, const int *src, int nsrc,
		     const int *dst, const int *perm, int ndst)
{
	const int hlos = MUNCH_HLOS, rwx = QCOM_SCM_PERM_RWX;
	struct scatterlist *sg;
	unsigned int i, done;
	bool give;
	int ret, cp;

	if (!table || !table->orig_nents || nsrc != 1 || ndst != 1)
		return -EINVAL;
	give = *src == hlos;
	cp = give ? *dst : *src;
	if (cp < MUNCH_BITSTREAM || cp > MUNCH_NON_PIXEL ||
	    (!give && *dst != hlos) || *perm != (give ? QCOM_SCM_PERM_RW : rwx))
		return -EINVAL;

	for_each_sgtable_sg(table, sg, i)
		if (!sg->length || sg->offset || !PAGE_ALIGNED(sg->length))
			return -EINVAL;

	for_each_sgtable_sg(table, sg, i) {
		if (give)
			scrub_segment(sg);
		ret = hyp_assign_phys(sg_phys(sg), sg->length, src, 1, dst, perm, 1);
		if (ret)
			goto failed;
		if (!give)
			scrub_segment(sg);
	}
	return 0;

failed:
	/*
	 * SCM does not report sub-range ownership on error. Quarantine
	 * even the failing segment. Undo completed grants where possible.
	 */
	done = i;
	pr_err("munch-cp: VMID %d transfer failed at segment %u (%d), retaining allocation\n",
	       cp, done, ret);
	if (give) {
		for_each_sg(table->sgl, sg, done, i) {
			if (!hyp_assign_phys(sg_phys(sg), sg->length, &cp, 1,
					     &hlos, &rwx, 1))
				scrub_segment(sg);
			else
				pr_err("munch-cp: rollback failed for segment %u\n", i);
		}
	}
	return -EADDRNOTAVAIL;
}
