// SPDX-License-Identifier: GPL-2.0-only
#include <linux/dma-buf.h>
#include <linux/dma-map-ops.h>
#include <linux/dma-mapping.h>
#include <linux/firmware/qcom/qcom_scm.h>
#include <linux/iommu.h>
#include <linux/mm.h>
#include <linux/munch_secure.h>
#include <linux/of.h>
#include <linux/slab.h>
#include <linux/sched/signal.h>
#include "msm_ion.h"

struct cp_buffer {
	struct sg_table sg;
	struct page **pages;
	unsigned int nr;
	int vmid;
	unsigned long flags;
};

static int cp_transfer(struct cp_buffer *b, bool give)
{
	const int hlos = MUNCH_HLOS;
	int perm = give ? QCOM_SCM_PERM_RW : QCOM_SCM_PERM_RWX;

	return hyp_assign_table(&b->sg, give ? &hlos : &b->vmid, 1,
				give ? &b->vmid : &hlos, &perm, 1);
}

static void cp_destroy(struct cp_buffer *b, bool owned)
{
	if (owned) {
		while (b->nr)
			__free_page(b->pages[--b->nr]);
	} else {
		pr_err("munch-cp: withholding %u pages for VMID %d\n", b->nr, b->vmid);
	}
	sg_free_table(&b->sg);
	kvfree(b->pages);
	kfree(b);
}

static void cp_release(struct dma_buf *buf)
{
	static unsigned long reclaimed;
	struct cp_buffer *b = buf->priv;
	int ret = cp_transfer(b, false);

	if (!ret && !test_and_set_bit(b->vmid, &reclaimed))
		pr_info("munch-cp: first reclaim from VMID %d\n", b->vmid);
	cp_destroy(b, !ret);
}

static int cp_attach(struct dma_buf *buf, struct dma_buf_attachment *a)
{
	struct cp_buffer *b = buf->priv;
	struct device_node *np = a->dev->of_node;
	struct iommu_domain *domain = iommu_get_domain_for_dev(a->dev);
	u32 vmid;

	if (!domain || !iommu_is_dma_domain(domain) || !munch_secure_domain(a->dev, b->vmid) ||
	    of_property_read_u32(np, "qcom,iommu-vmid", &vmid) || vmid != b->vmid)
		return -EPERM;
	if (of_device_is_compatible(np, "qcom,msm-vidc,context-bank") ||
	    (vmid == MUNCH_PIXEL && of_device_is_compatible(np, "qcom,smmu_sde_sec")) ||
	    (vmid == MUNCH_BITSTREAM && of_device_is_compatible(np, "qcom,qcedev,context-bank")))
		return 0;
	return -EPERM;
}

static struct sg_table *cp_map(struct dma_buf_attachment *a, enum dma_data_direction dir)
{
	struct cp_buffer *b = a->dmabuf->priv;
	struct sg_table *sg;
	int ret;

	ret = cp_attach(a->dmabuf, a);
	if (ret)
		return ERR_PTR(ret);
	sg = kzalloc(sizeof(*sg), GFP_KERNEL);
	if (!sg)
		return ERR_PTR(-ENOMEM);
	ret = sg_alloc_table_from_pages(sg, b->pages, b->nr, 0, a->dmabuf->size, GFP_KERNEL);
	if (ret)
		goto free;
	ret = dma_map_sgtable(a->dev, sg, dir, DMA_ATTR_SKIP_CPU_SYNC);
	if (ret)
		goto free_sg;
	if (sg->nents == 1 && sg_dma_len(sg->sgl) == a->dmabuf->size) {
		static unsigned long mapped;
		unsigned int bit = b->vmid;

		if (of_device_is_compatible(a->dev->of_node, "qcom,smmu_sde_sec"))
			bit = 0;
		else if (of_device_is_compatible(a->dev->of_node, "qcom,qcedev,context-bank"))
			bit = 1;
		if (!test_and_set_bit(bit, &mapped))
			dev_info(a->dev, "first protected DMA mapping VMID=%d\n", b->vmid);
		return sg;
	}
	dma_unmap_sgtable(a->dev, sg, dir, DMA_ATTR_SKIP_CPU_SYNC);
	ret = -ERANGE;
free_sg:
	sg_free_table(sg);
free:
	kfree(sg);
	return ERR_PTR(ret);
}

static void cp_unmap(struct dma_buf_attachment *a, struct sg_table *sg,
		     enum dma_data_direction dir)
{
	dma_unmap_sgtable(a->dev, sg, dir, DMA_ATTR_SKIP_CPU_SYNC);
	sg_free_table(sg);
	kfree(sg);
}

static int cp_get_flags(struct dma_buf *buf, unsigned long *flags)
{
	struct cp_buffer *b = buf->priv;

	*flags = b->flags;
	return 0;
}

static int cp_deny(struct dma_buf *buf, enum dma_data_direction dir)
{
	return -EPERM;
}

static int cp_deny_partial(struct dma_buf *buf, enum dma_data_direction dir,
			   unsigned int offset, unsigned int len)
{
	return -EPERM;
}

/* No mmap or vmap. Kernel importers must also reject private CPU mappings. */
static const struct dma_buf_ops cp_ops = {
	.attach = cp_attach,
	.map_dma_buf = cp_map,
	.unmap_dma_buf = cp_unmap,
	.begin_cpu_access = cp_deny,
	.end_cpu_access = cp_deny,
	.begin_cpu_access_partial = cp_deny_partial,
	.end_cpu_access_partial = cp_deny_partial,
	.release = cp_release,
	.get_flags = cp_get_flags,
};

bool munch_secure_buffer(struct dma_buf *buf, enum munch_vmid vmid)
{
	return buf && buf->ops == &cp_ops && ((struct cp_buffer *)buf->priv)->vmid == vmid;
}

/*
 * KGSL allocates GPU virtual addresses itself in an unmanaged domain.
 * Return a private physical SG list, never a second DMA API mapping.
 * The importer holds the dma-buf reference through the final GPU unmap.
 */
struct sg_table *munch_pixel_sg(struct dma_buf *buf, struct device *gpu)
{
	struct cp_buffer *b;
	struct sg_table *sg;
	int ret;

	if (!munch_secure_buffer(buf, MUNCH_PIXEL) || !gpu ||
	    !of_device_is_compatible(gpu->of_node, "qcom,smmu-kgsl-cb") ||
	    !munch_secure_domain(gpu, MUNCH_PIXEL) ||
	    iommu_is_dma_domain(iommu_get_domain_for_dev(gpu)))
		return ERR_PTR(-EPERM);
	b = buf->priv;
	sg = kzalloc(sizeof(*sg), GFP_KERNEL);
	if (!sg)
		return ERR_PTR(-ENOMEM);
	ret = sg_alloc_table_from_pages(sg, b->pages, b->nr, 0, buf->size, GFP_KERNEL);
	if (ret) {
		kfree(sg);
		return ERR_PTR(ret);
	}
	return sg;
}

/* Prefer long runs to keep the number of sleeping SCM calls bounded in practice. */
static int cp_alloc_pages(struct cp_buffer *b, unsigned int nr)
{
	unsigned int order = 8;

	b->pages = kvmalloc_array(nr, sizeof(*b->pages), GFP_KERNEL_ACCOUNT);
	if (!b->pages)
		return -ENOMEM;
	while (b->nr < nr) {
		struct page *page;
		unsigned int i;

		if (fatal_signal_pending(current))
			return -EINTR;
		order = min_t(unsigned int, order, ilog2(nr - b->nr));
		page = alloc_pages(GFP_HIGHUSER | __GFP_ACCOUNT | __GFP_NOWARN |
				   (order ? __GFP_NORETRY : 0), order);
		if (!page) {
			if (!order)
				return -ENOMEM;
			order = order > 4 ? 4 : 0;
			continue;
		}
		/* No dirty line may be written back over the protected data later. */
		arch_dma_prep_coherent(page, PAGE_SIZE << order);
		if (order)
			split_page(page, order);
		for (i = 0; i < BIT(order); i++)
			b->pages[b->nr++] = page + i;
	}
	return sg_alloc_table_from_pages(&b->sg, b->pages, nr, 0,
					 (size_t)nr << PAGE_SHIFT, GFP_KERNEL);
}

struct dma_buf *munch_alloc_secure(size_t size, enum munch_vmid vmid)
{
	DEFINE_DMA_BUF_EXPORT_INFO(info);
	struct cp_buffer *b;
	struct dma_buf *buf;
	int ret;

	if (!size || size > U32_MAX || PAGE_ALIGN(size) > U32_MAX ||
	    vmid < MUNCH_BITSTREAM || vmid > MUNCH_NON_PIXEL)
		return ERR_PTR(-EINVAL);
	size = PAGE_ALIGN(size);
	b = kzalloc(sizeof(*b), GFP_KERNEL_ACCOUNT);
	if (!b)
		return ERR_PTR(-ENOMEM);
	b->vmid = vmid;
	b->flags = ION_FLAG_SECURE | (ION_FLAG_CP_BITSTREAM << (vmid - MUNCH_BITSTREAM));
	ret = cp_alloc_pages(b, size >> PAGE_SHIFT);
	if (!ret)
		ret = cp_transfer(b, true);
	if (ret) {
		cp_destroy(b, ret != -EADDRNOTAVAIL);
		return ERR_PTR(ret);
	}
	info.ops = &cp_ops;
	info.size = size;
	info.flags = O_RDWR;
	info.priv = b;
	buf = dma_buf_export(&info);
	if (IS_ERR(buf))
		cp_destroy(b, !cp_transfer(b, false));
	return buf;
}
