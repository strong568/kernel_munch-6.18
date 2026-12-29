// SPDX-License-Identifier: GPL-2.0-only
/* Kona OEMCrypto uses QCE IOVAs. The secure world submits the operations. */
#include <linux/compat.h>
#include <linux/dma-buf.h>
#include <linux/dma-mapping.h>
#include <linux/iommu.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/munch_secure.h>
#include <linux/of_platform.h>
#include <linux/platform_device.h>
#include <linux/slab.h>
#include <linux/xarray.h>
#include "../qseecom/msm_ion.h"
#include "qcedev.h"

/* ARM EABI and AArch64 both align the address array to eight bytes. */
static_assert(offsetof(struct qcedev_map_buf_req, buf_vaddr) == 200);
static_assert(sizeof(struct qcedev_map_buf_req) == 328);
static_assert(sizeof(struct qcedev_unmap_buf_req) == 68);

struct qce_mapping {
	struct dma_buf_attachment *attach;
	struct sg_table *sg;
	unsigned int users;
};

struct qce_device {
	struct miscdevice misc;
	struct device *ns;
	struct device *secure;
	struct list_head files;
};

struct qce_file {
	struct list_head node;
	struct qce_device *qce;
	struct xarray mappings;
};

/* Also serializes device removal against open descriptors. */
static DEFINE_MUTEX(qce_lock);

static void qce_drop(struct qce_mapping *map)
{
	struct dma_buf *buf = map->attach->dmabuf;

	dma_buf_unmap_attachment_unlocked(map->attach, map->sg, DMA_BIDIRECTIONAL);
	dma_buf_detach(buf, map->attach);
	dma_buf_put(buf);
	kfree(map);
}

static void qce_close_maps(struct qce_file *ctx)
{
	struct qce_mapping *map;
	unsigned long index;

	xa_for_each(&ctx->mappings, index, map)
		qce_drop(map);
	xa_destroy(&ctx->mappings);
	list_del(&ctx->node);
	ctx->qce = NULL;
}

static int qce_open(struct inode *inode, struct file *file)
{
	struct qce_device *qce = container_of(file->private_data, struct qce_device, misc);
	struct qce_file *ctx;

	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL_ACCOUNT);
	if (!ctx)
		return -ENOMEM;
	xa_init(&ctx->mappings);
	ctx->qce = qce;
	file->private_data = ctx;
	mutex_lock(&qce_lock);
	list_add(&ctx->node, &qce->files);
	mutex_unlock(&qce_lock);
	return 0;
}

static int qce_release(struct inode *inode, struct file *file)
{
	struct qce_file *ctx = file->private_data;

	mutex_lock(&qce_lock);
	if (ctx->qce)
		qce_close_maps(ctx);
	mutex_unlock(&qce_lock);
	kfree(ctx);
	return 0;
}

static int qce_map_one(struct qce_file *ctx, int fd, u32 offset, u32 size, u64 *addr)
{
	struct qce_device *qce = ctx->qce;
	struct qce_mapping *map;
	struct dma_buf *buf;
	struct device *dev;
	unsigned long flags = 0;
	int ret;

	/* As in msm-4.19, size counts from the start of the buffer. */
	if (fd < 0 || offset >= size)
		return -EINVAL;
	buf = dma_buf_get(fd);
	if (IS_ERR(buf))
		return PTR_ERR(buf);
	if (buf->size > U32_MAX || size > buf->size) {
		ret = -ERANGE;
		goto put;
	}
	map = xa_load(&ctx->mappings, fd);
	if (map) {
		/* A closed fd may have been reused for another object. */
		if (map->attach->dmabuf != buf || map->users == UINT_MAX) {
			ret = -EBUSY;
			goto put;
		}
		map->users++;
		dma_buf_put(buf);
		goto mapped;
	}
	ret = dma_buf_get_flags(buf, &flags);
	if (ret)
		goto put;
	dev = qce->ns;
	if (flags & (ION_FLAG_SECURE | ION_FLAGS_CP_MASK)) {
		if (!munch_secure_buffer(buf, MUNCH_BITSTREAM)) {
			ret = -EPERM;
			goto put;
		}
		dev = qce->secure;
	}

	map = kzalloc(sizeof(*map), GFP_KERNEL_ACCOUNT);
	if (!map) {
		ret = -ENOMEM;
		goto put;
	}
	map->attach = dma_buf_attach(buf, dev);
	if (IS_ERR(map->attach)) {
		ret = PTR_ERR(map->attach);
		goto free;
	}
	map->sg = dma_buf_map_attachment_unlocked(map->attach, DMA_BIDIRECTIONAL);
	if (IS_ERR(map->sg)) {
		ret = PTR_ERR(map->sg);
		goto detach;
	}
	if (map->sg->nents != 1 || sg_dma_len(map->sg->sgl) < buf->size ||
	    sg_dma_address(map->sg->sgl) > U32_MAX - (buf->size - 1)) {
		ret = -ERANGE;
		goto drop;
	}
	map->users = 1;
	ret = xa_insert(&ctx->mappings, fd, map, GFP_KERNEL_ACCOUNT);
	if (ret)
		goto drop;
mapped:
	*addr = sg_dma_address(map->sg->sgl) + offset;
	return 0;

drop:
	qce_drop(map);
	return ret;
detach:
	dma_buf_detach(buf, map->attach);
free:
	kfree(map);
put:
	dma_buf_put(buf);
	return ret;
}

static void qce_unmap_one(struct qce_file *ctx, int fd)
{
	struct qce_mapping *map = xa_load(&ctx->mappings, fd);

	if (!--map->users) {
		xa_erase(&ctx->mappings, fd);
		qce_drop(map);
	}
}

static long qce_map(struct qce_file *ctx, void __user *arg)
{
	struct qcedev_map_buf_req req;
	unsigned int i;
	int ret;

	if (copy_from_user(&req, arg, sizeof(req)))
		return -EFAULT;
	if (!req.num_fds || req.num_fds > ARRAY_SIZE(req.fd))
		return -EINVAL;
	for (i = 0; i < req.num_fds; i++) {
		ret = qce_map_one(ctx, req.fd[i], req.fd_offset[i], req.fd_size[i],
				  &req.buf_vaddr[i]);
		if (ret)
			goto rollback;
	}
	if (!copy_to_user(arg, &req, sizeof(req)))
		return 0;
	ret = -EFAULT;
rollback:
	while (i)
		qce_unmap_one(ctx, req.fd[--i]);
	return ret;
}

static long qce_unmap(struct qce_file *ctx, void __user *arg)
{
	struct qcedev_unmap_buf_req req;
	unsigned int i, j;

	if (copy_from_user(&req, arg, sizeof(req)))
		return -EFAULT;
	if (!req.num_fds || req.num_fds > ARRAY_SIZE(req.fd))
		return -EINVAL;

	/* Validate the complete batch including repeated fd numbers first. */
	for (i = 0; i < req.num_fds; i++) {
		struct qce_mapping *map = xa_load(&ctx->mappings, req.fd[i]);
		unsigned int count = 1;

		for (j = 0; j < i; j++)
			count += req.fd[j] == req.fd[i];
		if (!map || map->users < count)
			return -EINVAL;
	}
	for (i = 0; i < req.num_fds; i++)
		qce_unmap_one(ctx, req.fd[i]);
	return 0;
}

static long qce_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct qce_file *ctx = file->private_data;

	guard(mutex)(&qce_lock);
	if (!ctx->qce)
		return -ENODEV;
	switch (cmd) {
	case QCEDEV_IOCTL_MAP_BUF_REQ:
		return qce_map(ctx, (void __user *)arg);
	case QCEDEV_IOCTL_UNMAP_BUF_REQ:
		return qce_unmap(ctx, (void __user *)arg);
	default:
		return -ENOTTY;
	}
}

static const struct file_operations qce_fops = {
	.owner = THIS_MODULE,
	.open = qce_open,
	.release = qce_release,
	.unlocked_ioctl = qce_ioctl,
	.compat_ioctl = compat_ptr_ioctl,
};

static int qce_bank_probe(struct device *dev)
{
	struct iommu_domain *domain = iommu_get_domain_for_dev(dev);
	bool secure = of_property_read_bool(dev->of_node, "qcom,secure-context-bank");
	int ret;

	if (!domain || domain->type != IOMMU_DOMAIN_DMA)
		return -ENODEV;
	if (secure != munch_secure_domain(dev, MUNCH_BITSTREAM))
		return -EPERM;
	ret = dma_set_mask_and_coherent(dev, DMA_BIT_MASK(32));
	if (ret)
		return ret;
	dma_set_max_seg_size(dev, U32_MAX);
	return 0;
}

static int qce_supplier(struct device *dev, const char *prop, int index,
			int vmid, struct device **bank)
{
	struct device_node *np;
	struct platform_device *pdev;
	struct device *supplier;
	int ret = -EPROBE_DEFER;

	np = of_parse_phandle(dev->of_node, prop, index);
	if (!np)
		return -EINVAL;
	pdev = of_find_device_by_node(np);
	of_node_put(np);
	if (!pdev)
		return -EPROBE_DEFER;
	supplier = &pdev->dev;
	device_lock(supplier);
	if (!device_is_bound(supplier))
		goto out;
	if ((vmid && !munch_secure_domain(supplier, vmid)) ||
	    (of_device_is_compatible(supplier->of_node, "qcom,kgsl-3d0") &&
	     !munch_gpu_ready(supplier))) {
		ret = -EPERM;
		goto out;
	}
	if (!device_link_add(dev, supplier, DL_FLAG_AUTOREMOVE_CONSUMER)) {
		ret = -EINVAL;
		goto out;
	}
	if (bank)
		*bank = supplier;
	ret = 0;
out:
	device_unlock(supplier);
	put_device(supplier);
	return ret;
}

static int qce_check_playback(struct device *dev)
{
	const int venus_sde[] = { MUNCH_BITSTREAM, MUNCH_PIXEL, MUNCH_NON_PIXEL, MUNCH_PIXEL };
	unsigned int i;
	int ret;

	if (!munch_ion_ready())
		return -ENODEV;
	for (i = 0; i < ARRAY_SIZE(venus_sde); i++) {
		ret = qce_supplier(dev, "qcom,playback-banks", i, venus_sde[i], NULL);
		if (ret)
			return ret;
	}
	/* KGSL binds the GPU itself and explicitly attaches the SID 2 child. */
	return qce_supplier(dev, "qcom,playback-gpu", 0, 0, NULL);
}

static int qce_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct qce_device *qce;
	struct resource *ce, *bam;
	int i, ret;

	if (of_device_is_compatible(dev->of_node, "qcom,qcedev,context-bank"))
		return qce_bank_probe(dev);

	for (i = 0; i < 2; i++) {
		struct device_node *np = of_parse_phandle(dev->of_node, "qcom,conflicts", i);
		bool conflict = !np || of_device_is_available(np);

		of_node_put(np);
		if (conflict)
			return dev_err_probe(dev, -EBUSY, "QCE/BAM ownership conflict\n");
	}
	/* The two 4.19 register windows overlap. Claim their union once. */
	ce = platform_get_resource_byname(pdev, IORESOURCE_MEM, "crypto-base");
	bam = platform_get_resource_byname(pdev, IORESOURCE_MEM, "crypto-bam-base");
	if (!ce || !bam || bam->start >= ce->start || bam->end < ce->start ||
	    bam->end > ce->end)
		return -EINVAL;
	if (!devm_request_mem_region(dev, bam->start, ce->end - bam->start + 1, "munch-qce"))
		return -EBUSY;
	qce = devm_kzalloc(dev, sizeof(*qce), GFP_KERNEL);
	if (!qce)
		return -ENOMEM;
	ret = qce_supplier(dev, "qcom,qce-banks", 0, 0, &qce->ns);
	if (!ret)
		ret = qce_supplier(dev, "qcom,qce-banks", 1, MUNCH_BITSTREAM, &qce->secure);
	if (!ret)
		ret = qce_check_playback(dev);
	if (ret)
		return dev_err_probe(dev, ret, "protected playback banks unavailable\n");

	INIT_LIST_HEAD(&qce->files);
	qce->misc.minor = MISC_DYNAMIC_MINOR;
	qce->misc.name = "qce";
	qce->misc.parent = dev;
	qce->misc.fops = &qce_fops;
	platform_set_drvdata(pdev, qce);
	ret = misc_register(&qce->misc);
	if (ret)
		return ret;
	dev_info(dev, "registered /dev/qce for protected buffer mapping\n");
	return 0;
}

static void qce_remove(struct platform_device *pdev)
{
	struct qce_device *qce = platform_get_drvdata(pdev);
	struct qce_file *ctx, *next;

	if (!qce)
		return;
	misc_deregister(&qce->misc);
	mutex_lock(&qce_lock);
	list_for_each_entry_safe(ctx, next, &qce->files, node)
		qce_close_maps(ctx);
	mutex_unlock(&qce_lock);
}

static const struct of_device_id qce_match[] = {
	{ .compatible = "qcom,qcedev,context-bank" },
	{ .compatible = "qcom,munch-qcedev" },
	{}
};

static struct platform_driver qce_driver = {
	.probe = qce_probe,
	.remove = qce_remove,
	.driver = {
		.name = "munch-qce",
		.of_match_table = qce_match,
		.suppress_bind_attrs = true,
	},
};
builtin_platform_driver(qce_driver);
