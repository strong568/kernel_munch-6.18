// SPDX-License-Identifier: GPL-2.0-only
#include <linux/compat.h>
#include <linux/dma-buf.h>
#include <linux/dma-heap.h>
#include <linux/file.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/munch_secure.h>
#include "ion.h"
#include "msm_ion.h"

/* Downstream tries the highest matching heap ID first. */
static const struct ion_heap_data heaps[] = {
	{ "qsecom", ION_HEAP_TYPE_DMA, ION_QSECOM_HEAP_ID },
	{ "user_contig", ION_HEAP_TYPE_DMA, ION_USER_CONTIG_HEAP_ID },
	{ "system", ION_HEAP_TYPE_SYSTEM, ION_SYSTEM_HEAP_ID },
	{ "adsp", ION_HEAP_TYPE_DMA, ION_ADSP_HEAP_ID },
	{ "camera", ION_HEAP_TYPE_CAMERA, ION_CAMERA_HEAP_ID },
	{ "qsecom_ta", ION_HEAP_TYPE_DMA, ION_QSECOM_TA_HEAP_ID },
#ifdef CONFIG_MUNCH_SECURE_PLAYBACK
	{ "secure_heap", ION_HEAP_TYPE_SYSTEM_SECURE, ION_SECURE_HEAP_ID },
#endif
};

static int ion_alloc_legacy(void __user *arg)
{
	struct ion_allocation_data a;
	struct dma_buf *buf;
	struct dma_heap *heap;
	int fd, ret = -ENODEV;
	unsigned int i;

	if (copy_from_user(&a, arg, sizeof(a)))
		return -EFAULT;
	if (!a.len || a.len > SIZE_MAX - (PAGE_SIZE - 1))
		return -EINVAL;
	if (a.flags & (ION_FLAG_SECURE | ION_FLAGS_CP_MASK)) {
		u32 cp = a.flags & ION_FLAGS_CP_MASK;

		if (!IS_ENABLED(CONFIG_MUNCH_SECURE_PLAYBACK) ||
		    !(a.heap_id_mask & BIT(ION_SECURE_HEAP_ID)) ||
		    (a.flags & ~(ION_FLAG_SECURE | ION_FLAG_CACHED | ION_FLAG_ALLOW_NON_CONTIG |
				 ION_FLAG_POOL_FORCE_ALLOC | ION_FLAG_CP_BITSTREAM |
				 ION_FLAG_CP_PIXEL | ION_FLAG_CP_NON_PIXEL)))
			return -EOPNOTSUPP;
		if (!is_power_of_2(cp))
			return -EINVAL;
		buf = munch_alloc_secure(a.len, MUNCH_BITSTREAM + __ffs(cp) -
					 __ffs(ION_FLAG_CP_BITSTREAM));
		if (IS_ERR(buf))
			return PTR_ERR(buf);
		goto install;
	}

	for (i = 0; i < ARRAY_SIZE(heaps); i++) {
		const char *name = heaps[i].name;

		if (!(a.heap_id_mask & BIT(heaps[i].heap_id)))
			continue;
		if (heaps[i].heap_id == ION_SECURE_HEAP_ID)
			return -EINVAL;
		/* Non-secure camera buffers use ordinary page-backed memory. */
		if (heaps[i].heap_id == ION_SYSTEM_HEAP_ID ||
		    heaps[i].heap_id == ION_CAMERA_HEAP_ID)
			name = a.flags & ION_FLAG_CACHED ? "system" : "system-uncached";
		if (IS_ENABLED(CONFIG_MUNCH_SECURE_PLAYBACK) &&
		    heaps[i].heap_id == ION_QSECOM_HEAP_ID &&
		    !(a.flags & ION_FLAG_CACHED))
			name = "qsecom-uncached";
		heap = dma_heap_find(name);
		if (!heap)
			continue;
		buf = dma_heap_buffer_alloc(heap, a.len, O_RDWR | O_CLOEXEC, 0);
		dma_heap_put(heap);
		if (IS_ERR(buf)) {
			ret = PTR_ERR(buf);
			continue;
		}
		goto install;
	}
	return ret;

install:
	fd = get_unused_fd_flags(O_CLOEXEC);
	if (fd < 0) {
		dma_buf_put(buf);
		return fd;
	}
	a.fd = fd;
	if (copy_to_user(arg, &a, sizeof(a))) {
		put_unused_fd(fd);
		dma_buf_put(buf);
		return -EFAULT;
	}
	fd_install(fd, buf->file);
	return 0;
}

static long ion_ioctl(struct file *file, unsigned int cmd, unsigned long addr)
{
	void __user *arg = (void __user *)addr;
	struct ion_heap_query q;

	switch (cmd) {
	case ION_IOC_ALLOC:
		return ion_alloc_legacy(arg);
	case ION_IOC_HEAP_QUERY:
		if (copy_from_user(&q, arg, sizeof(q)))
			return -EFAULT;
		if (q.reserved0 || q.reserved1 || q.reserved2)
			return -EINVAL;
		if (!q.heaps) {
			q.cnt = ARRAY_SIZE(heaps);
		} else {
			if (!q.cnt)
				return -EINVAL;
			q.cnt = min_t(u32, q.cnt, ARRAY_SIZE(heaps));
			if (copy_to_user(u64_to_user_ptr(q.heaps), heaps,
					 q.cnt * sizeof(heaps[0])))
				return -EFAULT;
		}
		return copy_to_user(arg, &q, sizeof(q)) ? -EFAULT : 0;
	case ION_IOC_PREFETCH:
	case ION_IOC_DRAIN:
		return -EOPNOTSUPP;
	default:
		return -ENOTTY;
	}
}

static const struct file_operations ion_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = ion_ioctl,
	.compat_ioctl = compat_ptr_ioctl,
};

static struct miscdevice ion_dev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "ion",
	.fops = &ion_fops,
};
module_misc_device(ion_dev);

#ifdef CONFIG_MUNCH_SECURE_PLAYBACK
bool munch_ion_ready(void)
{
	return !IS_ERR_OR_NULL(ion_dev.this_device);
}
#endif
