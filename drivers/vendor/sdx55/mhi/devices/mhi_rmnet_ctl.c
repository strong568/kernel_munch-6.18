// SPDX-License-Identifier: GPL-2.0-only
/*
 * SDX55 RMNET_CTL channel.
 *
 * The vendor data service enables QMAP flow control, and the modem firmware
 * asserts (ds_rmnet_meta_sm.c) if the host never starts this channel. Keep it
 * open and drain it. Flow control commands are ignored, as the vendor driver
 * does while no DFC client is registered.
 */

#include <linux/module.h>
#include <linux/slab.h>

#include "../mhi.h"

#define SDX55_RMNET_CTL_MRU 256

static int sdx55_rmnet_ctl_queue(struct mhi_device *mhi_dev, void *buf)
{
	int ret = sdx55_mhi_queue_transfer(mhi_dev, DMA_FROM_DEVICE, buf,
					   SDX55_RMNET_CTL_MRU, MHI_EOT);

	if (ret)
		kfree(buf);
	return ret;
}

static void sdx55_rmnet_ctl_rx(struct mhi_device *mhi_dev, struct mhi_result *result)
{
	if (result->transaction_status == -ENOTCONN) {
		kfree(result->buf_addr);
		return;
	}
	sdx55_rmnet_ctl_queue(mhi_dev, result->buf_addr);
}

/* Nothing is transmitted, but the MHI core requires a callback. */
static void sdx55_rmnet_ctl_tx_done(struct mhi_device *mhi_dev, struct mhi_result *result)
{
}

static int sdx55_rmnet_ctl_probe(struct mhi_device *mhi_dev, const struct mhi_device_id *id)
{
	int slots, ret;
	void *buf;

	ret = sdx55_mhi_prepare_for_transfer(mhi_dev);
	if (ret)
		return ret;

	slots = sdx55_mhi_get_no_free_descriptors(mhi_dev, DMA_FROM_DEVICE);
	while (slots-- > 0) {
		buf = kmalloc(SDX55_RMNET_CTL_MRU, GFP_KERNEL);
		if (!buf || sdx55_rmnet_ctl_queue(mhi_dev, buf))
			break;
	}
	dev_info(&mhi_dev->dev, "RMNET_CTL channel started\n");
	return 0;
}

/* The MHI core resets the channel and returns the buffers before remove. */
static void sdx55_rmnet_ctl_remove(struct mhi_device *mhi_dev)
{
}

static const struct mhi_device_id sdx55_rmnet_ctl_ids[] = {
	{ .chan = "RMNET_CTL" },
	{}
};

static struct mhi_driver sdx55_rmnet_ctl_driver = {
	.probe = sdx55_rmnet_ctl_probe,
	.remove = sdx55_rmnet_ctl_remove,
	.ul_xfer_cb = sdx55_rmnet_ctl_tx_done,
	.dl_xfer_cb = sdx55_rmnet_ctl_rx,
	.id_table = sdx55_rmnet_ctl_ids,
	.driver = {
		.name = "sdx55-rmnet-ctl",
		.owner = THIS_MODULE,
		.suppress_bind_attrs = true,
	},
};
module_driver(sdx55_rmnet_ctl_driver, sdx55_mhi_driver_register, sdx55_mhi_driver_unregister);

MODULE_DESCRIPTION("SDX55 MHI RMNET control channel");
MODULE_LICENSE("GPL");
