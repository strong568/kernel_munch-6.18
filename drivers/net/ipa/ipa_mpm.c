// SPDX-License-Identifier: GPL-2.0

/* MHI prime channel manager (MPM) for APQ platforms.
 *
 * On SM8250 the modem is an external SDX55.  The tethering, USB
 * rmnet and ADPL pipes between the AP IPA and the modem IPA run
 * over MHI prime offload channels (IP_HW_MHIP_0, IP_HW_MHIP_1,
 * IP_HW_ADPL) whose transfer/event rings are managed by the two
 * IPAs, not by the host MHI core.  Vendor kernels bind those
 * channels from ipa_mpm.c; this is the upstream-driver equivalent.
 *
 * This stage claims the channels and programs their MHI channel
 * and event contexts (CCA/ECA) against the AP GSI endpoint rings,
 * following the vendor ipa_mpm probe sequence: the CCA ring is
 * the AP GSI event ring and the ECA ring is the AP GSI transfer
 * ring (the two IPAs share the descriptor rings, crossed), with
 * the ECA update_rp_addr pointing at the AP GSI channel doorbell.
 * Programming the contexts only writes the host MHI context
 * array; the modem does not act on them until the channels are
 * started.  This stage deliberately does not call
 * sdx55_mhi_prepare_for_transfer() and does not start the GSI
 * pipes, so the existing cellular data path over the SDX55 MHI
 * rmnet channel is untouched and reboot shutdown stays bounded.
 * mhi_prime_state reports cca=programmed:<n>/5 (two directions
 * each for MHIP_0/MHIP_1, downlink only for ADPL), which proves
 * the contexts were accepted by the MHI core.  Starting the
 * remote channels is the next stage.
 */

#include <linux/array_size.h>
#include <linux/build_bug.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/string.h>
#include <linux/types.h>

#include "ipa.h"
#include "ipa_mpm.h"

#ifdef CONFIG_VENDOR_SDX55

#include "../../vendor/sdx55/mhi/mhi.h"

/* Vendor MHI prime channel/event context layout, sent to the
 * device IPA through the MHI context array.  Both are 44 bytes,
 * matching struct mhi_chan_ctxt / mhi_event_ctxt in the SDX55
 * MHI core, which rejects any other size in
 * sdx55_mhi_device_configure().
 */
struct ipa_mpm_channel_context {
	u32 chstate:8;
	u32 reserved1:24;
	u32 chtype;
	u32 erindex;
	u64 rbase;
	u64 rlen;
	u64 reserved2;
	u64 reserved3;
} __packed;

struct ipa_mpm_event_context {
	u32 reserved1:8;
	u32 update_rp_modc:8;
	u32 update_rp_intmodt:16;
	u32 ertype;
	u32 update_rp_addr;
	u64 rbase;
	u64 rlen;
	u32 buff_size:16;
	u32 reserved2:16;
	u32 reserved3;
	u64 reserved4;
} __packed;

static_assert(sizeof(struct ipa_mpm_channel_context) == 44);
static_assert(sizeof(struct ipa_mpm_event_context) == 44);

/* Vendor chtype values for host MHI prime channels */
#define IPA_MPM_MHI_HOST_UL_CHANNEL	4
#define IPA_MPM_MHI_HOST_DL_CHANNEL	5

/* Vendor fixed transfer buffer size advertised in the ECA */
#define IPA_MPM_TRE_BUFF_SIZE		32768

/* GSI ring element size (TRE and event) */
#define IPA_MPM_RING_ELEMENT_SIZE	16

static const char *const ipa_mpm_chan_names[IPA_MPM_CHAN_COUNT] = {
	[IPA_MPM_CHAN_MHIP_0] = "IP_HW_MHIP_0",
	[IPA_MPM_CHAN_MHIP_1] = "IP_HW_MHIP_1",
	[IPA_MPM_CHAN_ADPL] = "IP_HW_ADPL",
};

/* AP GSI endpoint carrying each MHI prime direction, following
 * the vendor pipe table: the UL (host to device) direction is
 * the *_CONS pipe and the DL (device to host) direction is the
 * *_PROD pipe.  ADPL is downlink only.
 */
static const int ipa_mpm_ul_endpoint[IPA_MPM_CHAN_COUNT] = {
	[IPA_MPM_CHAN_MHIP_0] = IPA_ENDPOINT_AP_MHI_PRIME_TETH_RX,
	[IPA_MPM_CHAN_MHIP_1] = IPA_ENDPOINT_AP_MODEM_RX,
	[IPA_MPM_CHAN_ADPL] = -1,
};

static const int ipa_mpm_dl_endpoint[IPA_MPM_CHAN_COUNT] = {
	[IPA_MPM_CHAN_MHIP_0] = IPA_ENDPOINT_AP_MHI_PRIME_TETH_TX,
	[IPA_MPM_CHAN_MHIP_1] = IPA_ENDPOINT_AP_MODEM_TX,
	[IPA_MPM_CHAN_ADPL] = IPA_ENDPOINT_AP_MHI_PRIME_DPL_TX,
};

/* The SDX55 is the only external modem on this bus, and there is a
 * single AP IPA, so one manager instance is enough (the vendor
 * driver and the SDX55 rmnet driver make the same assumption).
 */
static struct ipa *ipa_mpm_ipa;

static int ipa_mpm_chan_index(const struct mhi_device_id *id)
{
	int i;

	for (i = 0; i < IPA_MPM_CHAN_COUNT; i++)
		if (!strcmp(id->chan, ipa_mpm_chan_names[i]))
			return i;

	return -EINVAL;
}

/* Program the CCA/ECA pair for one direction of an MHI prime
 * channel.  The rings are the AP GSI endpoint rings, crossed as
 * in the vendor driver: the device channel ring is the AP event
 * ring and the device event ring is the AP transfer ring.
 */
static int ipa_mpm_configure_one(struct ipa *ipa,
				 struct mhi_device *mhi_dev,
				 int index, bool ul)
{
	struct ipa_mpm_channel_context ch_ctx = { };
	struct ipa_mpm_event_context ev_ctx = { };
	struct ipa_endpoint *endpoint;
	struct gsi_channel *channel;
	struct gsi_ring *evt_ring;
	struct mhi_buf cfg[2] = { };
	int endpoint_name;
	int event_id;
	int ret;

	endpoint_name = ul ? ipa_mpm_ul_endpoint[index] :
			     ipa_mpm_dl_endpoint[index];
	if (endpoint_name < 0)
		return 0;	/* direction does not exist (ADPL UL) */

	endpoint = ipa->name_map[endpoint_name];
	if (!endpoint)
		return -ENODEV;

	channel = &ipa->gsi.channel[endpoint->channel_id];
	evt_ring = &ipa->gsi.evt_ring[channel->evt_ring_id].ring;
	event_id = ul ? mhi_dev->ul_event_id : mhi_dev->dl_event_id;

	ch_ctx.chstate = ul ? 0 : 1;
	ch_ctx.chtype = ul ? IPA_MPM_MHI_HOST_UL_CHANNEL :
			     IPA_MPM_MHI_HOST_DL_CHANNEL;
	ch_ctx.erindex = event_id;
	ch_ctx.rbase = evt_ring->addr;
	ch_ctx.rlen = evt_ring->count * IPA_MPM_RING_ELEMENT_SIZE;

	ev_ctx.update_rp_modc = ul ? 1 : 0;
	ev_ctx.update_rp_intmodt = 0;
	ev_ctx.ertype = 1;
	ev_ctx.update_rp_addr =
		gsi_channel_doorbell_addr(&ipa->gsi, endpoint->channel_id);
	ev_ctx.rbase = channel->tre_ring.addr;
	ev_ctx.rlen = channel->tre_ring.count * IPA_MPM_RING_ELEMENT_SIZE;
	ev_ctx.buff_size = IPA_MPM_TRE_BUFF_SIZE;

	cfg[0].buf = &ch_ctx;
	cfg[0].len = sizeof(ch_ctx);
	cfg[0].name = "CCA";
	cfg[1].buf = &ev_ctx;
	cfg[1].len = sizeof(ev_ctx);
	cfg[1].name = "ECA";

	ret = sdx55_mhi_device_configure(mhi_dev,
					 ul ? DMA_TO_DEVICE :
					      DMA_FROM_DEVICE,
					 cfg, ARRAY_SIZE(cfg));
	if (ret)
		dev_warn(ipa->dev,
			 "MPM %s %s CCA/ECA configure failed (%d)\n",
			 ipa_mpm_chan_names[index], ul ? "UL" : "DL", ret);
	else
		dev_info(ipa->dev,
			 "MPM %s %s CCA/ECA programmed: ep=%u chan=%u erindex=%d\n",
			 ipa_mpm_chan_names[index], ul ? "UL" : "DL",
			 endpoint->endpoint_id, endpoint->channel_id,
			 event_id);

	return ret;
}

static int ipa_mpm_mhi_probe(struct mhi_device *mhi_dev,
			     const struct mhi_device_id *id)
{
	struct ipa_mpm_channel *channel;
	struct ipa *ipa = ipa_mpm_ipa;
	int ul_ret, dl_ret;
	bool ul_cfg, dl_cfg;
	int index;

	if (!ipa)
		return -ENODEV;

	index = ipa_mpm_chan_index(id);
	if (index < 0)
		return index;

	mutex_lock(&ipa->mpm.lock);
	channel = &ipa->mpm.channel[index];
	channel->bound = true;
	channel->ul_chan_id = mhi_dev->ul_chan_id;
	channel->dl_chan_id = mhi_dev->dl_chan_id;
	channel->ul_event_id = mhi_dev->ul_event_id;
	channel->dl_event_id = mhi_dev->dl_event_id;
	mutex_unlock(&ipa->mpm.lock);

	dev_set_drvdata(&mhi_dev->dev, (void *)(uintptr_t)index);

	/* Program CCA/ECA.  Non-fatal: the contexts sit in the host
	 * MHI context array until the channels are started in a
	 * later stage, and cellular data must keep running over the
	 * existing SDX55 MHI rmnet path either way.
	 */
	ul_ret = ipa_mpm_configure_one(ipa, mhi_dev, index, true);
	dl_ret = ipa_mpm_configure_one(ipa, mhi_dev, index, false);

	mutex_lock(&ipa->mpm.lock);
	ul_cfg = !ul_ret && ipa_mpm_ul_endpoint[index] >= 0;
	dl_cfg = !dl_ret;
	channel->ul_configured = ul_cfg;
	channel->dl_configured = dl_cfg;
	channel->config_error = ul_ret ? ul_ret : dl_ret;
	mutex_unlock(&ipa->mpm.lock);

	dev_info(ipa->dev,
		 "MPM channel %s bound: ul=%d/%d dl=%d/%d cca=%s%s (not started)\n",
		 id->chan, mhi_dev->ul_chan_id, mhi_dev->ul_event_id,
		 mhi_dev->dl_chan_id, mhi_dev->dl_event_id,
		 ul_cfg ? "ul" : "-",
		 dl_cfg ? "+dl" : "");

	return 0;
}

static void ipa_mpm_mhi_remove(struct mhi_device *mhi_dev)
{
	struct ipa *ipa = ipa_mpm_ipa;
	int index = (int)(uintptr_t)dev_get_drvdata(&mhi_dev->dev);

	if (!ipa || index < 0 || index >= IPA_MPM_CHAN_COUNT)
		return;

	mutex_lock(&ipa->mpm.lock);
	ipa->mpm.channel[index].bound = false;
	ipa->mpm.channel[index].ul_configured = false;
	ipa->mpm.channel[index].dl_configured = false;
	mutex_unlock(&ipa->mpm.lock);

	dev_info(ipa->dev, "MPM channel %s removed\n",
		 ipa_mpm_chan_names[index]);
}

/* Required by the SDX55 MHI core for the DL channels, which carry
 * mhi,lpm-notify and client-managed event rings.  Record only:
 * nothing here may block, it runs in modem power-state paths.
 */
static void ipa_mpm_mhi_status(struct mhi_device *mhi_dev,
			       enum MHI_CB reason)
{
	struct ipa *ipa = ipa_mpm_ipa;
	int index = (int)(uintptr_t)dev_get_drvdata(&mhi_dev->dev);

	if (!ipa || index < 0 || index >= IPA_MPM_CHAN_COUNT)
		return;

	mutex_lock(&ipa->mpm.lock);
	ipa->mpm.channel[index].status_events++;
	ipa->mpm.channel[index].last_status = reason;
	mutex_unlock(&ipa->mpm.lock);
}

static const struct mhi_device_id ipa_mpm_ids[] = {
	{ .chan = "IP_HW_MHIP_0" },	/* tethering pipes */
	{ .chan = "IP_HW_MHIP_1" },	/* USB rmnet pipes */
	{ .chan = "IP_HW_ADPL" },	/* ADPL/DPL downlink pipe */
	{ },
};

static struct mhi_driver ipa_mpm_mhi_driver = {
	.probe = ipa_mpm_mhi_probe,
	.remove = ipa_mpm_mhi_remove,
	.status_cb = ipa_mpm_mhi_status,
	.id_table = ipa_mpm_ids,
	.driver = {
		.name = "ipa-mpm",
		.owner = THIS_MODULE,
		.suppress_bind_attrs = true,
	},
};

int ipa_mpm_register(struct ipa *ipa)
{
	int i, ret;

	mutex_init(&ipa->mpm.lock);
	for (i = 0; i < IPA_MPM_CHAN_COUNT; i++) {
		ipa->mpm.channel[i].ul_chan_id = -1;
		ipa->mpm.channel[i].dl_chan_id = -1;
		ipa->mpm.channel[i].ul_event_id = -1;
		ipa->mpm.channel[i].dl_event_id = -1;
		ipa->mpm.channel[i].last_status = -1;
	}

	ipa_mpm_ipa = ipa;
	ret = sdx55_mhi_driver_register(&ipa_mpm_mhi_driver);
	if (ret) {
		ipa_mpm_ipa = NULL;
		return ret;
	}

	ipa->mpm.registered = true;
	dev_info(ipa->dev, "MPM channel manager registered\n");

	return 0;
}

void ipa_mpm_unregister(struct ipa *ipa)
{
	if (!ipa->mpm.registered)
		return;

	sdx55_mhi_driver_unregister(&ipa_mpm_mhi_driver);
	ipa->mpm.registered = false;
	ipa_mpm_ipa = NULL;
}

#else /* !CONFIG_VENDOR_SDX55 */

int ipa_mpm_register(struct ipa *ipa)
{
	mutex_init(&ipa->mpm.lock);
	return -ENODEV;
}

void ipa_mpm_unregister(struct ipa *ipa)
{
}

#endif /* CONFIG_VENDOR_SDX55 */
