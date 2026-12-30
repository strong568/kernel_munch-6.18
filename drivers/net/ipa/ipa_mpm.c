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
 * This stage only claims the channels and records their channel
 * and event ring ids.  It deliberately does not configure the
 * MHI channel/event contexts (CCA/ECA), does not call
 * sdx55_mhi_prepare_for_transfer(), and does not start the GSI
 * pipes, so the existing cellular data path over the SDX55 MHI
 * rmnet channel is untouched.  Programming the contexts against
 * the GSI endpoint rings is the next stage; until then
 * mhi_prime_state reports mpm=bound:<n>/3 with the recorded ids,
 * which proves the external modem exposes the channels and this
 * driver owns them.
 */

#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/string.h>

#include "ipa.h"
#include "ipa_mpm.h"

#ifdef CONFIG_VENDOR_SDX55

#include "../../vendor/sdx55/mhi/mhi.h"

static const char *const ipa_mpm_chan_names[IPA_MPM_CHAN_COUNT] = {
	[IPA_MPM_CHAN_MHIP_0] = "IP_HW_MHIP_0",
	[IPA_MPM_CHAN_MHIP_1] = "IP_HW_MHIP_1",
	[IPA_MPM_CHAN_ADPL] = "IP_HW_ADPL",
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

static int ipa_mpm_mhi_probe(struct mhi_device *mhi_dev,
			     const struct mhi_device_id *id)
{
	struct ipa_mpm_channel *channel;
	struct ipa *ipa = ipa_mpm_ipa;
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

	dev_info(ipa->dev,
		 "MPM channel %s bound: ul=%d/%d dl=%d/%d (not started)\n",
		 id->chan, mhi_dev->ul_chan_id, mhi_dev->ul_event_id,
		 mhi_dev->dl_chan_id, mhi_dev->dl_event_id);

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
