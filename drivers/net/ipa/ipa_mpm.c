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
 * This stage claims the channels, maps the AP GSI rings and
 * doorbells into the carved IOVA window shared by the IPA and
 * PCIe SMMU domains (vendor ipa_mpm_smmu_map sequence), programs
 * their MHI channel and event contexts (CCA/ECA) against the AP
 * GSI endpoint rings.  The AP GSI pipes are enabled from a
 * delayed work item, one bisect piece at a time after the
 * aef67e2 boot freeze; the remote (external modem) channels are
 * not started yet.  QMI offload readiness is the
 * APQ modem QMI service state (no INIT_DRIVER to an external
 * modem); data/tethering readiness is reported in
 * mhi_prime_state.  Every stage is non-fatal and recorded: a
 * failure leaves cellular data on the existing SDX55 MHI rmnet
 * path and reboot shutdown bounded (shutdown is untouched).
 * following the vendor ipa_mpm probe sequence: the CCA ring is
 * the AP GSI event ring and the ECA ring is the AP GSI transfer
 * ring (the two IPAs share the descriptor rings, crossed), with
 * the ECA update_rp_addr pointing at the AP GSI channel doorbell.
 * mhi_prime_state reports every stage in order (iova, cca, gsi,
 * remote, qmi, data, teth), which proves each stage after boot
 * without dmesg.
 */

#include <linux/array_size.h>
#include <linux/bitops.h>
#include <linux/build_bug.h>
#include <linux/errno.h>
#include <linux/iommu.h>
#include <linux/io.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/of.h>
#include <linux/pm_runtime.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/vmalloc.h>
#include <linux/workqueue.h>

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


/* Carved IOVA mapping, following vendor ipa_mpm_smmu_map(): the
 * same IOVA in the carved window (DT qcom,iova-mapping) is mapped
 * to the same physical page in both the IPA AP context bank and
 * the PCIe (external modem) SMMU domain, so the AP GSI and the
 * device IPA address the shared rings identically.  If a domain
 * is absent (SMMU bypass), fall back to the physical address and
 * record it; the stage still completes and is provable in sysfs.
 */
struct ipa_mpm_map {
	u64 iova;	/* carved IOVA (or phys on fallback) */
	u64 phys;
	size_t size;	/* page-rounded mapped size, 0 if fallback */
	bool mapped_ipa;
	bool mapped_pcie;
};

static int ipa_mpm_map_page(struct ipa *ipa, struct mhi_device *mhi_dev,
			    phys_addr_t phys, size_t size, bool both,
			    struct ipa_mpm_map *map)
{
	struct iommu_domain *ipa_dom, *pcie_dom;
	phys_addr_t pa = phys & PAGE_MASK;
	size_t sz = PAGE_ALIGN(size + (phys & ~PAGE_MASK));
	u64 iova;
	int ret;

	memset(map, 0, sizeof(*map));
	map->phys = phys;

	mutex_lock(&ipa->mpm.lock);
	iova = ALIGN(ipa->mpm.iova_next, PAGE_SIZE);
	if (!ipa->mpm.iova_base || iova + sz > ipa->mpm.iova_end) {
		mutex_unlock(&ipa->mpm.lock);
		map->iova = phys;
		ipa->mpm.iova_fallback = true;
		return 0;
	}
	ipa->mpm.iova_next = iova + sz;
	mutex_unlock(&ipa->mpm.lock);

	ipa_dom = iommu_get_domain_for_dev(ipa->dev);
	pcie_dom = (mhi_dev->mhi_cntrl && mhi_dev->mhi_cntrl->dev) ?
		iommu_get_domain_for_dev(mhi_dev->mhi_cntrl->dev) : NULL;

	if (both && ipa_dom) {
		ret = iommu_map(ipa_dom, iova, pa, sz,
				IOMMU_READ | IOMMU_WRITE, GFP_KERNEL);
		if (ret) {
			dev_warn(ipa->dev,
				 "MPM IOVA map IPA domain failed: iova=%#llx phys=%#llx size=%zu (%d)\n",
				 iova, (u64)pa, sz, ret);
			return ret;
		}
		map->mapped_ipa = true;
	}
	if (pcie_dom) {
		ret = iommu_map(pcie_dom, iova, pa, sz,
				IOMMU_READ | IOMMU_WRITE, GFP_KERNEL);
		if (ret) {
			dev_warn(ipa->dev,
				 "MPM IOVA map PCIe domain failed: iova=%#llx phys=%#llx size=%zu (%d)\n",
				 iova, (u64)pa, sz, ret);
			if (map->mapped_ipa)
				iommu_unmap(ipa_dom, iova, sz);
			return ret;
		}
		map->mapped_pcie = true;
	}

	if (!map->mapped_ipa && !map->mapped_pcie) {
		/* SMMU bypass on both sides: physical addressing */
		map->iova = phys;
		ipa->mpm.iova_fallback = true;
		return 0;
	}

	map->iova = iova + (phys & ~PAGE_MASK);
	map->size = sz;
	return 0;
}

static void ipa_mpm_unmap_page(struct ipa *ipa, struct mhi_device *mhi_dev,
			       struct ipa_mpm_map *map)
{
	struct iommu_domain *dom;
	u64 iova = map->iova & PAGE_MASK;

	if (!map->size)
		return;
	if (map->mapped_pcie && mhi_dev->mhi_cntrl &&
	    mhi_dev->mhi_cntrl->dev) {
		dom = iommu_get_domain_for_dev(mhi_dev->mhi_cntrl->dev);
		if (dom)
			iommu_unmap(dom, iova, map->size);
	}
	if (map->mapped_ipa) {
		dom = iommu_get_domain_for_dev(ipa->dev);
		if (dom)
			iommu_unmap(dom, iova, map->size);
	}
	map->size = 0;
}

/* Per-direction maps kept for remove/SSR cleanup */
struct ipa_mpm_dir_maps {
	struct ipa_mpm_map evt_ring;
	struct ipa_mpm_map tre_ring;
	struct ipa_mpm_map doorbell;
	bool valid;
};
static struct ipa_mpm_dir_maps ipa_mpm_maps[IPA_MPM_CHAN_COUNT][2];

/* Physical address of a GSI ring.  Rings come from
 * dma_alloc_coherent(), whose CPU address is a non-linear remap
 * on arm64, so virt_to_phys() on it yields a bogus address above
 * the SMMU output range and iommu_map() fails with -ERANGE.
 * Resolve through the page instead; the coherent allocation is
 * physically contiguous, so one base covers the whole ring.
 */
static phys_addr_t ipa_mpm_ring_phys(void *virt)
{
	struct page *page = is_vmalloc_addr(virt) ?
		vmalloc_to_page(virt) : virt_to_page(virt);

	return page_to_phys(page) + offset_in_page(virt);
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

	/* IOVA stage: map both rings (IPA+PCIe domains) and the AP
	 * GSI channel doorbell (PCIe domain: the device IPA writes
	 * update_rp there) into the carved window.
	 */
	{
		struct ipa_mpm_dir_maps *maps =
			&ipa_mpm_maps[index][ul ? 0 : 1];

		ret = ipa_mpm_map_page(ipa, mhi_dev,
				       ipa_mpm_ring_phys(evt_ring->virt),
				       evt_ring->count *
					       IPA_MPM_RING_ELEMENT_SIZE,
				       true, &maps->evt_ring);
		if (ret)
			return ret;
		ret = ipa_mpm_map_page(ipa, mhi_dev,
				       ipa_mpm_ring_phys(channel->tre_ring.virt),
				       channel->tre_ring.count *
					       IPA_MPM_RING_ELEMENT_SIZE,
				       true, &maps->tre_ring);
		if (ret) {
			ipa_mpm_unmap_page(ipa, mhi_dev, &maps->evt_ring);
			return ret;
		}
		ret = ipa_mpm_map_page(ipa, mhi_dev,
				       gsi_channel_doorbell_addr(&ipa->gsi,
						endpoint->channel_id),
				       sizeof(u32), false, &maps->doorbell);
		if (ret) {
			ipa_mpm_unmap_page(ipa, mhi_dev, &maps->tre_ring);
			ipa_mpm_unmap_page(ipa, mhi_dev, &maps->evt_ring);
			return ret;
		}
		maps->valid = true;
	}

	ch_ctx.chstate = ul ? 0 : 1;
	ch_ctx.chtype = ul ? IPA_MPM_MHI_HOST_UL_CHANNEL :
			     IPA_MPM_MHI_HOST_DL_CHANNEL;
	ch_ctx.erindex = event_id;
	ch_ctx.rbase = ipa_mpm_maps[index][ul ? 0 : 1].evt_ring.iova;
	ch_ctx.rlen = evt_ring->count * IPA_MPM_RING_ELEMENT_SIZE;

	ev_ctx.update_rp_modc = ul ? 1 : 0;
	ev_ctx.update_rp_intmodt = 0;
	ev_ctx.ertype = 1;
	ev_ctx.update_rp_addr =
		ipa_mpm_maps[index][ul ? 0 : 1].doorbell.iova;
	ev_ctx.rbase = ipa_mpm_maps[index][ul ? 0 : 1].tre_ring.iova;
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


/* GSI pipe stage: enable the AP endpoints for this channel
 * (guarded by the enabled bitmap so the modem netdev endpoints,
 * which ipa_open() also enables, are never double-started), plus
 * the LAN TX endpoint that feeds the tethering/rmnet pipes.
 * Runtime PM keeps IPA powered for the channel start commands.
 */
static int ipa_mpm_gsi_start(struct ipa *ipa, int index)
{
	static const int lan_tx = IPA_ENDPOINT_AP_LAN_TX;
	int names[3] = { ipa_mpm_ul_endpoint[index],
			 ipa_mpm_dl_endpoint[index], lan_tx };
	int i, ret = 0;

	ret = pm_runtime_get_sync(ipa->dev);
	if (ret < 0) {
		pm_runtime_put_noidle(ipa->dev);
		return ret;
	}
	/* pm_runtime_get_sync() returns 1 when the device was already
	 * active; that is not a stage result.  After a modem SSR the
	 * AP endpoints are still enabled, so every endpoint below is
	 * skipped and the leaked 1 was recorded as stage_error=1
	 * (MHIP_1/ADPL "failed (1)" on rebind, bugreport 05:36).
	 */
	ret = 0;
	for (i = 0; i < ARRAY_SIZE(names); i++) {
		struct ipa_endpoint *ep;

		if (names[i] < 0)
			continue;
		ep = ipa->name_map[names[i]];
		if (!ep || test_bit(ep->endpoint_id, ipa->enabled))
			continue;
		ret = ipa_endpoint_enable_one(ep);
		if (ret) {
			dev_warn(ipa->dev,
				 "MPM %s GSI pipe ep=%u start failed (%d)\n",
				 ipa_mpm_chan_names[index],
				 ep->endpoint_id, ret);
			break;
		}
		dev_info(ipa->dev, "MPM %s GSI pipe ep=%u chan=%u started\n",
			 ipa_mpm_chan_names[index], ep->endpoint_id,
			 ep->channel_id);
	}
	pm_runtime_mark_last_busy(ipa->dev);
	pm_runtime_put_autosuspend(ipa->dev);
	return ret;
}

/* Write one doorbell register by physical address. */
static void ipa_mpm_write_db(u32 addr, u32 wp)
{
	void __iomem *db;

	if (!addr)
		return;
	db = ioremap(addr, sizeof(u32));
	if (db) {
		iowrite32(wp, db);
		iounmap(db);
	}
}

/* Ring the initial doorbells, full vendor sequence: transfer ring
 * write pointers at the last ring element, event ring doorbells
 * one element past the ring so read/write pointers never meet.
 * Both host (AP GSI) and device (modem IPA, via the chdb/erdb
 * bases) doorbells are rung for each direction.  Ringing only
 * the two transfer doorbells left the device event rings
 * unprimed: the first channel started and the modem then failed
 * the remaining START commands with -EIO and dropped signal.
 */
static void __maybe_unused ipa_mpm_ring_doorbells(struct ipa *ipa, int index)
{
	int ul_name = ipa_mpm_ul_endpoint[index];
	int dl_name = ipa_mpm_dl_endpoint[index];
	struct ipa_mpm_channel *channel = &ipa->mpm.channel[index];

	if (ul_name >= 0 && ipa->name_map[ul_name]) {
		struct ipa_endpoint *ep = ipa->name_map[ul_name];
		struct gsi_channel *ch = &ipa->gsi.channel[ep->channel_id];
		struct gsi_ring *evt =
			&ipa->gsi.evt_ring[ch->evt_ring_id].ring;
		u32 tre = ipa_mpm_maps[index][0].tre_ring.iova;
		u32 er = ipa_mpm_maps[index][0].evt_ring.iova;

		/* Host UL transfer ring doorbell */
		ipa_mpm_write_db(gsi_channel_doorbell_addr(&ipa->gsi,
							   ep->channel_id),
				 tre + (ch->tre_ring.count - 1) *
					 IPA_MPM_RING_ELEMENT_SIZE);
		/* Host UL event ring doorbell */
		ipa_mpm_write_db(gsi_evt_ring_doorbell_addr(&ipa->gsi,
							    ch->evt_ring_id),
				 er + (evt->count + 1) *
					 IPA_MPM_RING_ELEMENT_SIZE);
		/* Device UL event ring doorbell */
		if (ipa->mpm.erdb_base && channel->ul_event_id >= 0)
			ipa_mpm_write_db(ipa->mpm.erdb_base +
					 channel->ul_event_id * 8,
					 tre + (ch->tre_ring.count + 1) *
						 IPA_MPM_RING_ELEMENT_SIZE);
	}
	if (dl_name >= 0 && ipa->name_map[dl_name]) {
		struct ipa_endpoint *ep = ipa->name_map[dl_name];
		struct gsi_channel *ch = &ipa->gsi.channel[ep->channel_id];
		struct gsi_ring *evt =
			&ipa->gsi.evt_ring[ch->evt_ring_id].ring;
		u32 tre = ipa_mpm_maps[index][1].tre_ring.iova;
		u32 er = ipa_mpm_maps[index][1].evt_ring.iova;

		/* Device DL transfer ring doorbell */
		if (ipa->mpm.chdb_base && channel->dl_chan_id >= 0)
			ipa_mpm_write_db(ipa->mpm.chdb_base +
					 channel->dl_chan_id * 8,
					 tre + (ch->tre_ring.count - 1) *
						 IPA_MPM_RING_ELEMENT_SIZE);
		/* Device DL event ring doorbell */
		if (ipa->mpm.erdb_base && channel->dl_event_id >= 0)
			ipa_mpm_write_db(ipa->mpm.erdb_base +
					 channel->dl_event_id * 8,
					 er + (evt->count + 1) *
						 IPA_MPM_RING_ELEMENT_SIZE);
		/* Host DL event ring doorbell */
		ipa_mpm_write_db(gsi_evt_ring_doorbell_addr(&ipa->gsi,
							    ch->evt_ring_id),
				 tre + (ch->tre_ring.count + 1) *
					 IPA_MPM_RING_ELEMENT_SIZE);
	}
	dev_info(ipa->dev, "MPM %s initial doorbells rung\n",
		 ipa_mpm_chan_names[index]);
}

/* Undo the GSI pipes this manager enabled when the remote start
 * fails, so a half-started prime channel cannot disturb the
 * modem or the existing SDX55 MHI rmnet data path.  The modem
 * TX/RX and LAN TX endpoints are shared with the rmnet netdev
 * and are never disabled here.
 */
static void __maybe_unused ipa_mpm_gsi_stop(struct ipa *ipa, int index)
{
	static const int keep[] = {
		IPA_ENDPOINT_AP_MODEM_TX,
		IPA_ENDPOINT_AP_MODEM_RX,
		IPA_ENDPOINT_AP_LAN_TX,
	};
	int names[2] = { ipa_mpm_ul_endpoint[index],
			 ipa_mpm_dl_endpoint[index] };
	int i, j;

	for (i = 0; i < ARRAY_SIZE(names); i++) {
		struct ipa_endpoint *ep;
		bool shared = false;

		if (names[i] < 0)
			continue;
		for (j = 0; j < ARRAY_SIZE(keep); j++)
			if (names[i] == keep[j])
				shared = true;
		ep = ipa->name_map[names[i]];
		if (!ep || shared ||
		    !test_bit(ep->endpoint_id, ipa->enabled))
			continue;
		ipa_endpoint_disable_one(ep);
		dev_info(ipa->dev, "MPM %s GSI pipe ep=%u stopped\n",
			 ipa_mpm_chan_names[index], ep->endpoint_id);
	}
}

/* Deferred GSI stage, first piece re-added after the aef67e2
 * boot freeze and the 0d8c031 safe build (boot confirmed normal
 * on device).  Exactly one variable changes in this build: the
 * AP GSI pipes are enabled, from delayed work well after probe
 * and boot, instead of from MHI probe.  No PCIe/device vote, no
 * remote channel start or pause, and no doorbell of any kind:
 * the modem and the existing SDX55 MHI rmnet path are still not
 * touched, so if boot, signal or data regress, the GSI pipe
 * start alone is the suspect; if they stay normal, the next
 * piece (vote, then remote start, doorbells, pause) can be
 * added on top, one at a time.
 */
#define IPA_MPM_GSI_DELAY_MS	20000
#define IPA_MPM_GSI_RETRY_MS	5000
#define IPA_MPM_GSI_MAX_RETRIES	12

static unsigned int ipa_mpm_gsi_retries;

static void ipa_mpm_gsi_work(struct work_struct *work)
{
	struct ipa *ipa = ipa_mpm_ipa;
	int index;

	if (!ipa || ipa->shutting_down)
		return;

	/* Endpoint enable needs the setup stage (GSI firmware,
	 * endpoint setup) finished; wait for it, bounded.
	 */
	if (!ipa->setup_complete) {
		if (ipa_mpm_gsi_retries++ < IPA_MPM_GSI_MAX_RETRIES) {
			dev_info(ipa->dev,
				 "MPM deferred GSI stage waiting for IPA setup (%u/%d)\n",
				 ipa_mpm_gsi_retries,
				 IPA_MPM_GSI_MAX_RETRIES);
			schedule_delayed_work(&ipa->mpm.gsi_work,
					      msecs_to_jiffies(IPA_MPM_GSI_RETRY_MS));
		} else {
			dev_warn(ipa->dev,
				 "MPM deferred GSI stage gave up: IPA setup incomplete\n");
		}
		return;
	}

	for (index = 0; index < IPA_MPM_CHAN_COUNT; index++) {
		struct ipa_mpm_channel *channel = &ipa->mpm.channel[index];
		bool bound, configured;
		int ret;

		if (ipa->shutting_down)
			return;

		mutex_lock(&ipa->mpm.lock);
		bound = channel->bound;
		configured = channel->iova_mapped &&
			     !channel->config_error;
		mutex_unlock(&ipa->mpm.lock);

		if (!bound || !configured)
			continue;

		ret = ipa_mpm_gsi_start(ipa, index);

		mutex_lock(&ipa->mpm.lock);
		channel->gsi_started = !ret;
		channel->stage_error = ret;
		channel->qmi_offload = ipa->qmi.modem_ready;
		mutex_unlock(&ipa->mpm.lock);

		dev_info(ipa->dev,
			 "MPM %s deferred GSI stage %s (%d), remote untouched\n",
			 ipa_mpm_chan_names[index],
			 ret ? "failed" : "done", ret);
	}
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
	channel->iova_mapped = !channel->config_error;
	mutex_unlock(&ipa->mpm.lock);

	/* Boot-freeze bisect, next piece: 0d8c031 (IOVA + CCA/ECA
	 * only, nothing started from probe) is confirmed to boot
	 * normal on device.  Re-add exactly one piece, deferred
	 * out of probe: enabling the AP GSI pipes from delayed
	 * work.  Still no vote, no remote start/pause and no
	 * doorbell, so the modem stays untouched and a regression
	 * here isolates the GSI start alone.
	 * QMI offload readiness is the APQ modem QMI service
	 * state; mhi_prime_state derives it live from ipa->qmi.
	 */
	{
		mutex_lock(&ipa->mpm.lock);
		channel->gsi_started = false;
		channel->remote_started = false;
		channel->remote_paused = false;
		channel->stage_error = 0;
		channel->qmi_offload = ipa->qmi.modem_ready;
		mutex_unlock(&ipa->mpm.lock);
		if (!channel->config_error) {
			ipa_mpm_gsi_retries = 0;
			mod_delayed_work(system_wq, &ipa->mpm.gsi_work,
					 msecs_to_jiffies(IPA_MPM_GSI_DELAY_MS));
		}
		dev_info(ipa->dev,
			 "MPM %s deferred GSI stage scheduled, remote untouched\n",
			 id->chan);
	}

	dev_info(ipa->dev,
		 "MPM channel %s bound: ul=%d/%d dl=%d/%d cca=%s%s iova=%d gsi=%d remote=%d paused=%d qmi=%d stage_error=%d\n",
		 id->chan, mhi_dev->ul_chan_id, mhi_dev->ul_event_id,
		 mhi_dev->dl_chan_id, mhi_dev->dl_event_id,
		 ul_cfg ? "ul" : "-",
		 dl_cfg ? "+dl" : "",
		 channel->iova_mapped, channel->gsi_started,
		 channel->remote_started, channel->remote_paused,
		 ipa->qmi.modem_ready,
		 channel->stage_error);

	return 0;
}

static void ipa_mpm_mhi_remove(struct mhi_device *mhi_dev)
{
	struct ipa *ipa = ipa_mpm_ipa;
	int index = (int)(uintptr_t)dev_get_drvdata(&mhi_dev->dev);

	if (!ipa || index < 0 || index >= IPA_MPM_CHAN_COUNT)
		return;

	if (ipa->mpm.channel[index].remote_started)
		sdx55_mhi_unprepare_from_transfer(mhi_dev);
	{
		int dir;

		for (dir = 0; dir < 2; dir++) {
			struct ipa_mpm_dir_maps *maps =
				&ipa_mpm_maps[index][dir];

			if (!maps->valid)
				continue;
			ipa_mpm_unmap_page(ipa, mhi_dev, &maps->doorbell);
			ipa_mpm_unmap_page(ipa, mhi_dev, &maps->tre_ring);
			ipa_mpm_unmap_page(ipa, mhi_dev, &maps->evt_ring);
			maps->valid = false;
		}
	}

	mutex_lock(&ipa->mpm.lock);
	/* A modem SSR removes all three channels before rebind.
	 * Their carved IOVA mappings were just unmapped above, so
	 * once no channel is bound and no mapping remains, rewind
	 * the carved allocator; otherwise every SSR cycle leaks
	 * window space until mapping falls back to physical.
	 */
	{
		bool any_bound = false, any_map = false;
		int i, dir;

		for (i = 0; i < IPA_MPM_CHAN_COUNT; i++)
			if (i != index && ipa->mpm.channel[i].bound)
				any_bound = true;
		for (i = 0; i < IPA_MPM_CHAN_COUNT; i++)
			for (dir = 0; dir < 2; dir++)
				if (ipa_mpm_maps[i][dir].valid)
					any_map = true;
		if (!any_bound && !any_map && ipa->mpm.iova_base)
			ipa->mpm.iova_next = ipa->mpm.iova_base;
	}
	ipa->mpm.channel[index].bound = false;
	ipa->mpm.channel[index].ul_configured = false;
	ipa->mpm.channel[index].dl_configured = false;
	ipa->mpm.channel[index].iova_mapped = false;
	ipa->mpm.channel[index].gsi_started = false;
	ipa->mpm.channel[index].remote_started = false;
	ipa->mpm.channel[index].remote_paused = false;
	ipa->mpm.channel[index].qmi_offload = false;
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
	INIT_DELAYED_WORK(&ipa->mpm.gsi_work, ipa_mpm_gsi_work);

	/* Vendor ipa-mpm DT resources: modem doorbell bases and the
	 * carved IOVA window shared by the IPA and PCIe SMMUs.
	 */
	{
		struct device_node *np;
		u32 vals[2];

		np = of_find_compatible_node(NULL, NULL, "qcom,ipa-mpm");
		if (np) {
			of_property_read_u32(np, "qcom,mhi-chdb-base",
					     &ipa->mpm.chdb_base);
			of_property_read_u32(np, "qcom,mhi-erdb-base",
					     &ipa->mpm.erdb_base);
			if (!of_property_read_u32_array(np,
							"qcom,iova-mapping",
							vals, 2)) {
				ipa->mpm.iova_base = vals[0];
				ipa->mpm.iova_end = (u64)vals[0] + vals[1];
				ipa->mpm.iova_next = vals[0];
			}
			of_node_put(np);
		}
		dev_info(ipa->dev,
			 "MPM resources chdb=%#x erdb=%#x iova=%#llx-%#llx\n",
			 ipa->mpm.chdb_base, ipa->mpm.erdb_base,
			 ipa->mpm.iova_base, ipa->mpm.iova_end);
	}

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

	cancel_delayed_work_sync(&ipa->mpm.gsi_work);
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
