/* SPDX-License-Identifier: GPL-2.0 */

#ifndef _IPA_MPM_H_
#define _IPA_MPM_H_

#include <linux/mutex.h>
#include <linux/types.h>
#include <linux/workqueue.h>

struct ipa;

/* MHI prime channels owned by the MPM (vendor ipa_mpm match table):
 * IP_HW_MHIP_0 carries the tethering pipes, IP_HW_MHIP_1 the USB
 * rmnet pipes and IP_HW_ADPL the ADPL/DPL downlink pipe.  All three
 * are offload channels in the SDX55 MHI description: the host MHI
 * core does not manage their rings, the IPA does.
 */
enum ipa_mpm_chan {
	IPA_MPM_CHAN_MHIP_0,
	IPA_MPM_CHAN_MHIP_1,
	IPA_MPM_CHAN_ADPL,
	IPA_MPM_CHAN_COUNT,
};

struct ipa_mpm_channel {
	bool bound;
	bool ul_configured;	/* UL CCA/ECA programmed */
	bool dl_configured;	/* DL CCA/ECA programmed */
	bool iova_mapped;	/* carved IOVA maps in IPA+PCIe domains */
	bool gsi_started;	/* AP GSI pipes enabled */
	bool remote_started;	/* sdx55_mhi_prepare_for_transfer done */
	bool remote_paused;	/* started, then paused (vendor INIT) */
	bool qmi_offload;	/* modem QMI service ready (APQ) */
	int config_error;	/* last CCA/ECA configure errno, or 0 */
	int stage_error;	/* last IOVA/GSI/remote stage errno, or 0 */
	int ul_chan_id;
	int dl_chan_id;
	int ul_event_id;
	int dl_event_id;
	unsigned int status_events;
	int last_status;
};

/**
 * struct ipa_mpm - MHI prime channel manager state
 * @lock: protects the fields below (MHI probe/remove/status vs sysfs)
 * @registered: MHI driver registered with the SDX55 MHI bus
 * @gsi_work: deferred AP GSI pipe enable (boot-freeze bisect)
 * @channel: per-channel bind state recorded by the MHI callbacks
 */
struct ipa_mpm {
	struct mutex lock;
	bool registered;
	struct delayed_work gsi_work;
	struct ipa_mpm_channel channel[IPA_MPM_CHAN_COUNT];
	/* Vendor ipa-mpm DT resources / carved IOVA allocator */
	u32 chdb_base;
	u32 erdb_base;
	u64 iova_base;
	u64 iova_end;
	u64 iova_next;
	bool iova_fallback;	/* an SMMU domain was absent: phys used */
};

int ipa_mpm_register(struct ipa *ipa);
void ipa_mpm_unregister(struct ipa *ipa);

#endif /* _IPA_MPM_H_ */
