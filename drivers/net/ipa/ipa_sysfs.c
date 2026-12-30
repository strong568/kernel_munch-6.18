// SPDX-License-Identifier: GPL-2.0

/* Copyright (C) 2021-2024 Linaro Ltd. */

#include <linux/device.h>
#include <linux/netdevice.h>
#include <linux/sysfs.h>
#include <linux/types.h>

#include "ipa.h"
#include "ipa_endpoint.h"
#include "ipa_sysfs.h"
#include "ipa_version.h"

static const char *ipa_version_string(struct ipa *ipa)
{
	switch (ipa->version) {
	case IPA_VERSION_3_0:
		return "3.0";
	case IPA_VERSION_3_1:
		return "3.1";
	case IPA_VERSION_3_5:
		return "3.5";
	case IPA_VERSION_3_5_1:
		return "3.5.1";
	case IPA_VERSION_4_0:
		return "4.0";
	case IPA_VERSION_4_1:
		return "4.1";
	case IPA_VERSION_4_2:
		return "4.2";
	case IPA_VERSION_4_5:
		return "4.5";
	case IPA_VERSION_4_7:
		return "4.7";
	case IPA_VERSION_4_9:
		return "4.9";
	case IPA_VERSION_4_11:
		return "4.11";
	case IPA_VERSION_5_0:
		return "5.0";
	case IPA_VERSION_5_1:
		return "5.1";
	case IPA_VERSION_5_5:
		return "5.5";
	default:
		return "0.0";	/* Should not happen */
	}
}

static ssize_t
version_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct ipa *ipa = dev_get_drvdata(dev);

	return sysfs_emit(buf, "%s\n", ipa_version_string(ipa));
}

static DEVICE_ATTR_RO(version);


/* Persistent proof of where GSI firmware load / IPA setup got to.
 * dmesg lines from early boot are easily evicted from the ring buffer
 * on Android, so expose the state in sysfs where it can be read at
 * any time: cat /sys/bus/platform/devices/<ipa>/setup_state etc.
 */
static ssize_t
setup_state_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct ipa *ipa = dev_get_drvdata(dev);

	return sysfs_emit(buf, "%s\n",
			  ipa->setup_complete ? "complete" : "incomplete");
}
static DEVICE_ATTR_RO(setup_state);

static ssize_t
setup_stage_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct ipa *ipa = dev_get_drvdata(dev);

	return sysfs_emit(buf, "%s\n",
			  ipa->setup_stage ? ipa->setup_stage : "unknown");
}
static DEVICE_ATTR_RO(setup_stage);

static ssize_t
setup_error_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct ipa *ipa = dev_get_drvdata(dev);

	return sysfs_emit(buf, "%d\n", ipa->setup_error);
}
static DEVICE_ATTR_RO(setup_error);

static ssize_t
fw_loaded_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct ipa *ipa = dev_get_drvdata(dev);

	return sysfs_emit(buf, "%d\n", ipa->fw_loaded);
}
static DEVICE_ATTR_RO(fw_loaded);

static ssize_t
fw_retries_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct ipa *ipa = dev_get_drvdata(dev);

	return sysfs_emit(buf, "%u\n", ipa->fw_retries);
}
static DEVICE_ATTR_RO(fw_retries);

static ssize_t
modem_netdev_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct ipa *ipa = dev_get_drvdata(dev);

	return sysfs_emit(buf, "%s\n",
			  ipa->modem_netdev ? ipa->modem_netdev->name : "none");
}
static DEVICE_ATTR_RO(modem_netdev);

static ssize_t
qmi_modem_ready_show(struct device *dev, struct device_attribute *attr,
		     char *buf)
{
	struct ipa *ipa = dev_get_drvdata(dev);

	return sysfs_emit(buf, "%d\n", ipa->qmi.modem_ready);
}
static DEVICE_ATTR_RO(qmi_modem_ready);

static ssize_t
mhi_prime_state_show(struct device *dev, struct device_attribute *attr,
		     char *buf)
{
	struct ipa *ipa = dev_get_drvdata(dev);
	struct ipa_endpoint *rmnet_tx = ipa->name_map[IPA_ENDPOINT_AP_MODEM_TX];
	struct ipa_endpoint *rmnet_rx = ipa->name_map[IPA_ENDPOINT_AP_MODEM_RX];
	struct ipa_endpoint *teth_tx =
		ipa->name_map[IPA_ENDPOINT_AP_MHI_PRIME_TETH_TX];
	struct ipa_endpoint *teth_rx =
		ipa->name_map[IPA_ENDPOINT_AP_MHI_PRIME_TETH_RX];
	struct ipa_endpoint *dpl_tx =
		ipa->name_map[IPA_ENDPOINT_AP_MHI_PRIME_DPL_TX];

	if (!teth_tx || !teth_rx || !dpl_tx)
		return sysfs_emit(buf, "none\n");

	/* Endpoints defined; report how many MHI prime offload
	 * channels the MPM has claimed from the external modem, the
	 * channel/event ids it recorded for each, and how many of
	 * the five directions (UL+DL for MHIP_0/MHIP_1, DL only for
	 * ADPL) have CCA/ECA contexts programmed.  The channels are
	 * configured, not started.
	 */
	{
		struct ipa_mpm_channel chan[IPA_MPM_CHAN_COUNT];
		bool registered;
		int bound = 0, programmed = 0, config_error = 0, i, len;

		mutex_lock(&ipa->mpm.lock);
		registered = ipa->mpm.registered;
		for (i = 0; i < IPA_MPM_CHAN_COUNT; i++) {
			chan[i] = ipa->mpm.channel[i];
			if (chan[i].bound)
				bound++;
			if (chan[i].ul_configured)
				programmed++;
			if (chan[i].dl_configured)
				programmed++;
			if (chan[i].config_error && !config_error)
				config_error = chan[i].config_error;
		}
		mutex_unlock(&ipa->mpm.lock);

		len = sysfs_emit(buf,
			"endpoints-defined rmnet=%u/%u,%u/%u teth=%u/%u,%u/%u dpl=%u/%u ",
			rmnet_tx->endpoint_id, rmnet_tx->channel_id,
			rmnet_rx->endpoint_id, rmnet_rx->channel_id,
			teth_tx->endpoint_id, teth_tx->channel_id,
			teth_rx->endpoint_id, teth_rx->channel_id,
			dpl_tx->endpoint_id, dpl_tx->channel_id);
		if (!registered)
			return len + sysfs_emit_at(buf, len, "mpm=pending\n");

		len += sysfs_emit_at(buf, len,
			"mpm=bound:%d/%d mhip0=%d/%d,%d/%d mhip1=%d/%d,%d/%d adpl=%d/%d,%d/%d ",
			bound, IPA_MPM_CHAN_COUNT,
			chan[IPA_MPM_CHAN_MHIP_0].ul_chan_id,
			chan[IPA_MPM_CHAN_MHIP_0].ul_event_id,
			chan[IPA_MPM_CHAN_MHIP_0].dl_chan_id,
			chan[IPA_MPM_CHAN_MHIP_0].dl_event_id,
			chan[IPA_MPM_CHAN_MHIP_1].ul_chan_id,
			chan[IPA_MPM_CHAN_MHIP_1].ul_event_id,
			chan[IPA_MPM_CHAN_MHIP_1].dl_chan_id,
			chan[IPA_MPM_CHAN_MHIP_1].dl_event_id,
			chan[IPA_MPM_CHAN_ADPL].ul_chan_id,
			chan[IPA_MPM_CHAN_ADPL].ul_event_id,
			chan[IPA_MPM_CHAN_ADPL].dl_chan_id,
			chan[IPA_MPM_CHAN_ADPL].dl_event_id);

		/* All-stage proof, one field per stage, in order:
		 * iova (carved maps), cca, gsi pipes, remote start,
		 * qmi offload (live modem QMI state), data (rmnet
		 * MHIP_1 ready + netdev), teth (MHIP_0 ready).
		 */
		{
			int iova = 0, gsi = 0, remote = 0, paused = 0, stage_error = 0;
			bool qmi = ipa->qmi.modem_ready;
			bool data, teth;

			for (i = 0; i < IPA_MPM_CHAN_COUNT; i++) {
				if (chan[i].iova_mapped)
					iova++;
				if (chan[i].gsi_started)
					gsi++;
				if (chan[i].remote_started)
					remote++;
				if (chan[i].remote_paused)
					paused++;
				if (chan[i].stage_error && !stage_error)
					stage_error = chan[i].stage_error;
			}
			data = qmi && ipa->modem_netdev &&
			       chan[IPA_MPM_CHAN_MHIP_1].remote_started &&
			       chan[IPA_MPM_CHAN_MHIP_1].gsi_started;
			teth = qmi &&
			       chan[IPA_MPM_CHAN_MHIP_0].remote_started &&
			       chan[IPA_MPM_CHAN_MHIP_0].gsi_started;

			len += sysfs_emit_at(buf, len,
				"iova=mapped:%d/%d%s cca=programmed:%d/5 gsi=started:%d/%d remote=started:%d/%d paused:%d/%d qmi=offload:%d data=ipa:%d teth=ready:%d",
				iova, IPA_MPM_CHAN_COUNT,
				ipa->mpm.iova_fallback ? "(fallback)" : "",
				programmed, gsi, IPA_MPM_CHAN_COUNT,
				remote, IPA_MPM_CHAN_COUNT, paused,
				IPA_MPM_CHAN_COUNT, qmi, data, teth);
			if (config_error || stage_error)
				return len + sysfs_emit_at(buf, len,
					" error=%d\n",
					config_error ? config_error :
						       stage_error);
			return len + sysfs_emit_at(buf, len, "\n");
		}
	}
}
static DEVICE_ATTR_RO(mhi_prime_state);

static struct attribute *ipa_attrs[] = {
	&dev_attr_version.attr,
	&dev_attr_setup_state.attr,
	&dev_attr_setup_stage.attr,
	&dev_attr_setup_error.attr,
	&dev_attr_fw_loaded.attr,
	&dev_attr_fw_retries.attr,
	&dev_attr_modem_netdev.attr,
	&dev_attr_qmi_modem_ready.attr,
	&dev_attr_mhi_prime_state.attr,
	NULL
};

const struct attribute_group ipa_attribute_group = {
	.attrs		= ipa_attrs,
};

static const char *ipa_offload_string(struct ipa *ipa)
{
	return ipa->version < IPA_VERSION_4_5 ? "MAPv4" : "MAPv5";
}

static ssize_t rx_offload_show(struct device *dev,
			       struct device_attribute *attr, char *buf)
{
	struct ipa *ipa = dev_get_drvdata(dev);

	return sysfs_emit(buf, "%s\n", ipa_offload_string(ipa));
}

static DEVICE_ATTR_RO(rx_offload);

static ssize_t tx_offload_show(struct device *dev,
			       struct device_attribute *attr, char *buf)
{
	struct ipa *ipa = dev_get_drvdata(dev);

	return sysfs_emit(buf, "%s\n", ipa_offload_string(ipa));
}

static DEVICE_ATTR_RO(tx_offload);

static struct attribute *ipa_feature_attrs[] = {
	&dev_attr_rx_offload.attr,
	&dev_attr_tx_offload.attr,
	NULL
};

const struct attribute_group ipa_feature_attribute_group = {
	.name		= "feature",
	.attrs		= ipa_feature_attrs,
};

static umode_t ipa_endpoint_id_is_visible(struct kobject *kobj,
					  struct attribute *attr, int n)
{
	struct ipa *ipa = dev_get_drvdata(kobj_to_dev(kobj));
	struct device_attribute *dev_attr;
	struct dev_ext_attribute *ea;
	bool visible;

	/* An endpoint id attribute is only visible if it's defined */
	dev_attr = container_of(attr, struct device_attribute, attr);
	ea = container_of(dev_attr, struct dev_ext_attribute, attr);

	visible = !!ipa->name_map[(enum ipa_endpoint_name)(uintptr_t)ea->var];

	return visible ? attr->mode : 0;
}

static ssize_t endpoint_id_attr_show(struct device *dev,
				     struct device_attribute *attr, char *buf)
{
	struct ipa *ipa = dev_get_drvdata(dev);
	struct ipa_endpoint *endpoint;
	struct dev_ext_attribute *ea;

	ea = container_of(attr, struct dev_ext_attribute, attr);
	endpoint = ipa->name_map[(enum ipa_endpoint_name)(uintptr_t)ea->var];

	return sysfs_emit(buf, "%u\n", endpoint->endpoint_id);
}

#define ENDPOINT_ID_ATTR(_n, _endpoint_name)				    \
	static struct dev_ext_attribute dev_attr_endpoint_id_ ## _n = {	    \
		.attr	= __ATTR(_n, 0444, endpoint_id_attr_show, NULL),    \
		.var	= (void *)(_endpoint_name),			    \
	}

ENDPOINT_ID_ATTR(modem_rx, IPA_ENDPOINT_AP_MODEM_RX);
ENDPOINT_ID_ATTR(modem_tx, IPA_ENDPOINT_AP_MODEM_TX);
ENDPOINT_ID_ATTR(lan_tx, IPA_ENDPOINT_AP_LAN_TX);
ENDPOINT_ID_ATTR(mhi_prime_teth_tx, IPA_ENDPOINT_AP_MHI_PRIME_TETH_TX);
ENDPOINT_ID_ATTR(mhi_prime_teth_rx, IPA_ENDPOINT_AP_MHI_PRIME_TETH_RX);
ENDPOINT_ID_ATTR(mhi_prime_dpl_tx, IPA_ENDPOINT_AP_MHI_PRIME_DPL_TX);

static struct attribute *ipa_endpoint_id_attrs[] = {
	&dev_attr_endpoint_id_modem_rx.attr.attr,
	&dev_attr_endpoint_id_modem_tx.attr.attr,
	&dev_attr_endpoint_id_lan_tx.attr.attr,
	&dev_attr_endpoint_id_mhi_prime_teth_tx.attr.attr,
	&dev_attr_endpoint_id_mhi_prime_teth_rx.attr.attr,
	&dev_attr_endpoint_id_mhi_prime_dpl_tx.attr.attr,
	NULL
};

const struct attribute_group ipa_endpoint_id_attribute_group = {
	.name		= "endpoint_id",
	.is_visible	= ipa_endpoint_id_is_visible,
	.attrs		= ipa_endpoint_id_attrs,
};

/* Reuse endpoint ID attributes for the legacy modem endpoint IDs */
#define MODEM_ATTR(_n, _endpoint_name)					    \
	static struct dev_ext_attribute dev_attr_modem_ ## _n = {	    \
		.attr	= __ATTR(_n, 0444, endpoint_id_attr_show, NULL),    \
		.var	= (void *)(_endpoint_name),			    \
	}

MODEM_ATTR(rx_endpoint_id, IPA_ENDPOINT_AP_MODEM_RX);
MODEM_ATTR(tx_endpoint_id, IPA_ENDPOINT_AP_MODEM_TX);

static struct attribute *ipa_modem_attrs[] = {
	&dev_attr_modem_rx_endpoint_id.attr.attr,
	&dev_attr_modem_tx_endpoint_id.attr.attr,
	NULL,
};

const struct attribute_group ipa_modem_attribute_group = {
	.name		= "modem",
	.attrs		= ipa_modem_attrs,
};
