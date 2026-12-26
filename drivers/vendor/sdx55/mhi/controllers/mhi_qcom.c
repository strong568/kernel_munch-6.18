// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (c) 2018-2020, The Linux Foundation. All rights reserved. */

#include <linux/dma-mapping.h>
#include <linux/ktime.h>
#include <linux/log2.h>
#include <linux/math64.h>
#include <linux/module.h>
#include <linux/of.h>
#include <linux/pci.h>
#include <linux/pm_runtime.h>
#include <linux/slab.h>

#include "../../esoc/esoc_client.h"
#include "../../sdx55-pcie.h"
#include "../mhi.h"
#include "mhi_qcom.h"

#define SDX55_MHI_BAR		0
#define SDX55_MHI_XO_HZ		19200000
#define SDX55_MHI_SFR_LEN	256

static struct pci_driver sdx55_mhi_driver;

struct mhi_controller *sdx55_mhi_pci_controller(struct pci_dev *pdev)
{
	if (pdev->driver != &sdx55_mhi_driver)
		return NULL;

	return pci_get_drvdata(pdev);
}

static int sdx55_mhi_link_status(struct mhi_controller *controller, void *data)
{
	struct sdx55_mhi_pci *priv = data;
	u16 status;

	if (pcie_capability_read_word(priv->pdev->bus->self, PCI_EXP_LNKSTA, &status) ||
	    !(status & PCI_EXP_LNKSTA_DLLLA))
		return -ENOLINK;
	return 0;
}

static int sdx55_mhi_runtime_get(struct mhi_controller *controller, void *data)
{
	pm_runtime_get_noresume(controller->dev);
	return 0;
}

static void sdx55_mhi_runtime_put(struct mhi_controller *controller, void *data)
{
	pm_runtime_put_noidle(controller->dev);
}

static void sdx55_mhi_status(struct mhi_controller *controller, void *data,
			     enum MHI_CB reason)
{
	dev_dbg(controller->dev, "MHI status %u\n", reason);
	if (reason == MHI_CB_BOOTUP_TIMEOUT)
		sdx55_esoc_link_failed();
}

static int sdx55_mhi_keep_link_active(struct mhi_controller *controller, void *data)
{
	/* The link remains in D0 with ASPM disabled. */
	return 0;
}

static u64 sdx55_mhi_time_get(struct mhi_controller *controller, void *data)
{
	return mul_u64_u32_div(ktime_get_raw_ns(), SDX55_MHI_XO_HZ, NSEC_PER_SEC);
}

int sdx55_mhi_pci_start(struct mhi_controller *controller)
{
	struct sdx55_mhi_pci *priv = sdx55_mhi_controller_get_devdata(controller);
	struct pci_dev *pdev = priv->pdev;
	int boot_error, ret;

	if (!sdx55_pcie_link_valid(pdev))
		return -ENOLINK;
	if (priv->started) {
		boot_error = READ_ONCE(controller->boot_error);
		if (!boot_error)
			return 0;

		/* With no firmware transfer, the endpoint is still in PBL. */
		sdx55_mhi_pci_stop(controller, boot_error != -ENOENT);
	}

	if (priv->saved_state) {
		ret = pci_load_saved_state(pdev, priv->saved_state);
		if (ret)
			return ret;

		pci_restore_state(pdev);
		pci_set_master(pdev);
	}

	ret = sdx55_mhi_async_power_up(controller);
	if (!ret)
		priv->started = true;

	return ret;
}

void sdx55_mhi_pci_stop(struct mhi_controller *controller, bool graceful)
{
	struct sdx55_mhi_pci *priv = sdx55_mhi_controller_get_devdata(controller);
	bool link_valid;

	if (!priv->started)
		return;

	/* Stop endpoint DMA before unmapping channels and freeing contexts. */
	link_valid = sdx55_pcie_link_valid(priv->pdev);
	if (link_valid)
		pci_clear_master(priv->pdev);
	sdx55_mhi_power_down(controller, graceful && link_valid);
	priv->started = false;
}

static void sdx55_mhi_log_pci_msi(struct pci_dev *pdev)
{
	int cap = pdev->msi_cap;
	u32 addr_lo = 0, addr_hi = 0;
	u16 flags = 0, data = 0;
	int ret;

	ret = pci_read_config_word(pdev, cap + PCI_MSI_FLAGS, &flags);
	if (!ret)
		ret = pci_read_config_dword(pdev, cap + PCI_MSI_ADDRESS_LO, &addr_lo);
	if (!ret && (flags & PCI_MSI_FLAGS_64BIT))
		ret = pci_read_config_dword(pdev, cap + PCI_MSI_ADDRESS_HI, &addr_hi);
	if (!ret)
		ret = pci_read_config_word(pdev, cap + ((flags & PCI_MSI_FLAGS_64BIT) ?
					   PCI_MSI_DATA_64 : PCI_MSI_DATA_32), &data);

	dev_info(&pdev->dev, "MHI PCI MSI address=0x%08x%08x data=0x%x flags=0x%x ret=%d\n",
		 addr_hi, addr_lo, data, flags, ret);
}

static int sdx55_mhi_pci_probe(struct pci_dev *pdev, const struct pci_device_id *id)
{
	struct device *dev = &pdev->dev;
	struct mhi_controller *controller;
	struct sdx55_mhi_pci *priv;
	void __iomem *regs;
	int i, ret;

	if (!sdx55_pcie_is_endpoint(pdev))
		return -ENODEV;

	ret = pcim_enable_device(pdev);
	if (ret)
		return ret;

	ret = dma_set_mask_and_coherent(dev, DMA_BIT_MASK(32));
	if (ret)
		return ret;

	regs = pcim_iomap_region(pdev, SDX55_MHI_BAR, "sdx55_mhi");
	if (IS_ERR(regs))
		return PTR_ERR(regs);

	pci_disable_link_state(pdev, PCIE_LINK_STATE_ALL);
	pci_set_master(pdev);

	controller = sdx55_mhi_alloc_controller(sizeof(*priv));
	if (!controller)
		return -ENOMEM;

	priv = sdx55_mhi_controller_get_devdata(controller);
	priv->pdev = pdev;
	controller->dev = dev;
	controller->of_node = dev_of_node(dev);
	controller->dev_id = pdev->device;
	controller->domain = pci_domain_nr(pdev->bus);
	controller->bus = pdev->bus->number;
	controller->slot = PCI_SLOT(pdev->devfn);
	controller->iova_start = 0;
	controller->iova_stop = DMA_BIT_MASK(32);
	controller->fw_image = "sdx55m/sbl1.mbn";
	if (of_property_read_bool(controller->of_node, "mhi,sfr-support"))
		controller->sfr_len = SDX55_MHI_SFR_LEN;
	controller->runtime_get = sdx55_mhi_runtime_get;
	controller->runtime_put = sdx55_mhi_runtime_put;
	controller->status_cb = sdx55_mhi_status;
	controller->link_status = sdx55_mhi_link_status;
	controller->lpm_disable = sdx55_mhi_keep_link_active;
	controller->lpm_enable = sdx55_mhi_keep_link_active;
	controller->time_get = sdx55_mhi_time_get;
	controller->local_timer_freq = SDX55_MHI_XO_HZ;
	controller->remote_timer_freq = SDX55_MHI_XO_HZ;

	ret = sdx55_of_register_mhi_controller(controller);
	if (ret)
		goto free_controller;

	controller->regs = regs;
	controller->base_addr = pci_resource_start(pdev, SDX55_MHI_BAR);
	controller->len = pci_resource_len(pdev, SDX55_MHI_BAR);

	/* MSI allocates a power-of-two block covering the highest DT index. */
	ret = pci_alloc_irq_vectors(pdev, controller->msi_required,
				    roundup_pow_of_two(controller->msi_required),
				    PCI_IRQ_MSI);
	if (ret < 0)
		goto unregister_controller;

	controller->msi_allocated = ret;
	controller->irq = devm_kcalloc(dev, ret, sizeof(*controller->irq), GFP_KERNEL);
	if (!controller->irq) {
		ret = -ENOMEM;
		goto free_vectors;
	}

	for (i = 0; i < controller->msi_allocated; i++) {
		ret = pci_irq_vector(pdev, i);
		if (ret < 0)
			goto free_vectors;
		controller->irq[i] = ret;
	}
	sdx55_mhi_log_pci_msi(pdev);

	ret = pci_save_state(pdev);
	if (ret)
		goto free_vectors;

	priv->saved_state = pci_store_saved_state(pdev);
	if (!priv->saved_state) {
		ret = -ENOMEM;
		goto free_vectors;
	}

	ret = sdx55_mhi_async_power_up(controller);
	if (ret)
		goto free_saved_state;

	priv->started = true;
	priv->no_d3 = pdev->dev_flags & PCI_DEV_FLAGS_NO_D3;
	pdev->dev_flags |= PCI_DEV_FLAGS_NO_D3;
	pci_set_drvdata(pdev, controller);
	return 0;

free_saved_state:
	kfree(priv->saved_state);
free_vectors:
	pci_free_irq_vectors(pdev);
unregister_controller:
	sdx55_mhi_unregister_mhi_controller(controller);
free_controller:
	sdx55_mhi_free_controller(controller);
	return dev_err_probe(dev, ret, "failed to start SDX55 MHI\n");
}

static void sdx55_mhi_pci_remove(struct pci_dev *pdev)
{
	struct mhi_controller *controller = pci_get_drvdata(pdev);
	struct sdx55_mhi_pci *priv = sdx55_mhi_controller_get_devdata(controller);

	sdx55_mhi_pci_stop(controller, true);
	pci_set_drvdata(pdev, NULL);
	kfree(priv->saved_state);
	pci_free_irq_vectors(pdev);
	sdx55_mhi_unregister_mhi_controller(controller);
	if (!priv->no_d3)
		pdev->dev_flags &= ~PCI_DEV_FLAGS_NO_D3;
	sdx55_mhi_free_controller(controller);
}

static const struct pci_device_id sdx55_mhi_pci_ids[] = {
	{ PCI_DEVICE(SDX55_PCI_VENDOR, SDX55_PCI_DEVICE) },
	{}
};
MODULE_DEVICE_TABLE(pci, sdx55_mhi_pci_ids);

static struct pci_driver sdx55_mhi_driver = {
	.name = "sdx55_mhi_pci",
	.id_table = sdx55_mhi_pci_ids,
	.probe = sdx55_mhi_pci_probe,
	.remove = sdx55_mhi_pci_remove,
};
module_pci_driver(sdx55_mhi_driver);

MODULE_FIRMWARE("sdx55m/sbl1.mbn");
MODULE_LICENSE("GPL");
