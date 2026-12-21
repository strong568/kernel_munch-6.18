/* SPDX-License-Identifier: GPL-2.0-only */
/* Reserved IOVA ranges come from reserved-memory "iommu-addresses" in the DT. */
#ifndef _SPECTRA_DMA_IOMMU_H
#define _SPECTRA_DMA_IOMMU_H
#include <linux/iommu.h>
static inline int iommu_dma_enable_best_fit_algo(struct device *dev) { return 0; }
static inline int iommu_dma_reserve_iova(struct device *dev, dma_addr_t base, u64 size) { return 0; }
#endif
