// SPDX-License-Identifier: GPL-2.0-only
/*
 * msm-bus scaling clients on top of interconnect. The vectors come from the
 * msm-bus DT properties; the path is the "interconnects" entry of the device,
 * named like the client. A client without one votes into nothing.
 */
#include <linux/device.h>
#include <linux/interconnect.h>
#include <linux/math64.h>
#include <linux/msm-bus.h>
#include <linux/of.h>
#include <linux/platform_device.h>

#define KGSL_BUS_CLIENTS	16

static struct msm_bus_scale_pdata *bus_client[KGSL_BUS_CLIENTS];

struct msm_bus_scale_pdata *msm_bus_pdata_from_node(struct platform_device *pdev,
						    struct device_node *np)
{
	struct msm_bus_scale_pdata *p;
	u32 cases, paths, i, j, v[4];

	if (of_property_read_u32(np, "qcom,msm-bus,num-cases", &cases) ||
	    of_property_read_u32(np, "qcom,msm-bus,num-paths", &paths))
		return NULL;

	p = devm_kzalloc(&pdev->dev, sizeof(*p), GFP_KERNEL);
	if (!p)
		return NULL;
	p->usecase = devm_kcalloc(&pdev->dev, cases, sizeof(*p->usecase), GFP_KERNEL);
	if (!p->usecase || of_property_read_string(np, "qcom,msm-bus,name", &p->name))
		return NULL;
	p->num_usecases = cases;
	p->dev = &pdev->dev;

	for (i = 0; i < cases; i++) {
		p->usecase[i].num_paths = paths;
		p->usecase[i].vectors = devm_kcalloc(&pdev->dev, paths,
				sizeof(struct msm_bus_vectors), GFP_KERNEL);
		if (!p->usecase[i].vectors)
			return NULL;
		for (j = 0; j < paths * 4; j++) {
			if (of_property_read_u32_index(np, "qcom,msm-bus,vectors-KBps",
					i * paths * 4 + j, &v[j % 4]))
				return NULL;
			if (j % 4 == 3) {
				struct msm_bus_vectors *vec = &p->usecase[i].vectors[j / 4];

				vec->src = v[0];
				vec->dst = v[1];
				vec->ab = v[2] * 1000ULL;
				vec->ib = v[3] * 1000ULL;
			}
		}
	}
	return p;
}

struct msm_bus_scale_pdata *msm_bus_cl_get_pdata(struct platform_device *pdev)
{
	return msm_bus_pdata_from_node(pdev, pdev->dev.of_node);
}

u32 msm_bus_scale_register_client(struct msm_bus_scale_pdata *p)
{
	int i;

	for (i = 0; i < KGSL_BUS_CLIENTS; i++) {
		if (bus_client[i])
			continue;
		p->path = of_icc_get(p->dev, p->name);
		if (IS_ERR(p->path))
			p->path = NULL;
		if (!p->path)
			dev_warn(p->dev, "no interconnect path for %s\n", p->name);
		bus_client[i] = p;
		return i + 1;
	}
	return 0;
}

int msm_bus_scale_client_update_request(u32 id, unsigned int level)
{
	struct msm_bus_scale_pdata *p;
	u64 ab = 0, ib = 0;
	int i;

	if (!id || id > KGSL_BUS_CLIENTS || !(p = bus_client[id - 1]) ||
	    level >= p->num_usecases)
		return -EINVAL;
	if (!p->path)
		return 0;
	for (i = 0; i < p->usecase[level].num_paths; i++) {
		ab += p->usecase[level].vectors[i].ab;
		ib = max(ib, p->usecase[level].vectors[i].ib);
	}
	return icc_set_bw(p->path, Bps_to_icc(ab), Bps_to_icc(ib));
}

void msm_bus_scale_unregister_client(u32 id)
{
	if (!id || id > KGSL_BUS_CLIENTS || !bus_client[id - 1])
		return;
	icc_put(bus_client[id - 1]->path);
	bus_client[id - 1] = NULL;
}

/*
 * The RPMh TCS commands the bus driver would hand the GMU. The mainline driver
 * sends fixed "off" entries for the 650: the DDR votes go through interconnect
 * here, the GMU only needs the addresses (a6xx_hfi.c, a650_build_bw_table()).
 */
static struct tcs_cmd ddr_cmds[] = {
	{ .addr = 0x50000, .data = 0x40000000, .wait = 1 },
	{ .addr = 0x50004, .data = 0x40000000, .wait = 0 },
	{ .addr = 0x5007c, .data = 0x40000000, .wait = 0 },
};
static struct tcs_cmd cnoc_cmds[2][1] = {
	{ { .addr = 0x500a4, .data = 0x40000000, .wait = 1 } },
	{ { .addr = 0x500a4, .data = 0x60000001, .wait = 1 } },
};

int msm_bus_scale_query_tcs_cmd_all(struct msm_bus_tcs_handle *handle, u32 cl)
{
	struct msm_bus_scale_pdata *p;
	bool cnoc;
	int i;

	if (!cl || cl > KGSL_BUS_CLIENTS || !(p = bus_client[cl - 1]))
		return -EINVAL;
	cnoc = p->name && !strcmp(p->name, "cnoc");

	for (i = 0; i < handle->num_usecases; i++) {
		struct msm_bus_tcs_usecase *u = &handle->usecases[i];

		if (cnoc) {
			u->num_cmds = 1;
			u->cmds = cnoc_cmds[i ? 1 : 0];
		} else {
			u->num_cmds = ARRAY_SIZE(ddr_cmds);
			u->cmds = ddr_cmds;
		}
	}
	return 0;
}
