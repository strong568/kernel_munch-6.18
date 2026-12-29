// SPDX-License-Identifier: GPL-2.0-only
/*
 * Qualcomm PMIC5 battery current limiter
 * Copyright (c) 2018-2019, The Linux Foundation. All rights reserved.
 */

#include <linux/bitops.h>
#include <linux/interrupt.h>
#include <linux/platform_device.h>
#include <linux/regmap.h>
#include <linux/thermal.h>

#define BCL_STATUS		0x08
#define BCL_MONITOR_EN		0x46
#define BCL_VBAT_ADC_LOW	0x48
#define BCL_VBAT_COMP_LOW	0x49
#define BCL_VBAT_COMP_TLOW	0x4a
#define BCL_IBAT_HIGH		0x4b
#define BCL_IBAT_TOO_HIGH	0x4c
#define BCL_IADC_BF_DGL_CTL	0x59
#define BCL_IADC_BF_DGL_16MS	0x0e
#define BCL_VBAT_READ		0x76
#define BCL_VBAT_NO_READING	0x7f
#define BCL_IBAT_READ		0x86

#define BCL_VBAT_STEP_UV	49827
#define BCL_IBAT_STEP_UA	78127

/* Sensor indices in the downstream qcom,bcl-v5 binding. */
enum bcl_sensor_id {
	BCL_IBAT_LVL0,
	BCL_IBAT_LVL1,
	BCL_VBAT_LVL0,
	BCL_VBAT_LVL1,
	BCL_VBAT_LVL2,
	BCL_LVL0,
	BCL_LVL1,
	BCL_LVL2,
	BCL_NUM_SENSORS,
};

struct bcl_sensor {
	struct regmap *map;
	unsigned int base;
	enum bcl_sensor_id id;
	struct thermal_zone_device *tz;
	struct device_attribute attr;
	atomic_t irq_count;
};

static int bcl_get_temp(struct thermal_zone_device *tz, int *temp)
{
	struct bcl_sensor *sensor = thermal_zone_device_priv(tz);
	unsigned int val;
	int ret;

	if (sensor->id >= BCL_LVL0) {
		ret = regmap_read(sensor->map, sensor->base + BCL_STATUS, &val);
		/* A held level won't generate a second rising edge. */
		if (ret)
			ret = regmap_read(sensor->map, sensor->base + BCL_STATUS, &val);
		if (ret) {
			/* A thermal read error would retain the last GPU vote. */
			dev_warn_ratelimited(thermal_zone_device(tz),
					     "BCL read failed (%d), assuming inactive\n", ret);
			*temp = 0;
			return 0;
		}

		*temp = !!(val & BIT(sensor->id - BCL_LVL0));
	} else if (sensor->id >= BCL_VBAT_LVL0) {
		ret = regmap_read(sensor->map, sensor->base + BCL_VBAT_READ, &val);
		if (ret)
			return ret;

		/* The thermal core trips on rising values. Use negative mV. */
		if (!val || val == BCL_VBAT_NO_READING)
			*temp = THERMAL_TEMP_INVALID;
		else
			*temp = -(int)(val * BCL_VBAT_STEP_UV / 1000);
	} else {
		ret = regmap_read(sensor->map, sensor->base + BCL_IBAT_READ, &val);
		if (ret)
			return ret;

		/* Consecutive reads can return a spurious zero. */
		*temp = val ? sign_extend32(val, 7) * BCL_IBAT_STEP_UA / 1000 :
			THERMAL_TEMP_INVALID;
	}

	return 0;
}

static const struct thermal_zone_device_ops bcl_ops = {
	.get_temp = bcl_get_temp,
};

/* Hardware thresholds can differ from the software trips in the overlay. */
static ssize_t pmic_threshold_show(struct device *dev,
				   struct device_attribute *attr, char *buf)
{
	static const u8 regs[] = {
		[BCL_IBAT_LVL0] = BCL_IBAT_HIGH,
		[BCL_IBAT_LVL1] = BCL_IBAT_TOO_HIGH,
		[BCL_VBAT_LVL0] = BCL_VBAT_ADC_LOW,
		[BCL_VBAT_LVL1] = BCL_VBAT_COMP_LOW,
		[BCL_VBAT_LVL2] = BCL_VBAT_COMP_TLOW,
	};
	struct bcl_sensor *sensor = container_of(attr, struct bcl_sensor, attr);
	unsigned int val;
	int ret;

	ret = regmap_read(sensor->map, sensor->base + regs[sensor->id], &val);
	if (ret)
		return ret;

	/* ADC thresholds have twice the resolution of the sample registers. */
	if (sensor->id < BCL_VBAT_LVL0)
		val = val * BCL_IBAT_STEP_UA / 2000;
	else if (sensor->id == BCL_VBAT_LVL0)
		val = val * BCL_VBAT_STEP_UV / 2000;
	else
		val = min(2250 + val * 25, 3600U);

	return sysfs_emit(buf, "%u\n", val);
}

static ssize_t irq_count_show(struct device *dev, struct device_attribute *attr,
			      char *buf)
{
	struct bcl_sensor *sensor = container_of(attr, struct bcl_sensor, attr);

	return sysfs_emit(buf, "%u\n", atomic_read(&sensor->irq_count));
}

static void bcl_remove_attr(void *data)
{
	struct bcl_sensor *sensor = data;

	device_remove_file(thermal_zone_device(sensor->tz), &sensor->attr);
}

static int bcl_add_attr(struct device *dev, struct bcl_sensor *sensor)
{
	int ret;

	if (sensor->id < BCL_LVL0)
		sensor->attr = (struct device_attribute)__ATTR_RO(pmic_threshold);
	else
		sensor->attr = (struct device_attribute)__ATTR_RO(irq_count);

	sysfs_attr_init(&sensor->attr.attr);
	ret = device_create_file(thermal_zone_device(sensor->tz), &sensor->attr);
	if (ret)
		return ret;

	return devm_add_action_or_reset(dev, bcl_remove_attr, sensor);
}

/* The bootloader leaves other current limits than the stock overlay asks for. */
static int bcl_set_ibat_threshold(struct thermal_trip *trip, void *data)
{
	struct bcl_sensor *sensor = data;
	unsigned int reg = sensor->id == BCL_IBAT_LVL0 ? BCL_IBAT_HIGH :
							 BCL_IBAT_TOO_HIGH;
	int val = trip->temperature * 2000 / BCL_IBAT_STEP_UA;

	if (val <= 0 || val > U8_MAX)
		return -EINVAL;

	return regmap_write(sensor->map, sensor->base + reg, val);
}

static irqreturn_t bcl_irq_thread(int irq, void *data)
{
	struct bcl_sensor *sensor = data;

	/* Count short pulses too, but only throttle on live status. */
	atomic_inc(&sensor->irq_count);
	thermal_zone_device_update(sensor->tz, THERMAL_EVENT_UNSPECIFIED);

	return IRQ_HANDLED;
}

static int bcl_probe(struct platform_device *pdev)
{
	static const char * const names[] = { "bcl-lvl0", "bcl-lvl1", "bcl-lvl2" };
	struct device *dev = &pdev->dev;
	struct regmap *map = dev_get_regmap(dev->parent, NULL);
	struct bcl_sensor *sensors;
	unsigned int base;
	int i, ret;

	if (!map)
		return -ENODEV;

	ret = of_property_read_u32(dev->of_node, "reg", &base);
	if (ret)
		return ret;

	sensors = devm_kcalloc(dev, BCL_NUM_SENSORS, sizeof(*sensors), GFP_KERNEL);
	if (!sensors)
		return -ENOMEM;

	/* Enable monitoring and the stock IADC filter. */
	ret = regmap_update_bits(map, base + BCL_MONITOR_EN, BIT(7), BIT(7));
	if (ret)
		return dev_err_probe(dev, ret, "cannot enable BCL\n");

	ret = regmap_update_bits(map, base + BCL_IADC_BF_DGL_CTL,
				 GENMASK(3, 0), BCL_IADC_BF_DGL_16MS);
	if (ret)
		return dev_err_probe(dev, ret, "cannot configure IADC filter\n");

	for (i = 0; i < BCL_NUM_SENSORS; i++) {
		struct bcl_sensor *sensor = &sensors[i];
		const char *name;
		int irq;

		sensor->map = map;
		sensor->base = base;
		sensor->id = i;
		sensor->tz = devm_thermal_of_zone_register(dev, i, sensor, &bcl_ops);
		if (IS_ERR(sensor->tz)) {
			/* PM8150L has no IBAT zones. */
			if (PTR_ERR(sensor->tz) == -ENODEV && i < BCL_VBAT_LVL0)
				continue;
			return dev_err_probe(dev, PTR_ERR(sensor->tz),
					     "cannot register BCL sensor %d\n", i);
		}

		if (i < BCL_VBAT_LVL0) {
			ret = thermal_zone_for_each_trip(sensor->tz,
							 bcl_set_ibat_threshold,
							 sensor);
			if (ret)
				return dev_err_probe(dev, ret,
						     "cannot set current limit %d\n", i);
		}

		ret = bcl_add_attr(dev, sensor);
		if (ret)
			return ret;

		if (i < BCL_LVL0)
			continue;

		name = names[i - BCL_LVL0];
		irq = platform_get_irq_byname(pdev, name);
		if (irq < 0)
			return irq;

		ret = devm_request_threaded_irq(dev, irq, NULL, bcl_irq_thread,
						IRQF_ONESHOT | IRQF_TRIGGER_RISING,
						name, sensor);
		if (ret)
			return dev_err_probe(dev, ret, "cannot request %s\n", name);

		/* Catch assertions between zone registration and IRQ enable. */
		thermal_zone_device_update(sensor->tz, THERMAL_EVENT_UNSPECIFIED);
	}

	return 0;
}

static const struct of_device_id bcl_match[] = {
	{ .compatible = "qcom,bcl-v5" },
	{ }
};

static struct platform_driver bcl_driver = {
	.probe = bcl_probe,
	.driver = {
		.name = "bcl_pmic5",
		.of_match_table = bcl_match,
	},
};
builtin_platform_driver(bcl_driver);
