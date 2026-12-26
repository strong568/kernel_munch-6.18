// SPDX-License-Identifier: GPL-2.0-only
/*
 * FPC1020 fingerprint sensor
 *
 * The secure world talks to the sensor. This driver only switches the supply and
 * the reset line and reports the interrupt. The fingerprint HAL controls it with
 * the files in sysfs that it knows from msm-4.19.
 *
 * A phone has either this sensor or one from Goodix on the same two pins, and
 * the HAL may try both. So the pins are taken only while the HAL asks for them.
 *
 * Copyright (c) 2015 Fingerprint Cards AB <tech@fingerprints.com>
 * Copyright (C) 2022 Xiaomi, Inc.
 */

#include <linux/delay.h>
#include <linux/gpio/consumer.h>
#include <linux/interrupt.h>
#include <linux/mod_devicetable.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/platform_device.h>
#include <linux/pm_wakeup.h>
#include <linux/regulator/consumer.h>
#include <linux/string.h>
#include <linux/sysfs.h>

/* Time for the HAL to handle the interrupt before the phone may sleep again */
#define FPC1020_WAKE_MS		2000
#define FPC1020_VREG_LOAD_UA	100000

struct fpc1020 {
	struct device *dev;
	struct regulator *vdd;

	struct mutex lock;		/* for the fields below */
	struct gpio_desc *irq_gpiod;	/* NULL if the interrupt is not taken */
	struct gpio_desc *reset_gpiod;	/* NULL if the sensor is off */
	bool irq_enabled;
	int screen_state;
};

static irqreturn_t fpc1020_irq(int irq, void *data)
{
	struct fpc1020 *fpc = data;

	pm_wakeup_event(fpc->dev, FPC1020_WAKE_MS);
	sysfs_notify(&fpc->dev->kobj, NULL, "irq");

	return IRQ_HANDLED;
}

static int fpc1020_take_irq(struct fpc1020 *fpc)
{
	struct gpio_desc *gpiod;
	int irq, rc;

	if (fpc->irq_gpiod)
		return 0;

	gpiod = gpiod_get(fpc->dev, "irq", GPIOD_IN);
	if (IS_ERR(gpiod))
		return PTR_ERR(gpiod);

	irq = gpiod_to_irq(gpiod);
	rc = irq < 0 ? irq :
	     request_threaded_irq(irq, NULL, fpc1020_irq,
				  IRQF_TRIGGER_RISING | IRQF_ONESHOT,
				  dev_name(fpc->dev), fpc);
	if (rc) {
		gpiod_put(gpiod);
		return rc;
	}

	enable_irq_wake(irq);
	fpc->irq_gpiod = gpiod;
	fpc->irq_enabled = true;

	return 0;
}

static void fpc1020_give_irq(struct fpc1020 *fpc)
{
	int irq;

	if (!fpc->irq_gpiod)
		return;

	irq = gpiod_to_irq(fpc->irq_gpiod);
	disable_irq_wake(irq);
	free_irq(irq, fpc);
	gpiod_put(fpc->irq_gpiod);
	fpc->irq_gpiod = NULL;
	fpc->irq_enabled = false;
}

static void fpc1020_reset_pulse(struct gpio_desc *gpiod)
{
	/* The reset pulse of msm-4.19 */
	gpiod_set_value_cansleep(gpiod, 0);
	usleep_range(100, 200);
	gpiod_set_value_cansleep(gpiod, 1);
	usleep_range(5000, 5100);
	gpiod_set_value_cansleep(gpiod, 0);
	usleep_range(5000, 5100);
}

static int fpc1020_power_on(struct fpc1020 *fpc)
{
	struct gpio_desc *gpiod;
	int rc;

	if (fpc->reset_gpiod)
		return 0;

	/* In reset until the supply is up */
	gpiod = gpiod_get(fpc->dev, "reset", GPIOD_OUT_HIGH);
	if (IS_ERR(gpiod))
		return PTR_ERR(gpiod);

	rc = regulator_set_load(fpc->vdd, FPC1020_VREG_LOAD_UA);
	if (rc < 0)
		dev_warn(fpc->dev, "failed to set vdd load: %d\n", rc);

	rc = regulator_enable(fpc->vdd);
	if (rc) {
		regulator_set_load(fpc->vdd, 0);
		gpiod_put(gpiod);
		return rc;
	}
	usleep_range(100, 1000);

	fpc1020_reset_pulse(gpiod);

	fpc->reset_gpiod = gpiod;

	return 0;
}

static void fpc1020_power_off(struct fpc1020 *fpc)
{
	if (!fpc->reset_gpiod)
		return;

	gpiod_set_value_cansleep(fpc->reset_gpiod, 1);
	usleep_range(100, 1000);
	regulator_disable(fpc->vdd);
	regulator_set_load(fpc->vdd, 0);
	gpiod_put(fpc->reset_gpiod);
	fpc->reset_gpiod = NULL;
}

/* Has nothing to do with a regulator any more: take or give back the pins */
static ssize_t request_vreg_store(struct device *dev,
				  struct device_attribute *attr,
				  const char *buf, size_t count)
{
	struct fpc1020 *fpc = dev_get_drvdata(dev);
	int rc = 0;

	guard(mutex)(&fpc->lock);

	if (sysfs_streq(buf, "enable") || sysfs_streq(buf, "1")) {
		rc = fpc1020_take_irq(fpc);
	} else if (sysfs_streq(buf, "disable") || sysfs_streq(buf, "0")) {
		fpc1020_power_off(fpc);
		fpc1020_give_irq(fpc);
	} else {
		return -EINVAL;
	}

	return rc ?: count;
}
static DEVICE_ATTR_WO(request_vreg);

static ssize_t device_prepare_store(struct device *dev,
				    struct device_attribute *attr,
				    const char *buf, size_t count)
{
	struct fpc1020 *fpc = dev_get_drvdata(dev);
	int rc = 0;

	guard(mutex)(&fpc->lock);

	if (sysfs_streq(buf, "enable") || sysfs_streq(buf, "1"))
		rc = fpc1020_power_on(fpc);
	else if (sysfs_streq(buf, "disable") || sysfs_streq(buf, "0"))
		fpc1020_power_off(fpc);
	else
		return -EINVAL;

	return rc ?: count;
}
static DEVICE_ATTR_WO(device_prepare);

static ssize_t hw_reset_store(struct device *dev,
			      struct device_attribute *attr,
			      const char *buf, size_t count)
{
	struct fpc1020 *fpc = dev_get_drvdata(dev);

	guard(mutex)(&fpc->lock);

	if (!sysfs_streq(buf, "reset") && !sysfs_streq(buf, "1"))
		return -EINVAL;

	if (fpc->reset_gpiod)
		fpc1020_reset_pulse(fpc->reset_gpiod);

	return count;
}
static DEVICE_ATTR_WO(hw_reset);

static ssize_t regulator_enable_store(struct device *dev,
				      struct device_attribute *attr,
				      const char *buf, size_t count)
{
	return device_prepare_store(dev, attr, buf, count);
}
static DEVICE_ATTR_WO(regulator_enable);

static ssize_t power_ctrl_store(struct device *dev,
				struct device_attribute *attr,
				const char *buf, size_t count)
{
	return device_prepare_store(dev, attr, buf, count);
}
static DEVICE_ATTR_WO(power_ctrl);

static ssize_t irq_enable_show(struct device *dev,
			       struct device_attribute *attr, char *buf)
{
	struct fpc1020 *fpc = dev_get_drvdata(dev);

	guard(mutex)(&fpc->lock);

	return sysfs_emit(buf, "%d\n", fpc->irq_enabled ? 1 : 0);
}

static ssize_t irq_enable_store(struct device *dev,
				struct device_attribute *attr,
				const char *buf, size_t count)
{
	struct fpc1020 *fpc = dev_get_drvdata(dev);
	int irq, rc = 0;

	guard(mutex)(&fpc->lock);

	if (sysfs_streq(buf, "enable") || sysfs_streq(buf, "1")) {
		if (!fpc->irq_gpiod) {
			rc = fpc1020_take_irq(fpc);
			if (rc)
				return rc;
		} else if (!fpc->irq_enabled) {
			irq = gpiod_to_irq(fpc->irq_gpiod);
			if (irq >= 0) {
				enable_irq(irq);
				fpc->irq_enabled = true;
			}
		}
	} else if (sysfs_streq(buf, "disable") || sysfs_streq(buf, "0")) {
		if (fpc->irq_gpiod && fpc->irq_enabled) {
			irq = gpiod_to_irq(fpc->irq_gpiod);
			if (irq >= 0) {
				disable_irq(irq);
				fpc->irq_enabled = false;
			}
		}
	} else {
		return -EINVAL;
	}

	return count;
}
static DEVICE_ATTR(irq_enable, 0600, irq_enable_show, irq_enable_store);

static ssize_t simulate_irq_store(struct device *dev,
				  struct device_attribute *attr,
				  const char *buf, size_t count)
{
	struct fpc1020 *fpc = dev_get_drvdata(dev);

	pm_wakeup_event(fpc->dev, FPC1020_WAKE_MS);
	sysfs_notify(&fpc->dev->kobj, NULL, "irq");

	return count;
}
static DEVICE_ATTR_WO(simulate_irq);

static ssize_t vendor_show(struct device *dev, struct device_attribute *attr,
			   char *buf)
{
	return sysfs_emit(buf, "fpc\n");
}
static DEVICE_ATTR_RO(vendor);

static ssize_t screen_show(struct device *dev, struct device_attribute *attr,
			   char *buf)
{
	struct fpc1020 *fpc = dev_get_drvdata(dev);

	guard(mutex)(&fpc->lock);

	return sysfs_emit(buf, "%d\n", fpc->screen_state);
}

static ssize_t screen_store(struct device *dev, struct device_attribute *attr,
			    const char *buf, size_t count)
{
	struct fpc1020 *fpc = dev_get_drvdata(dev);
	int val;

	if (kstrtoint(buf, 0, &val))
		return -EINVAL;

	guard(mutex)(&fpc->lock);
	fpc->screen_state = val;

	return count;
}
static DEVICE_ATTR(screen, 0600, screen_show, screen_store);

/* The HAL polls this file and reads the level of the line from it */
static ssize_t irq_show(struct device *dev, struct device_attribute *attr,
			char *buf)
{
	struct fpc1020 *fpc = dev_get_drvdata(dev);
	int level = 0;

	guard(mutex)(&fpc->lock);

	if (fpc->irq_gpiod)
		level = gpiod_get_value_cansleep(fpc->irq_gpiod);

	return sysfs_emit(buf, "%d\n", level);
}

/* The HAL must be able to write here, but msm-4.19 does nothing with it either */
static ssize_t ignored_store(struct device *dev, struct device_attribute *attr,
			     const char *buf, size_t count)
{
	return count;
}
static DEVICE_ATTR(irq, 0600, irq_show, ignored_store);
static DEVICE_ATTR(finger_irq, 0600, irq_show, ignored_store);
static DEVICE_ATTR(power_cfg, 0200, NULL, ignored_store);
static DEVICE_ATTR(wakeup_enable, 0200, NULL, ignored_store);
static DEVICE_ATTR(fingerdown_wait, 0200, NULL, ignored_store);
static DEVICE_ATTR(clk_enable, 0200, NULL, ignored_store);
static DEVICE_ATTR(compatible_all, 0200, NULL, ignored_store);

static struct attribute *fpc1020_attrs[] = {
	&dev_attr_request_vreg.attr,
	&dev_attr_device_prepare.attr,
	&dev_attr_hw_reset.attr,
	&dev_attr_regulator_enable.attr,
	&dev_attr_power_ctrl.attr,
	&dev_attr_irq.attr,
	&dev_attr_irq_enable.attr,
	&dev_attr_finger_irq.attr,
	&dev_attr_simulate_irq.attr,
	&dev_attr_vendor.attr,
	&dev_attr_screen.attr,
	&dev_attr_power_cfg.attr,
	&dev_attr_wakeup_enable.attr,
	&dev_attr_fingerdown_wait.attr,
	&dev_attr_clk_enable.attr,
	&dev_attr_compatible_all.attr,
	NULL
};
ATTRIBUTE_GROUPS(fpc1020);

static int fpc1020_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct fpc1020 *fpc;
	int rc;

	fpc = devm_kzalloc(dev, sizeof(*fpc), GFP_KERNEL);
	if (!fpc)
		return -ENOMEM;

	fpc->dev = dev;
	fpc->screen_state = 1;
	platform_set_drvdata(pdev, fpc);

	fpc->vdd = devm_regulator_get(dev, "vdd");
	if (IS_ERR(fpc->vdd))
		return dev_err_probe(dev, PTR_ERR(fpc->vdd),
				     "failed to get the supply\n");

	rc = devm_mutex_init(dev, &fpc->lock);
	if (rc)
		return rc;

	return devm_device_init_wakeup(dev);
}

static void fpc1020_remove(struct platform_device *pdev)
{
	struct fpc1020 *fpc = platform_get_drvdata(pdev);

	fpc1020_power_off(fpc);
	fpc1020_give_irq(fpc);
}

static const struct of_device_id fpc1020_of_match[] = {
	{ .compatible = "fpc,fpc1020" },
	{}
};
MODULE_DEVICE_TABLE(of, fpc1020_of_match);

static struct platform_driver fpc1020_driver = {
	.driver = {
		.name = "fpc1020",
		.of_match_table = fpc1020_of_match,
		.dev_groups = fpc1020_groups,
	},
	.probe = fpc1020_probe,
	.remove = fpc1020_remove,
};
module_platform_driver(fpc1020_driver);

MODULE_DESCRIPTION("FPC1020 fingerprint sensor");
MODULE_LICENSE("GPL");
