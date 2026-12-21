/* SPDX-License-Identifier: GPL-2.0-only */
/* The PMIC flash is not driven by this stack yet. */
#ifndef _SPECTRA_LEDS_QPNP_FLASH_H
#define _SPECTRA_LEDS_QPNP_FLASH_H
#include <linux/bits.h>
#include <linux/errno.h>
#include <linux/leds.h>
#define ENABLE_REGULATOR	BIT(0)
#define DISABLE_REGULATOR	BIT(1)
#define QUERY_MAX_CURRENT	BIT(2)
static inline int qpnp_flash_led_prepare(struct led_trigger *trig, int options, int *max_current)
{
	return -ENODEV;
}
#define QUERY_MAX_AVAIL_CURRENT	QUERY_MAX_CURRENT
#define wled_flash_led_prepare	qpnp_flash_led_prepare
#endif
