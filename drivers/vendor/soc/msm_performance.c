// SPDX-License-Identifier: GPL-2.0-only
/*
 * CPU frequency requests of the Qualcomm perf HAL.
 *
 * The HAL writes "cpu:kHz" pairs to cpu_min_freq and cpu_max_freq of
 * /sys/module/msm_performance/parameters, for example while an app starts.
 * As on msm-4.19 the value of the first CPU counts for the whole cluster.
 */

#include <linux/cpufreq.h>
#include <linux/init.h>
#include <linux/moduleparam.h>
#include <linux/mutex.h>
#include <linux/pm_qos.h>

struct perf_cpu {
	struct freq_qos_request req[2];
	unsigned int khz[2];
	bool active;
};

static DEFINE_MUTEX(perf_lock);
static struct perf_cpu perf_cpus[NR_CPUS] = {
	[0 ... NR_CPUS - 1] = {
		.khz = { 0, UINT_MAX },
	},
};

static const enum freq_qos_req_type perf_type[2] = {
	FREQ_QOS_MIN, FREQ_QOS_MAX,
};
static const int perf_param_min;
static const int perf_param_max = 1;

static s32 perf_qos_value(unsigned int khz)
{
	return min_t(unsigned int, khz, FREQ_QOS_MAX_DEFAULT_VALUE);
}

static int perf_set(const char *buf, const struct kernel_param *kp)
{
	int idx = *(const int *)kp->arg;
	unsigned int cpu, khz;
	struct perf_cpu *pc;
	int len, ret = 0;

	mutex_lock(&perf_lock);
	buf = skip_spaces(buf);
	while (*buf) {
		if (sscanf(buf, "%u:%u%n", &cpu, &khz, &len) != 2) {
			ret = -EINVAL;
			break;
		}
		buf = skip_spaces(buf + len);

		if (cpu >= nr_cpu_ids || !cpu_possible(cpu))
			continue;

		pc = &perf_cpus[cpu];
		pc->khz[idx] = khz;
		if (pc->active)
			freq_qos_update_request(&pc->req[idx],
						perf_qos_value(khz));
	}
	mutex_unlock(&perf_lock);

	return ret;
}

static int perf_get(char *buf, const struct kernel_param *kp)
{
	int idx = *(const int *)kp->arg;
	int cpu, len = 0;

	for_each_present_cpu(cpu)
		len += sysfs_emit_at(buf, len, "%d:%u ", cpu,
				     READ_ONCE(perf_cpus[cpu].khz[idx]));
	len += sysfs_emit_at(buf, len, "\n");

	return len;
}

static const struct kernel_param_ops perf_ops = {
	.set = perf_set,
	.get = perf_get,
};
module_param_cb(cpu_min_freq, &perf_ops, (void *)&perf_param_min, 0644);
module_param_cb(cpu_max_freq, &perf_ops, (void *)&perf_param_max, 0644);

static int perf_policy_notify(struct notifier_block *nb, unsigned long event,
			      void *data)
{
	struct cpufreq_policy *policy = data;
	struct perf_cpu *pc = &perf_cpus[policy->cpu];
	int i;

	mutex_lock(&perf_lock);
	if (event == CPUFREQ_CREATE_POLICY && !pc->active) {
		for (i = 0; i < 2; i++) {
			if (freq_qos_add_request(&policy->constraints,
						 &pc->req[i], perf_type[i],
						 perf_qos_value(pc->khz[i])) < 0)
				break;
		}
		if (i == 2)
			pc->active = true;
		else if (i == 1)
			freq_qos_remove_request(&pc->req[0]);
	} else if (event == CPUFREQ_REMOVE_POLICY) {
		/* policy->cpu may have moved to another CPU of the cluster */
		for_each_cpu(i, policy->related_cpus) {
			pc = &perf_cpus[i];
			if (!pc->active)
				continue;
			freq_qos_remove_request(&pc->req[0]);
			freq_qos_remove_request(&pc->req[1]);
			pc->active = false;
		}
	}
	mutex_unlock(&perf_lock);

	return NOTIFY_OK;
}

static struct notifier_block perf_policy_nb = {
	.notifier_call = perf_policy_notify,
};

/* Before the cpufreq driver, to see every policy that it creates. */
static int __init msm_performance_init(void)
{
	return cpufreq_register_notifier(&perf_policy_nb,
					 CPUFREQ_POLICY_NOTIFIER);
}
core_initcall(msm_performance_init);
