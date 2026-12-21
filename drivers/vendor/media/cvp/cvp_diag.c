// SPDX-License-Identifier: GPL-2.0-only
/* Capture IRQ progress independently of the core servicing the first frame. */
#include <linux/interrupt.h>
#include <linux/module.h>
#include <linux/sched.h>
#include <linux/workqueue.h>
#include <trace/events/irq.h>
#include "cvp_diag.h"

bool cvp_diag;
module_param_named(diag, cvp_diag, bool, 0444);
static bool watching;
static atomic_t frames = ATOMIC_INIT(0);
struct cvp_irq_state {
	u64 enter, leave;
	int irq;
	char name[32];
};
static DEFINE_PER_CPU(struct cvp_irq_state, last_irq);

static void cvp_irq_enter(void *data, int irq, struct irqaction *act)
{
	struct cvp_irq_state *s;

	if (!READ_ONCE(watching))
		return;
	s = this_cpu_ptr(&last_irq);
	s->irq = irq;
	strscpy(s->name, act->name ?: "?", sizeof(s->name));
	WRITE_ONCE(s->enter, ktime_get_mono_fast_ns());
}

static void cvp_irq_exit(void *data, int irq, struct irqaction *act, int ret)
{
	if (READ_ONCE(watching))
		this_cpu_write(last_irq.leave, ktime_get_mono_fast_ns());
}

static void cvp_diag_dump(void)
{
	int cpu;
	u64 now = ktime_get_mono_fast_ns();

	rcu_read_lock();
	for_each_online_cpu(cpu) {
		struct cvp_irq_state *s = per_cpu_ptr(&last_irq, cpu);
		struct task_struct *t = cpu_curr_snapshot(cpu);
		u64 enter = READ_ONCE(s->enter), leave = READ_ONCE(s->leave);

		pr_info("cvpdiag cpu%d task=%s/%d irq=%d %.31s in=%llu out=%llu now=%llu\n",
			cpu, t->comm, t->pid, READ_ONCE(s->irq), s->name,
			enter, leave, now);
	}
	rcu_read_unlock();
}

static void cvp_diag_sample(struct work_struct *work)
{
	cvp_diag_dump();
	WRITE_ONCE(watching, false);
}
static DECLARE_DELAYED_WORK(sample, cvp_diag_sample);

void cvp_diag_arm(void)
{
	if (!cvp_diag || atomic_cmpxchg(&frames, 0, 1))
		return;
	WRITE_ONCE(watching, true);
	schedule_delayed_work_on(cpu_online(4) ? 4 : WORK_CPU_UNBOUND,
				 &sample, msecs_to_jiffies(250));
}

void cvp_diag_timeout(void)
{
	if (cvp_diag)
		cvp_diag_dump();
}

static int __init cvp_diag_register(void)
{
	int rc;

	if (!cvp_diag)
		return 0;
	rc = register_trace_irq_handler_entry(cvp_irq_enter, NULL);
	if (rc)
		return rc;
	rc = register_trace_irq_handler_exit(cvp_irq_exit, NULL);
	if (rc)
		unregister_trace_irq_handler_entry(cvp_irq_enter, NULL);
	pr_info("cvpdiag irq probes rc=%d\n", rc);
	return rc;
}
late_initcall(cvp_diag_register);
