#ifndef __QCOM_SECURE_BUFFER_H__
#define __QCOM_SECURE_BUFFER_H__
#include <linux/scatterlist.h>
enum vmid { VMID_HLOS = 0x3, VMID_LPASS = 0x6, VMID_ADSP_Q6 = 0x7, VMID_CP_BITSTREAM = 0xE };
#define PERM_READ 0x4
#define PERM_WRITE 0x2
#define PERM_EXEC 0x1
static inline int hyp_assign_phys(phys_addr_t addr, u64 size, u32 *s, int sn, int *d, int *dp, int dn) { return -EOPNOTSUPP; }
static inline int hyp_assign_table(struct sg_table *t, u32 *s, int sn, int *d, int *dp, int dn) { return -EOPNOTSUPP; }
#endif
