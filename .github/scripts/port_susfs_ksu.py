#!/usr/bin/env python3
"""
Auto-port / reconcile driver-side SuSFS v2.4.0 for external KernelSU forks
(NoroiSU, KOWX712/KernelSU, midori01/KernelSU, FinaSU, etc.) on Linux 6.18.

Usage:
    port_susfs_ksu.py <ksu_kernel_dir> <kernel_src_dir> [ksu_susfs_patch_path]

Behavior:
  1. If <ksu_kernel_dir> does NOT have CONFIG_KSU_SUSFS yet (e.g. NoroiSU,
     KOWX712, MidoriSU, Official KSU v3):
       - Applies <ksu_susfs_patch_path> (10_enable_susfs_for_ksu.patch)
       - Auto-resolves all known rejects on KSU v3 forks while preserving
         fork-specific features (avc_spoof, spoof_uname, tiny_sulog,
         fgetpriority, and custom sys_reboot extension commands).
       - Guards KSU_MODULE_BLACKLIST_GUARD against CONFIG_KSU_SUSFS.
       - Verifies zero *.rej files remain.
  2. Always runs KSU <-> fs/susfs.c ABI compatibility checks (e.g. FinaSU's
     feature/path_hide.c vs upstream SuSFS v2.4.0 1-arg susfs_is_inode_sus_path
     and absence of susfs_is_fuse_dirent_sus_path).
"""

import os
import re
import subprocess
import sys
from pathlib import Path


SELINUX_HIDE_SUSFS_C = r'''#include "selinux_hide.h"
#include "selinux/sepolicy.h"
#include "selinux/selinux.h"
#include "ss/policydb.h"
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/cpu.h>
#include <linux/memory.h>
#include <linux/uaccess.h>
#include <linux/init.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <linux/fs.h>
#include <asm-generic/errno-base.h>
#include <net/genetlink.h>
#include <linux/moduleparam.h>
#include <linux/mutex.h>
#include <linux/security.h>
#include <linux/xattr.h>
#include <linux/version.h>
// security/selinux/include/security.h
#include <security.h>
#include <ss/context.h>
#include <ss/services.h>
#include <ss/mls.h>
#include <ss/conditional.h>
#include "avc.h"
#include "klog.h" // IWYU pragma: keep
#include "objsec.h"
#include "ksu.h"
#include "policy/feature.h"

static DEFINE_MUTEX(selinux_hide_mutex);
bool ksu_selinux_hide_enabled __read_mostly = false;
bool ksu_selinux_hide_running __read_mostly = false;

DEFINE_STATIC_KEY_FALSE(fake_status_initialize_key);
struct page *fake_status = NULL;

void initialize_fake_status()
{
    mutex_lock(&selinux_state.status_lock);
    if (fake_status)
        goto out;
    if (!selinux_state.status_page) {
        pr_warn("initialize_fake_status: status_page not exist\n");
        goto out;
    }

    struct selinux_kernel_status *status = page_address(selinux_state.status_page);
    if (!status->enforcing) {
        pr_warn("initialize_fake_status: skip not enforcing\n");
        goto out;
    }

    struct page *new_page = alloc_page(GFP_KERNEL | __GFP_ZERO);
    if (!new_page) {
        pr_err("initialize_fake_status: failed to allocate page\n");
        goto out;
    }

    struct selinux_kernel_status *new_status = page_address(new_page);
    memcpy(new_status, status, sizeof(*status));

    fake_status = new_page;
    pr_info("initialize_fake_status initialized: sequence=%d, policyload=%d, enforcing=%d\n", new_status->sequence,
            new_status->policyload, new_status->enforcing);

out:
    mutex_unlock(&selinux_state.status_lock);
}

void ksu_selinux_hide_handle_second_stage()
{
    initialize_fake_status();
    // https://github.com/torvalds/linux/blame/e8c2f9fdadee7cbc75134dc463c1e0d856d6e5c7/security/selinux/selinuxfs.c#L2014
    if (fake_status)
        static_key_disable(&fake_status_initialize_key.key);
    else
        pr_warn("selinux_hide: fake status need late initialization\n");
}

void ksu_selinux_hide_handle_post_fs_data()
{
    static_key_disable(&fake_status_initialize_key.key);
    if (!fake_status)
        pr_err("selinux_hide: fake status is not initialized after post-fs-data!\n");
}

static int ksu_selinux_hide_enable()
{
    pr_info("selinux_hide: init selinux hide\n");
    if (!backup_sepolicy) {
        pr_err("no backup sepolicy available, please save feature and reboot to retry!\n");
        return -EAGAIN;
    }

    return 0;
}

static int selinux_hide_feature_get(u64 *value)
{
    *value = ksu_selinux_hide_enabled ? 1 : 0;
    return 0;
}

static int selinux_hide_feature_set(u64 value)
{
    bool enable = value != 0;
    int ret = 0;
    pr_info("selinux_hide: set to %d\n", enable);
    mutex_lock(&selinux_hide_mutex);
    ksu_selinux_hide_enabled = enable;
    if (enable) {
        if (!ksu_selinux_hide_running) {
            ret = ksu_selinux_hide_enable();
            if (!ret) {
                ksu_selinux_hide_running = true;
            }
        }
    } else {
        if (ksu_selinux_hide_running) {
            ksu_selinux_hide_running = false;
        }
    }
    pr_info("selinux_hide: ksu_selinux_hide_enabled: %d, ksu_selinux_hide_running: %d\n",
            ksu_selinux_hide_enabled, ksu_selinux_hide_running);
    mutex_unlock(&selinux_hide_mutex);
    return ret;
}

static const struct ksu_feature_handler selinux_hide_handler = {
    .feature_id = KSU_FEATURE_SELINUX_HIDE,
    .name = "selinux_hide",
    .get_handler = selinux_hide_feature_get,
    .set_handler = selinux_hide_feature_set,
};

void __init ksu_selinux_hide_init()
{
    if (ksu_register_feature_handler(&selinux_hide_handler)) {
        pr_err("Failed to register selinux_hide feature handler\n");
    }
    static_key_enable(&fake_status_initialize_key.key);
}

void __exit ksu_selinux_hide_exit()
{
    mutex_lock(&selinux_hide_mutex);
    if (ksu_selinux_hide_running) {
        ksu_selinux_hide_running = false;
    }
    mutex_unlock(&selinux_hide_mutex);
    ksu_unregister_feature_handler(KSU_FEATURE_SELINUX_HIDE);
    mutex_lock(&selinux_state.status_lock);
    if (fake_status)
        __free_page(fake_status);
    fake_status = NULL;
    mutex_unlock(&selinux_state.status_lock);
}

void ksu_selinux_hide_drop_backup_if_unused()
{
    mutex_lock(&selinux_hide_mutex);
    if (!ksu_selinux_hide_running && backup_sepolicy) {
        pr_info("selinux_hide is not enabled - drop backup_sepolicy\n");
        sidtab_destroy(backup_sepolicy->sidtab);
        kfree(backup_sepolicy->sidtab);
        ksu_destroy_sepolicy(backup_sepolicy);
        backup_sepolicy = NULL;
    }
    mutex_unlock(&selinux_hide_mutex);
}
'''


def build_sucompat_susfs_c(has_tiny_sulog: bool) -> str:
    tiny_inc = '#include "sulog/tiny_sulog.h"\n' if has_tiny_sulog else ""
    log_exec = "    write_sulog('e');\n" if has_tiny_sulog else ""
    log_access = "    write_sulog('a');\n" if has_tiny_sulog else ""
    log_stat = "    write_sulog('s');\n" if has_tiny_sulog else ""
    return f'''#include <linux/compiler_types.h>
#include <linux/preempt.h>
#include <linux/printk.h>
#include <linux/mm.h>
#include <linux/pgtable.h>
#include <linux/uaccess.h>
#include <asm/current.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/types.h>
#include <linux/version.h>
#include <linux/sched/task_stack.h>
#include <linux/ptrace.h>
#include <linux/susfs_def.h>
#include <linux/namei.h>
#include <linux/minmax.h>
#include <linux/fs_struct.h>
#include "selinux/selinux.h"
#include "objsec.h"

#include "arch.h"
#include "policy/allowlist.h"
#include "policy/feature.h"
#include "klog.h" // IWYU pragma: keep
#include "runtime/ksud.h"
#include "feature/sucompat.h"
#include "feature/adb_root.h"
#include "policy/app_profile.h"
#include "supercall/supercall.h"
#include "sulog/event.h"
{tiny_inc}#include "uapi/sulog.h"
#include "util.h"

#define SU_PATH "/system/bin/su"
#define SH_PATH "/system/bin/sh"

static const char sh_path[] = SH_PATH;
static const char su_path[] = SU_PATH;
static const char ksud_path[] = KSUD_PATH;

DEFINE_STATIC_KEY_TRUE(ksu_su_compat_enabled);

static int su_compat_feature_get(u64 *value)
{{
    if (static_key_enabled(&ksu_su_compat_enabled))
        *value = 1;
    else
        *value = 0;
    return 0;
}}

static int su_compat_feature_set(u64 value)
{{
    bool enable = value != 0;
    if (enable)
        static_branch_enable(&ksu_su_compat_enabled);
    else
        static_branch_disable(&ksu_su_compat_enabled);
    pr_info("su_compat: set to %d\\n", enable);
    return 0;
}}

static const struct ksu_feature_handler su_compat_handler = {{
    .feature_id = KSU_FEATURE_SU_COMPAT,
    .name = "su_compat",
    .get_handler = su_compat_feature_get,
    .set_handler = su_compat_feature_set,
}};

static char __user *sh_user_path(void)
{{
    static const char sh_path[] = "/system/bin/sh";

    return userspace_stack_buffer(sh_path, sizeof(sh_path));
}}

static char __user *ksud_user_path(void)
{{
    static const char ksud_path[] = KSUD_PATH;

    return userspace_stack_buffer(ksud_path, sizeof(ksud_path));
}}

/*
 * return 0 -> No further checks should be required afterwards
 * return non-zero -> Further checks should be continued afterwards
 */
int ksu_handle_execveat_init(struct filename *filename, struct user_arg_ptr *argv_user, struct user_arg_ptr *envp_user) {{
    int ret;

    if (current->pid == 1)
        return -EINVAL;

    if (!is_init(current_cred()))
        return -EINVAL;

    if (unlikely(!strcmp(filename->name, KSUD_PATH))) {{
        const char __user *argv_user_ptr = ksu_get_user_arg_ptr(*argv_user, 0);
        struct ksu_sulog_pending_event *pending_sucompat = NULL;

        pr_info("hook_manager: escape to root for init executing ksud: %d\\n", current->pid);
        pending_sucompat = ksu_sulog_capture_sucompat(filename->name, argv_user, GFP_KERNEL);
        ret = escape_to_root_for_init();
        if (ret) {{
            pr_err("escape_to_root_for_init() failed: %d\\n", ret);
            return ret;
        }}
        if (!argv_user_ptr || IS_ERR(argv_user_ptr)) {{
            pr_err("!argv_user_ptr || IS_ERR(argv_user_ptr)\\n");
            return 0;
        }}
        ksu_sulog_emit_pending(pending_sucompat, ret, GFP_KERNEL);
        return 0;
    }}

    if (likely(!strstr(filename->name, "/app_process") && !strstr(filename->name, "/adbd") && !strstr(filename->name, "/stub_zygote"))) {{
        pr_info("susfs: mark no sucompat checks for pid: '%d', exec: '%s'\\n", current->pid, filename->name);
        susfs_set_current_proc_no_su();
        return 0;
    }}

#ifdef CONFIG_COMPAT
    if (unlikely(envp_user->is_compat))
        ret = ksu_adb_root_handle_execveat(filename->name, (void ***)&envp_user->ptr.compat);
    else
        ret = ksu_adb_root_handle_execveat(filename->name, (void ***)&envp_user->ptr.native);
#else
    ret = ksu_adb_root_handle_execveat(filename->name, (void ***)&envp_user->ptr.native);
#endif

    if (ret)
        pr_err("adb root failed: %d\\n", ret);

    return ret;
}}

int ksu_handle_execveat_sucompat(int *fd, struct filename **filename_ptr,
                 void *argv_user, void *envp_user,
                 int *flags)
{{
    struct filename *filename;
    struct ksu_sulog_pending_event *pending_sucompat = NULL;
    int ret;

    if (unlikely(!filename_ptr))
        return -EINVAL;

    filename = *filename_ptr;
    if (IS_ERR(filename))
        return -EINVAL;

    if (!ksu_handle_execveat_init(filename, (struct user_arg_ptr*)argv_user, (struct user_arg_ptr*)envp_user))
        return -EINVAL;

    if (likely(!__ksu_is_allow_uid_for_current(current_uid().val)))
        return -EINVAL;

    if (likely(memcmp(filename->name, su_path, sizeof(su_path))))
        return -EINVAL;

    if (current_chrooted()) {{
        pr_err("ksu_handle_execveat_sucompat: su found but NOT allowed! Because current process is running in chrooted environment\\n");
        return -EINVAL;
    }}

{log_exec}    ret = escape_with_root_profile();

    pr_info("ksu_handle_execveat_sucompat: su->ksud!\\n");
    memcpy((void *)filename->name, ksud_path, sizeof(ksud_path));

    pending_sucompat = ksu_sulog_capture_sucompat(filename->name, (struct user_arg_ptr*)argv_user, GFP_KERNEL);

    const char __user *argv_user_ptr = ksu_get_user_arg_ptr(*((struct user_arg_ptr*)argv_user), 0);
    if (!argv_user_ptr || IS_ERR(argv_user_ptr)) {{
        pr_err("!argv_user_ptr || IS_ERR(argv_user_ptr)\\n");
        return -EINVAL;
    }}

    ksu_sulog_emit_pending(pending_sucompat, ret, GFP_KERNEL);

    if (ret) {{
        pr_err("escape_with_root_profile() failed: %d\\n", ret);
        return -EINVAL;
    }}
    return 0;
}}

int ksu_handle_post_execveat_sucompat(int *fd, struct filename **filename_ptr,
                 void *argv_user, void *envp_user,
                 int *flags, int *retval)
{{
    if (*retval >= 0) {{
        (void)ksu_install_su_fd();
    }}
    return 0;
}}

extern struct static_key_true is_first_zygote;

int ksu_handle_execveat(int *fd, struct filename **filename_ptr, void *argv,
            void *envp, int *flags)
{{
    if (static_branch_unlikely(&is_first_zygote))
        (void)ksu_handle_execveat_ksud(fd, filename_ptr, argv, envp, flags);

    return ksu_handle_execveat_sucompat(fd, filename_ptr, argv, envp, flags);
}}

int ksu_handle_faccessat(int *dfd, struct filename **filename, int *mode,
             int *__unused_flags)
{{
    if (unlikely(IS_ERR(*filename) || (*filename)->name == NULL))
        return 0;

    if (likely(memcmp((*filename)->name, su_path, sizeof(su_path))))
        return 0;

    if (current_chrooted()) {{
        pr_err("ksu_handle_faccessat: su found but NOT allowed! Because current process is running in chrooted environment\\n");
        return 0;
    }}

{log_access}    pr_info("ksu_handle_faccessat: su->sh!\\n");
    memcpy((void *)((*filename)->name), sh_path, sizeof(sh_path));
    return 0;
}}

int ksu_handle_stat(int *dfd, struct filename **filename, int *flags) {{
    if (unlikely(IS_ERR(*filename) || (*filename)->name == NULL))
        return 0;

    if (likely(memcmp((*filename)->name, su_path, sizeof(su_path))))
        return 0;

    if (current_chrooted()) {{
        pr_err("ksu_handle_stat: su found but NOT allowed! Because current process is running in chrooted environment\\n");
        return 0;
    }}

{log_stat}    pr_info("ksu_handle_stat: su->sh!\\n");
    memcpy((void *)((*filename)->name), sh_path, sizeof(sh_path));
    return 0;
}}

// sucompat: permitted process can execute 'su' to gain root access.
void __init ksu_sucompat_init()
{{
    if (ksu_register_feature_handler(&su_compat_handler))
        pr_err("Failed to register su_compat feature handler\\n");
}}

void __exit ksu_sucompat_exit()
{{
    ksu_unregister_feature_handler(KSU_FEATURE_SU_COMPAT);
}}
'''


def find_func_span(text: str, sig_pattern: str):
    """Return (start_idx, end_idx_exclusive) of a C function matching sig_pattern."""
    m = re.search(sig_pattern, text, re.MULTILINE)
    if not m:
        return None
    brace = text.find("{", m.end() - 1)
    if brace < 0:
        return None
    depth = 0
    in_str = None
    in_line_comment = False
    in_block_comment = False
    i = brace
    n = len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
        elif in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 1
        elif in_str:
            if ch == "\\":
                i += 1
            elif ch == in_str:
                in_str = None
        else:
            if ch == "/" and nxt == "/":
                in_line_comment = True
                i += 1
            elif ch == "/" and nxt == "*":
                in_block_comment = True
                i += 1
            elif ch in ('"', "'"):
                in_str = ch
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return (m.start(), i + 1)
        i += 1
    return None


def fix_init_c(ksu_dir: Path):
    p = ksu_dir / "core" / "init.c"
    rej = p.with_suffix(".c.rej")
    if not p.is_file():
        return
    s = p.read_text(encoding="utf-8", errors="ignore")
    # KernelSU-Next: the SuSFS patch removes the whole lsm_hook subsystem
    # (hook/lsm_hook.o from Kbuild, the include, ksu_lsm_hook_init() and
    # ksu_lsm_hook_exit()), but the exit-call hunk rejects against Next's
    # tab-indented kernelsu_exit(), leaving a call to a symbol that is no
    # longer linked (undefined symbol at vmlinux link). Nothing registers
    # LSM hooks after the port, so drop the leftover exit call to match
    # the patch. If a fork keeps lsm_hook.o in Kbuild, keep the call and
    # restore its declaration instead.
    kbuild = ksu_dir / "Kbuild"
    lsm_hook_linked = (
        kbuild.is_file()
        and "hook/lsm_hook.o" in kbuild.read_text(encoding="utf-8", errors="ignore")
    )
    drop_lsm_hook_exit = "ksu_lsm_hook_exit();" in s and not lsm_hook_linked
    needs_lsm_hook_inc = (
        "ksu_lsm_hook_exit();" in s
        and lsm_hook_linked
        and '#include "hook/lsm_hook.h"' not in s
        and (ksu_dir / "hook" / "lsm_hook.h").is_file()
    )
    if (
        not rej.is_file()
        and "ksu_syscall_hook_init" not in s
        and "ksu_late_loaded" not in s
        and not needs_lsm_hook_inc
        and not drop_lsm_hook_exit
    ):
        return
    if drop_lsm_hook_exit:
        s = re.sub(r"^[ \t]*ksu_lsm_hook_exit\(\);\r?\n", "", s, flags=re.MULTILINE)

    has_avc_spoof = "ksu_avc_spoof_init" in s
    has_spoof_uname = "ksu_restore_spoofed_uname" in s

    # Includes cleanup
    s = re.sub(r'^[ \t]*#include\s+"hook/syscall_hook\.h"\r?\n', "", s, flags=re.MULTILINE)
    s = re.sub(
        r'#if\s+defined\(__x86_64__\)\s*&&\s*!defined\(CONFIG_KSU_X86_PATCH_SYSCALL_DISPATCHER\).*?#endif\s*\r?\n\s*#endif\r?\n',
        "",
        s,
        flags=re.DOTALL,
    )
    add_incs = []
    if "#include <linux/susfs.h>" not in s:
        add_incs.append("#include <linux/susfs.h>")
    if '#include "hook/setuid_hook.h"' not in s:
        add_incs.append('#include "hook/setuid_hook.h"')
    if '#include "feature/sucompat.h"' not in s:
        add_incs.append('#include "feature/sucompat.h"')
    if needs_lsm_hook_inc:
        add_incs.append('#include "hook/lsm_hook.h"')
    if add_incs:
        s = s.replace(
            '#include "preinit/preinit.h"',
            '#include "preinit/preinit.h"\n' + "\n".join(add_incs),
            1,
        )

    # Remove globals dropped by SuSFS (Hunk #4 / Hunk #5)
    s = re.sub(r"^[ \t]*bool\s+ksu_late_loaded;\r?\n", "", s, flags=re.MULTILINE)
    s = re.sub(
        r"^[ \t]*#ifdef\s+MODULE\r?\n[ \t]*bool\s+ksu_bundled\s*=\s*false;\r?\n[ \t]*module_param_named\(bundled,\s*ksu_bundled,\s*bool,\s*0\);\r?\n[ \t]*#endif\r?\n?",
        "",
        s,
        flags=re.MULTILINE,
    )

    # Clean kernelsu_init (Hunk #5 + Hunk #6) while preserving multi-manager banner & fork hooks
    span = find_func_span(s, r"int\s+__init\s+kernelsu_init\s*\(\s*void\s*\)")
    if span:
        fn = s[span[0]:span[1]]
        fn = re.sub(
            r"^[ \t]*#if\s+defined\(__x86_64__\)\s*&&\s*!defined\(CONFIG_KSU_X86_PATCH_SYSCALL_DISPATCHER\).*?^[ \t]*#endif\r?\n?",
            "",
            fn,
            flags=re.MULTILINE | re.DOTALL,
        )
        fn = re.sub(
            r"^[ \t]*#ifdef\s+MODULE\r?\n[ \t]*ksu_late_loaded\s*=[^\n]*\r?\n[ \t]*#else\r?\n[ \t]*ksu_late_loaded\s*=[^\n]*\r?\n[ \t]*#endif\r?\n?",
            "",
            fn,
            flags=re.MULTILINE,
        )
        fn = re.sub(r"^[ \t]*ksu_late_loaded\s*=[^\n]*\r?\n", "", fn, flags=re.MULTILINE)
        idx = fn.find("ksu_syscall_hook_init();")
        if idx >= 0:
            avc_line = "    ksu_avc_spoof_init();\n\n" if has_avc_spoof else ""
            new_tail = (
                "#ifdef CONFIG_KSU_SUSFS\n"
                "    susfs_init();\n"
                "#endif\n\n"
                "    ksu_module_blacklist_init();\n\n"
                "    ksu_feature_init();\n\n"
                "    ksu_supercalls_init();\n\n"
                "    ksu_sucompat_init();\n\n"
                "    ksu_setuid_hook_init();\n\n"
                "    ksu_sulog_init();\n\n"
                "    ksu_adb_root_init();\n\n"
                "    ksu_selinux_hide_init();\n\n"
                "    ksu_shell_su_adb_only_init();\n\n"
                f"{avc_line}"
                "    ksu_allowlist_init();\n\n"
                "    ksu_throne_tracker_init();\n\n"
                "    ksu_ksud_init();\n\n"
                "    ksu_preinit_init();\n\n"
                "    ksu_file_wrapper_init();\n\n"
                "    return 0;\n}"
            )
            fn = fn[:idx] + new_tail
        s = s[:span[0]] + fn + s[span[1]:]

    # Clean kernelsu_exit
    span_ex = find_func_span(s, r"void\s+__exit\s+kernelsu_exit\s*\(\s*void\s*\)")
    if span_ex:
        fn = s[span_ex[0]:span_ex[1]]
        fn = re.sub(r"^[ \t]*ksu_syscall_hook_manager_exit\(\);\r?\n", "", fn, flags=re.MULTILINE)
        fn = re.sub(
            r"^[ \t]*if\s*\(\s*!ksu_late_loaded\s*\)\s*\{\s*\n(.*?)\n[ \t]*\}",
            lambda m: re.sub(r"^    ", "", m.group(1), flags=re.MULTILINE),
            fn,
            flags=re.MULTILINE | re.DOTALL,
        )
        s = s[:span_ex[0]] + fn + s[span_ex[1]:]

    p.write_text(s, encoding="utf-8")
    if rej.is_file():
        rej.unlink()
    print(f"[SUSFS-KSU-PORT] Resolved {p} (avc_spoof={has_avc_spoof}, spoof_uname={has_spoof_uname})")


def fix_selinux_hide_c(ksu_dir: Path):
    p = ksu_dir / "feature" / "selinux_hide.c"
    rej = p.with_suffix(".c.rej")
    if not p.is_file():
        return
    s = p.read_text(encoding="utf-8", errors="ignore")
    if not rej.is_file() and "hook_selinux_status_open" not in s:
        return
    p.write_text(SELINUX_HIDE_SUSFS_C, encoding="utf-8")
    if rej.is_file():
        rej.unlink()
    print(f"[SUSFS-KSU-PORT] Resolved {p} (SuSFS v2.4.0 inline SELinux hide)")


def fix_sucompat_c(ksu_dir: Path):
    p = ksu_dir / "feature" / "sucompat.c"
    rej = p.with_suffix(".c.rej")
    if not p.is_file():
        return
    s = p.read_text(encoding="utf-8", errors="ignore")
    if not rej.is_file() and "DEFINE_STATIC_KEY_TRUE(ksu_su_compat_enabled)" in s:
        return
    has_tiny_sulog = (ksu_dir / "sulog" / "tiny_sulog.h").is_file()
    p.write_text(build_sucompat_susfs_c(has_tiny_sulog), encoding="utf-8")
    if rej.is_file():
        rej.unlink()
    print(f"[SUSFS-KSU-PORT] Resolved {p} (SuSFS v2.4.0 inline sucompat, tiny_sulog={has_tiny_sulog})")


def fix_pkg_observer_c(ksu_dir: Path):
    p = ksu_dir / "manager" / "pkg_observer.c"
    rej = p.with_suffix(".c.rej")
    if not p.is_file():
        return
    s = p.read_text(encoding="utf-8", errors="ignore")
    orig = s
    # KernelSU-Next indents with tabs where the SuSFS patch context uses
    # spaces, so the hunks renaming g -> ksu_fsnotify_group in
    # add_mark_on_inode()/unwatch_one_dir() reject while the declaration
    # rename applies, leaving 'g' undeclared. Fix those two call sites
    # wherever they survive, reject or not.
    if "static struct fsnotify_group *ksu_fsnotify_group;" in s:
        s = re.sub(
            r"(fsnotify_(?:init|destroy)_mark\([^)]*?,\s*)g(\s*\))",
            r"\g<1>ksu_fsnotify_group\g<2>",
            s,
        )
    idx = s.find("static struct watch_dir g_watch")
    if idx < 0:
        idx = s.find("int ksu_observer_init")
    if idx >= 0 and rej.is_file():
        tail = s[idx:]
        tail = re.sub(r"\bg_watch\b", "ksu_watch_dir_data_system", tail)
        tail = re.sub(r"\bg\b", "ksu_fsnotify_group", tail)
        s = s[:idx] + tail
    if s != orig or rej.is_file():
        p.write_text(s, encoding="utf-8")
        if rej.is_file():
            rej.unlink()
        print(f"[SUSFS-KSU-PORT] Resolved {p}")


def fix_ksud_integration_c(ksu_dir: Path):
    p = ksu_dir / "runtime" / "ksud_integration.c"
    rej = p.with_suffix(".c.rej")
    if not p.is_file() or not rej.is_file():
        return
    s = p.read_text(encoding="utf-8", errors="ignore")
    # Forks diverged in ksu_handle_execveat_ksud() (e.g. extra
    # ksu_module_blacklist_apply() call) reject the signature-change hunk
    # while ksud.h/sucompat.c already use the new int/filename form.
    # Rewrite the old void/path form to the new form, preserving any
    # extra calls the fork added in the second-stage block.
    if "void ksu_handle_execveat_ksud(const char *path" in s:
        span = find_func_span(s, r"^void ksu_handle_execveat_ksud\b")
        if span:
            body_old = s[span[0]:span[1]]
            extra = ""
            if "ksu_module_blacklist_apply();" in body_old:
                extra = "                ksu_module_blacklist_apply();\n"
            new_fn = (
                "int ksu_handle_execveat_ksud(int *fd, struct filename **filename_ptr,\n"
                "                             struct user_arg_ptr *argv,\n"
                "                             struct user_arg_ptr *envp, int *flags)\n"
                "{\n"
                "    struct filename *filename;\n"
                "    static const char app_process[] = \"/system/bin/app_process\";\n"
                "    static const char system_bin_init[] = \"/system/bin/init\";\n"
                "\n"
                "    if (!filename_ptr)\n"
                "        return 0;\n"
                "    filename = *filename_ptr;\n"
                "    if (IS_ERR(filename))\n"
                "        return 0;\n"
                "\n"
                "    if (static_branch_unlikely(&is_init_second_stage_not_executed)) {\n"
                "        if (unlikely(!memcmp(filename->name, system_bin_init, sizeof(system_bin_init) - 1) && argv)) {\n"
                "            char buf[16];\n"
                "            if (check_argv(*argv, 1, \"second_stage\", buf, sizeof(buf))) {\n"
                "                pr_info(\"/system/bin/init second_stage executed\\n\");\n"
                "                ksu_preinit_release();\n"
                "                ksu_selinux_hide_handle_second_stage();\n"
                "                apply_kernelsu_rules();\n"
                "                cache_sid();\n"
                "                setup_ksu_cred();\n"
                "                ksu_feature_apply_forced();\n"
                + extra +
                "                static_branch_disable(&is_init_second_stage_not_executed);\n"
                "            }\n"
                "        }\n"
                "    }\n"
                "\n"
                "    if (static_branch_unlikely(&is_first_zygote)) {\n"
                "        if (unlikely(!memcmp(filename->name, app_process, sizeof(app_process) - 1) && argv)) {\n"
                "            char buf[16];\n"
                "            if (check_argv(*argv, 1, \"-Xzygote\", buf, sizeof(buf))) {\n"
                "                pr_info(\"exec zygote, /data prepared, second_stage: %d\\n\", !static_key_enabled(&is_init_second_stage_not_executed));\n"
                "                ksu_preinit_release();\n"
                "                on_post_fs_data();\n"
                "                static_branch_disable(&is_first_zygote);\n"
                "            }\n"
                "        }\n"
                "    }\n"
                "    return 0;\n"
                "}"
            )
            s = s[:span[0]] + new_fn + s[span[1]:]
            p.write_text(s, encoding="utf-8")
            rej.unlink()
            print(f"[SUSFS-KSU-PORT] Resolved {p} (execveat signature rewrite)")
            return
    anchor = "    ret = orig_sys_fstat(regs);"
    idx = s.find(anchor)
    if idx >= 0:
        new_tail = (
            "    if (is_rc) {\n"
            "        extra = ksu_rc_len + module_rc_len;\n"
            "        *kstat_size_ptr = orig_size + extra;\n"
            '        pr_info("adding rc len: %lld -> %lld (static=%zu module=%zu)", orig_size, *kstat_size_ptr, ksu_rc_len, module_rc_len);\n'
            "    }\n"
            "}\n\n"
            "// ksud: module support\n"
            "void __init ksu_ksud_init()\n"
            "{\n"
            "}\n\n"
            "void __exit ksu_ksud_exit()\n"
            "{\n"
            "    if (module_rc_buf) {\n"
            "        free_module_rc();\n"
            "    }\n"
            "}\n"
        )
        s = s[:idx] + new_tail
        p.write_text(s, encoding="utf-8")
        rej.unlink()
        print(f"[SUSFS-KSU-PORT] Resolved {p}")


def fix_supercall_c(ksu_dir: Path):
    p = ksu_dir / "supercall" / "supercall.c"
    d = ksu_dir / "supercall" / "dispatch.c"
    rej = p.with_suffix(".c.rej")
    if not p.is_file() or not rej.is_file():
        return

    s = p.read_text(encoding="utf-8", errors="ignore")
    has_fgp_init = "fgp_init();" in s
    has_fgp_exit = "fgp_exit();" in s
    has_ext = False

    # Preserve custom reboot extensions inside static int ksu_handle_sys_reboot(...)
    span = find_func_span(s, r"static\s+int\s+ksu_handle_sys_reboot\s*\([^)]*\)")
    if span:
        fn = s[span[0]:span[1]]
        fn = re.sub(
            r"static\s+int\s+ksu_handle_sys_reboot\s*\(",
            "int ksu_supercall_reboot_ext(",
            fn,
            count=1,
        )
        # Replace top magic1 mismatch return 0 -> return -EINVAL
        fn = re.sub(
            r"(if\s*\(\s*magic1\s*!=\s*KSU_INSTALL_MAGIC1\s*\)\s*\n\s*)return\s+0;",
            r"\1return -EINVAL;",
            fn,
            count=1,
        )
        # Remove unused arg4 + duplicate KSU_INSTALL_MAGIC2 block (handled by dispatch.c)
        fn = re.sub(
            r"[ \t]*void\s+__user\s*\*arg4\s*=\s*\(void\s+__user\s*\*\)\*arg;\s*\n",
            "",
            fn,
        )
        m_inst = find_func_span(fn, r"if\s*\(\s*magic2\s*==\s*KSU_INSTALL_MAGIC2\s*\)")
        if m_inst:
            fn = fn[:m_inst[0]] + fn[m_inst[1]:]
        # Ensure each custom magic2 block returns 0 when matched, and unmatched falls through to -EINVAL
        # Replace final `return 0;` of ksu_supercall_reboot_ext with `return -EINVAL;`
        # First add `return 0;` at end of custom if (magic2 == ...) blocks that fall through
        def ensure_ext_returns_zero(body: str) -> str:
            # Find each top-level `if (magic2 == ...)` inside the function body
            out = []
            pos = 0
            for m in re.finditer(r"^[ \t]*if\s*\(\s*magic2\s*==\s*([A-Z0-9_]+)", body, re.MULTILINE):
                if m.start() < pos:
                    continue
                out.append(body[pos:m.start()])
                # Check if braced or single-statement
                line_end = body.find("\n", m.start())
                head_line = body[m.start():line_end]
                if "{" in head_line:
                    sp = find_func_span(body[m.start():], r"if\s*\([^)]*\)")
                    if sp:
                        blk = body[m.start():m.start() + sp[1]]
                        if not re.search(r"\n {8}return 0;\s*\n {4}\}$", blk):
                            blk = blk[:-1].rstrip() + "\n        return 0;\n    }"
                        out.append(blk)
                        pos = m.start() + sp[1]
                        continue
                else:
                    # Single statement (e.g., midori `if (magic2 == FGETPRIORITY && ...) \n fgp_control(*arg);`)
                    semi = body.find(";", line_end)
                    if semi > 0:
                        stmt = body[m.start():semi + 1]
                        stmt_lines = stmt.splitlines()
                        if len(stmt_lines) >= 2:
                            blk = stmt_lines[0] + " {\n" + "\n".join(stmt_lines[1:]) + "\n        return 0;\n    }"
                        else:
                            blk = stmt
                        out.append(blk)
                        pos = semi + 1
                        continue
                out.append(body[m.start():line_end])
                pos = line_end
            out.append(body[pos:])
            res = "".join(out)
            # Replace final `return 0;` before closing `}` with `return -EINVAL;`
            res = re.sub(r"return\s+0;(\s*\}\s*)$", r"return -EINVAL;\1", res)
            return res

        fn = ensure_ext_returns_zero(fn)
        s = s[:span[0]] + fn + s[span[1]:]
        has_ext = True

    # Remove reboot_handler_pre, reboot_kp, and replace ksu_supercalls_init / ksu_supercalls_exit
    for pat in (
        r"static\s+int\s+reboot_handler_pre\s*\([^)]*\)",
        r"static\s+struct\s+kprobe\s+reboot_kp\s*=",
        r"void\s+__init\s+ksu_supercalls_init\s*\(\s*void\s*\)",
        r"void\s+__exit\s+ksu_supercalls_exit\s*\(\s*void\s*\)",
    ):
        sp = find_func_span(s, pat)
        if sp:
            end = sp[1]
            if end < len(s) and s[end] == ";":
                end += 1
            s = s[:sp[0]] + s[end:]

    fgp_init_line = "    fgp_init();\n" if has_fgp_init else ""
    fgp_exit_line = "    fgp_exit();\n" if has_fgp_exit else ""
    append_block = (
        "\nint ksu_supercall_reboot_handler(void __user **arg)\n"
        "{\n"
        "    struct ksu_install_fd_tw *tw;\n\n"
        "    tw = kzalloc(sizeof(*tw), GFP_KERNEL);\n"
        "    if (!tw)\n"
        "        return 0;\n\n"
        "    tw->outp = (int __user *)(*arg);\n"
        "    tw->cb.func = ksu_install_fd_tw_func;\n\n"
        "    if (task_work_add(current, &tw->cb, TWA_RESUME)) {\n"
        "        kfree(tw);\n"
        '        pr_warn("install fd add task_work failed\\n");\n'
        "    }\n\n"
        "    return 0;\n"
        "}\n\n"
        "void __init ksu_supercalls_init(void)\n"
        "{\n"
        "    ksu_supercall_dump_commands();\n"
        f"{fgp_init_line}"
        "}\n\n"
        "void __exit ksu_supercalls_exit(void)\n"
        "{\n"
        f"{fgp_exit_line}"
        "    ksu_supercall_cleanup_state();\n"
        "}\n"
    )
    s = s.rstrip() + "\n" + append_block
    p.write_text(s, encoding="utf-8")
    rej.unlink()

    # Wire ksu_supercall_reboot_ext into dispatch.c's ksu_handle_sys_reboot
    if has_ext and d.is_file():
        ds = d.read_text(encoding="utf-8", errors="ignore")
        if "ksu_supercall_reboot_ext" not in ds:
            ds = ds.replace(
                "int ksu_handle_sys_reboot(",
                "extern int ksu_supercall_reboot_ext(int magic1, int magic2, unsigned int cmd, void __user **arg);\n\nint ksu_handle_sys_reboot(",
                1,
            )
            ds = ds.replace(
                "    if (magic2 == KSU_INSTALL_MAGIC2)\n        return ksu_supercall_reboot_handler(arg);\n",
                "    if (magic2 == KSU_INSTALL_MAGIC2)\n        return ksu_supercall_reboot_handler(arg);\n\n"
                "    if (!ksu_supercall_reboot_ext(magic1, magic2, cmd, arg))\n        return 0;\n",
                1,
            )
            d.write_text(ds, encoding="utf-8")

    print(f"[SUSFS-KSU-PORT] Resolved {p} (custom_reboot_ext={has_ext}, fgp={has_fgp_init})")



def fix_setuid_hook_c(ksu_dir: Path):
    p = ksu_dir / "hook" / "setuid_hook.c"
    rej = ksu_dir / "hook" / "setuid_hook.c.rej"
    if not rej.exists() or not p.is_file():
        return
    s = p.read_text(encoding="utf-8", errors="ignore")
    if "handle_zygote_next_setresuid" in s:
        rej.unlink(missing_ok=True)
        print(f"[SUSFS-KSU-PORT] {p} already has SuSFS setuid hook")
        return
    s = s.replace('#include "hook/tp_marker.h"\n', "")
    new_body = """extern u32 susfs_zygote_sid;
extern u32 susfs_zygote_next_sid;
extern void disable_seccomp(void);
extern struct work_struct susfs_extra_works;

static inline void ksu_handle_extra_susfs_work(void)
{
    if (work_pending(&susfs_extra_works))
        return;

    schedule_work(&susfs_extra_works);
}

static int handle_zygote_setresuid(uid_t ruid)
{
    // Check if spawned process is isolated service first, and force to do umount if so
    if (is_isolated_process(ruid)) {
        susfs_set_current_proc_no_su();
        susfs_set_current_proc_umounted();
        goto do_umount;
    }

    // - Since ksu manager app uid is excluded in allow_list_arr, ksu_uid_should_umount(manager_uid)
    //   will always return true, so explicitly check if ruid belongs to ksu manager.
    if (likely(ksu_is_manager_appid_valid()) && unlikely(is_uid_manager(ruid))) {
        disable_seccomp();
        pr_info("install fd for manager: %d\\n", ruid);
        ksu_install_fd();
        return 0;
    }

    if (likely(is_appuid(ruid) && ksu_uid_should_umount(ruid))) {
        susfs_set_current_proc_no_su();
        susfs_set_current_proc_umounted();
        goto do_umount;
    }

    if (ksu_is_allow_uid_for_current(ruid)) {
        disable_seccomp();
        return 0;
    }

    susfs_set_current_proc_no_su();
    return 0;

do_umount:
    {
        ksu_handle_umount(current_uid().val, ruid);
        ksu_handle_extra_susfs_work();
    }

    return 0;
}

static int handle_zygote_next_setresuid(uid_t ruid)
{
    if (is_isolated_process(ruid)) {
        susfs_set_current_proc_no_su();
        susfs_set_current_proc_umounted();
        susfs_set_current_proc_umounted_for_zygote_next();
        goto do_susfs_work;
    }

    if (likely(ksu_is_manager_appid_valid()) && unlikely(is_uid_manager(ruid))) {
        disable_seccomp();
        pr_info("install fd for manager: %d\\n", ruid);
        ksu_install_fd();
        return 0;
    }

    if (likely(is_appuid(ruid) && ksu_uid_should_umount(ruid))) {
        susfs_set_current_proc_no_su();
        susfs_set_current_proc_umounted();
        susfs_set_current_proc_umounted_for_zygote_next();
        goto do_susfs_work;
    }

    if (ksu_is_allow_uid_for_current(ruid)) {
        disable_seccomp();
        return 0;
    }

    susfs_set_current_proc_no_su();
    return 0;

do_susfs_work:
    {
        ksu_handle_extra_susfs_work();
    }

    return 0;
}

int ksu_handle_setresuid(uid_t ruid, uid_t euid, uid_t suid)
{
    uid_t cur_uid = current_uid().val;

    if (cur_uid != 0)
        return 0;

    if (susfs_is_sid_equal(current_cred(), susfs_zygote_sid))
        return handle_zygote_setresuid(ruid);

    if (susfs_is_sid_equal(current_cred(), susfs_zygote_next_sid))
        return handle_zygote_next_setresuid(ruid);

    return 0;
}"""
    new_s, n = re.subn(
        r"int ksu_handle_setresuid\([^)]*\)\s*\{.*?\n\}",
        lambda _m: new_body,
        s,
        count=1,
        flags=re.DOTALL,
    )
    if n:
        p.write_text(new_s, encoding="utf-8")
        rej.unlink(missing_ok=True)
        print(f"[SUSFS-KSU-PORT] Resolved {p}")
    else:
        print(f"[SUSFS-KSU-PORT] WARNING: could not resolve {p}")


def fix_app_profile_c(ksu_dir: Path):
    p = ksu_dir / "policy" / "app_profile.c"
    rej = ksu_dir / "policy" / "app_profile.c.rej"
    if not rej.exists() or not p.is_file():
        return
    s = p.read_text(encoding="utf-8", errors="ignore")
    changed = False
    if "test_thread_flag(TIF_SECCOMP)" not in s and "    disable_seccomp();\n" in s:
        s = s.replace(
            "    disable_seccomp();\n",
            "    if (likely(test_thread_flag(TIF_SECCOMP)))\n        disable_seccomp();\n",
            1,
        )
        changed = True
    s2, n = re.subn(
        r"\n?(?:    rcu_read_lock\(\);\n)?    for_each_thread\s*\(p,\s*t\)\s*\{\n        ksu_(?:set_task_tracepoint_flag|mark_task)\([^;]+\);\n    \}\n(?:    rcu_read_unlock\(\);\n)?",
        "\n",
        s,
        count=1,
    )
    if n:
        s = s2
        changed = True
    if changed:
        p.write_text(s, encoding="utf-8")
        rej.unlink(missing_ok=True)
        print(f"[SUSFS-KSU-PORT] Resolved {p}")
    else:
        print(f"[SUSFS-KSU-PORT] WARNING: could not resolve {p}")


def fix_module_blacklist_c(ksu_dir: Path):
    p = ksu_dir / "feature" / "module_blacklist.c"
    if not p.is_file():
        return
    s = p.read_text(encoding="utf-8", errors="ignore")
    if "KSU_MODULE_BLACKLIST_GUARD" in s and "!defined(CONFIG_KSU_SUSFS)" not in s:
        new = re.sub(
            r"#if\s+defined\(CONFIG_MODULES\)\s*&&\s*\(defined\(CONFIG_ARM64\)\s*\|\|\s*defined\(CONFIG_X86_64\)\s*\|\|\s*defined\(CONFIG_RISCV\)\)",
            "#if defined(CONFIG_MODULES) && !defined(CONFIG_KSU_SUSFS) && (defined(CONFIG_ARM64) || defined(CONFIG_X86_64) || defined(CONFIG_RISCV))",
            s,
        )
        if new != s:
            p.write_text(new, encoding="utf-8")
            print(f"[SUSFS-KSU-PORT] Guarded KSU_MODULE_BLACKLIST_GUARD against CONFIG_KSU_SUSFS in {p}")


def fix_kernel_umount_c(ksu_dir: Path):
    """KernelSU-Next in-tree: the SuSFS hunk dropping the uid/zygote checks in
    ksu_handle_umount() is misdetected as already applied (the extra
    ksu_kernel_umount_enabled guard breaks its context), leaving a .rej.
    SuSFS sus_mount handles the filtering, so drop the checks manually."""
    p = ksu_dir / "feature" / "kernel_umount.c"
    rej = p.with_suffix(".c.rej")
    if not p.is_file() or not rej.is_file():
        return
    s = p.read_text(encoding="utf-8", errors="ignore")
    new = re.sub(
        r"^[ \t]*// There are 6 scenarios:.*?^[ \t]*// umount the target mnt",
        "\t// umount the target mnt",
        s,
        flags=re.MULTILINE | re.DOTALL,
    )
    if new != s and "is_zygote_child" not in new:
        p.write_text(new, encoding="utf-8")
        rej.unlink()
        print(f"[SUSFS-KSU-PORT] Resolved {p} (dropped uid/zygote umount checks for SuSFS)")
    else:
        print(f"[SUSFS-KSU-PORT] WARNING: could not resolve {p}")


def fix_dispatch_c(ksu_dir: Path):
    """KernelSU-Next in-tree: fix_init_c() removes the ksu_bundled /
    ksu_late_loaded globals, so do_get_info() must drop the matching
    flag reporting too; its SuSFS hunk rejects on the extra
    ksuver_override block shifting the context."""
    p = ksu_dir / "supercall" / "dispatch.c"
    rej = p.with_suffix(".c.rej")
    if not p.is_file() or not rej.is_file():
        return
    s = p.read_text(encoding="utf-8", errors="ignore")
    new = re.sub(
        r"^[ \t]*if\s*\(\s*ksu_bundled\s*\)\s*\{\s*\n[ \t]*cmd\.flags\s*\|=\s*KSU_GET_INFO_FLAG_BUNDLED;\s*\n[ \t]*\}\s*\n",
        "",
        s,
        flags=re.MULTILINE,
    )
    new = re.sub(
        r"^[ \t]*if\s*\(\s*ksu_late_loaded\s*\)\s*\{\s*\n[ \t]*cmd\.flags\s*\|=\s*KSU_GET_INFO_FLAG_LATE_LOAD;\s*\n[ \t]*\}\s*\n",
        "",
        new,
        flags=re.MULTILINE,
    )
    new = new.replace(
        "if (ksu_preinit_enabled_param() && !ksu_late_loaded) {",
        "if (ksu_preinit_enabled_param()) {",
    )
    if "ksu_bundled" not in new and "ksu_late_loaded" not in new:
        p.write_text(new, encoding="utf-8")
        rej.unlink()
        print(f"[SUSFS-KSU-PORT] Resolved {p} (dropped bundled/late-load get_info flags)")
    else:
        print(f"[SUSFS-KSU-PORT] WARNING: could not resolve {p}")


def fix_sepolicy_c(ksu_dir: Path):
    """SuSFS patch inserts susfs_add_sus_type(type_name, type->value)
    into sepolicy.c where those variables are out of scope on the
    rewritten selinux_hide tree (runs #60/#61). Drop the call."""
    p = ksu_dir / "selinux" / "sepolicy.c"
    if not p.is_file():
        return
    s = p.read_text(encoding="utf-8", errors="ignore")
    new = re.sub(r"^[ \t]*susfs_add_sus_type\(type_name, type->value\);\s*\n", "", s, flags=re.M)
    if new != s:
        p.write_text(new, encoding="utf-8")
        print("[AUTO-FIX] Removed misplaced susfs_add_sus_type() from sepolicy.c")


def fix_selinux_rules_c(ksu_dir: Path):
    """In-tree KernelSU: the SuSFS patch drops the latest_granting /
    original-types bookkeeping from apply_kernelsu_rules() and
    handle_sepolicy() (the rewritten selinux_hide no longer uses it),
    but the hunk rejects when the ksu_set_original_types() argument
    differs (backup_sepolicy ternary vs &old_pol->policydb). Remove
    both blocks and normalize reset_avc_cache() to the patch's
    no-argument form."""
    p = ksu_dir / "selinux" / "rules.c"
    rej = p.with_suffix(".c.rej")
    if not p.is_file() or not rej.is_file():
        return
    s = p.read_text(encoding="utf-8", errors="ignore")
    new = re.sub(
        r"^[ \t]*pol->latest_granting\s*=\s*old_pol->latest_granting\s*\+\s*1;\s*\n"
        r"[ \t]*if\s*\(\s*!ksu_(?:set|advance)_original_types\([^)]*\)\)\s*\n"
        r"[ \t]*pr_warn\([^)]*\);\s*\n"
        r"(?:[ \t]*\n)?",
        "",
        s,
        flags=re.MULTILINE,
    )
    if "static void reset_avc_cache(u32 seqno)" in new:
        new = new.replace(
            "static void reset_avc_cache(u32 seqno)",
            "static void reset_avc_cache(void)",
        )
        # Body of reset_avc_cache(): seqno is gone, pass 0 like the patch.
        new = re.sub(
            r"\b(avc_ss_reset|selnl_notify_policyload|selinux_status_update_policyload)\(([^)]*?)\bseqno\b",
            r"\g<1>(\g<2>0",
            new,
        )
    new = re.sub(r"\breset_avc_cache\(pol->latest_granting\);", "reset_avc_cache();", new)
    if "ksu_set_original_types" not in new and "ksu_advance_original_types" not in new:
        p.write_text(new, encoding="utf-8")
        rej.unlink()
        print(f"[SUSFS-KSU-PORT] Resolved {p} (dropped latest_granting bookkeeping)")
    else:
        print(f"[SUSFS-KSU-PORT] WARNING: could not resolve {p}")


def fix_abi_compat(ksu_dir: Path, kernel_dir: Path):
    susfs_c = kernel_dir / "fs" / "susfs.c"
    if not susfs_c.is_file():
        return
    susfs_src = susfs_c.read_text(encoding="utf-8", errors="ignore")

    has_fuse_dirent = bool(re.search(r"\bbool\s+susfs_is_fuse_dirent_sus_path\s*\(", susfs_src))
    m_inode_sig = re.search(r"\bbool\s+susfs_is_inode_sus_path\s*\(([^)]*)\)", susfs_src)
    inode_takes_idmap = bool(m_inode_sig and "mnt_idmap" in m_inode_sig.group(1))
    print(f"[SUSFS-ABI] fs/susfs.c: has_fuse_dirent={has_fuse_dirent}, susfs_is_inode_sus_path_takes_idmap={inode_takes_idmap}")

    path_hide = ksu_dir / "feature" / "path_hide.c"
    if path_hide.is_file():
        orig = path_hide.read_text(encoding="utf-8", errors="ignore")
        new = orig

        if not has_fuse_dirent and "susfs_is_fuse_dirent_sus_path" in new:
            new = re.sub(
                r"^[ \t]*extern\s+bool\s+susfs_is_fuse_dirent_sus_path\s*\([^;]*\);\r?\n",
                "",
                new,
                flags=re.MULTILINE,
            )
            new = re.sub(
                r"\breturn\s+susfs_is_fuse_dirent_sus_path\s*\([^;]*\);",
                "return false;",
                new,
            )
            print(f"[SUSFS-ABI-FIX] Removed missing susfs_is_fuse_dirent_sus_path reference in {path_hide}")

        if m_inode_sig and not inode_takes_idmap and "susfs_is_inode_sus_path" in new:
            new = re.sub(
                r"extern\s+bool\s+susfs_is_inode_sus_path\s*\(\s*struct\s+mnt_idmap\s*\*\s*\w+\s*,\s*struct\s+inode\s*\*\s*\w+\s*\)\s*;",
                "extern bool susfs_is_inode_sus_path(struct inode *inode);",
                new,
            )
            new = re.sub(
                r"\bsusfs_is_inode_sus_path\s*\(\s*file_mnt_idmap\s*\([^)]*\)\s*,\s*([^)]+)\)",
                r"susfs_is_inode_sus_path(\1)",
                new,
            )
            print(f"[SUSFS-ABI-FIX] Aligned susfs_is_inode_sus_path to 1-arg signature in {path_hide}")

        if new != orig:
            path_hide.write_text(new, encoding="utf-8")

        if not has_fuse_dirent and "susfs_is_fuse_dirent_sus_path" in new:
            raise SystemExit(f"ERROR: susfs_is_fuse_dirent_sus_path still referenced in {path_hide}")
        if m_inode_sig and not inode_takes_idmap and re.search(r"susfs_is_inode_sus_path\s*\([^,)]*,", new):
            raise SystemExit(f"ERROR: 2-arg susfs_is_inode_sus_path call still present in {path_hide}")


def fix_patch_memory_kbuild(ksu_dir: Path):
    # 10_enable_susfs_for_ksu.patch drops hook/<arch>/patch_memory.o from
    # Kbuild (upstream KSU no longer needs it after the patch), but some
    # forks (e.g. SukiSU-Ultra) still call ksu_patch_text() from built
    # files such as feature/mount_hide.c / feature/selinux_hide.c, which
    # then fails at vmlinux link with an undefined symbol. Restore the
    # arch patch_memory.o lines when a built source still references it.
    kbuild = ksu_dir / "Kbuild"
    if not kbuild.is_file():
        return
    kb = kbuild.read_text(encoding="utf-8", errors="ignore")
    if "patch_memory.o" in kb:
        return
    built = set(re.findall(r"kernelsu-objs\s*\+?=\s*(\S+\.o)", kb))
    users = []
    for obj in sorted(built):
        src = ksu_dir / (obj[:-2] + ".c")
        if src.is_file() and "ksu_patch_text(" in src.read_text(encoding="utf-8", errors="ignore"):
            users.append(obj)
    if not users:
        return
    block = (
        "ifeq ($(CONFIG_ARM64),y)\n"
        "kernelsu-objs += hook/arm64/patch_memory.o\n"
        "else ifeq ($(CONFIG_X86_64),y)\n"
        "kernelsu-objs += hook/x86_64/patch_memory.o\n"
        "else ifeq ($(CONFIG_RISCV),y)\n"
        "kernelsu-objs += hook/riscv64/patch_memory.o\n"
        "endif\n"
    )
    anchor = "kernelsu-objs += hook/setuid_hook.o\n"
    if anchor in kb:
        kb = kb.replace(anchor, anchor + block, 1)
    else:
        kb = kb.rstrip("\n") + "\n" + block
    kbuild.write_text(kb, encoding="utf-8")
    print(f"[SUSFS-KSU-PORT] Restored hook/<arch>/patch_memory.o in Kbuild (ksu_patch_text used by {', '.join(users)}).")


def has_native_susfs(ksu_dir: Path) -> bool:
    kconfig = ksu_dir / "Kconfig"
    if kconfig.is_file() and re.search(r"^config\s+KSU_SUSFS\b", kconfig.read_text(encoding="utf-8", errors="ignore"), re.MULTILINE):
        return True
    return False


def main():
    if len(sys.argv) < 3:
        raise SystemExit(f"Usage: {sys.argv[0]} <ksu_kernel_dir> <kernel_src_dir> [ksu_susfs_patch_path]")

    ksu_dir = Path(sys.argv[1]).resolve()
    kernel_dir = Path(sys.argv[2]).resolve()
    patch_path = Path(sys.argv[3]).resolve() if len(sys.argv) >= 4 and sys.argv[3] else None

    if not ksu_dir.is_dir():
        raise SystemExit(f"ERROR: KSU kernel dir not found: {ksu_dir}")

    if has_native_susfs(ksu_dir):
        print(f"[SUSFS-KSU-PORT] {ksu_dir} already defines config KSU_SUSFS; skipping 10_enable_susfs_for_ksu.patch.")
    else:
        if not patch_path or not patch_path.is_file():
            raise SystemExit(f"ERROR: KSU tree lacks config KSU_SUSFS and patch file not provided/found: {patch_path}")

        patch_raw = patch_path.read_bytes()
        uses_kernel_prefix = bool(re.search(rb"^--- a/kernel/", patch_raw, re.MULTILINE))
        if uses_kernel_prefix and ksu_dir.name != "kernel":
            patch_cwd = ksu_dir
            strip_arg = "-p2"
        elif uses_kernel_prefix:
            patch_cwd = ksu_dir.parent
            strip_arg = "-p1"
        else:
            patch_cwd = ksu_dir
            strip_arg = "-p1"
        print(f"[SUSFS-KSU-PORT] Applying {patch_path.name} ({strip_arg}) in {patch_cwd} ...")
        with patch_path.open("rb") as pf:
            proc = subprocess.run(
                ["patch", strip_arg, "--fuzz=3", "--forward"],
                cwd=str(patch_cwd),
                stdin=pf,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
            )
        print(proc.stdout)

        # Auto-resolve all known rejects for KSU v3 forks (NoroiSU, KOWX712, MidoriSU, etc.)
        fix_init_c(ksu_dir)
        fix_selinux_hide_c(ksu_dir)
        fix_sucompat_c(ksu_dir)
        fix_pkg_observer_c(ksu_dir)
        fix_ksud_integration_c(ksu_dir)
        fix_supercall_c(ksu_dir)
        fix_setuid_hook_c(ksu_dir)
        fix_app_profile_c(ksu_dir)
        fix_module_blacklist_c(ksu_dir)
        fix_kernel_umount_c(ksu_dir)
        fix_dispatch_c(ksu_dir)
        fix_selinux_rules_c(ksu_dir)
        fix_sepolicy_c(ksu_dir)
        fix_patch_memory_kbuild(ksu_dir)

        rejs = sorted(ksu_dir.rglob("*.rej"))
        if rejs:
            print("[SUSFS-KSU-PORT] ERROR: Unresolved .rej files remain:")
            for r in rejs:
                print(f"  - {r}")
                print(r.read_text(encoding="utf-8", errors="ignore"))
            raise SystemExit(1)

        if not has_native_susfs(ksu_dir):
            raise SystemExit(f"ERROR: config KSU_SUSFS still missing in {ksu_dir / 'Kconfig'} after patching!")

        print(f"[SUSFS-KSU-PORT] Successfully ported SuSFS v2.4.0 driver hooks into {ksu_dir} with 0 rejects!")

    # Always run KSU <-> fs/susfs.c ABI reconciliation (e.g. FinaSU path_hide.c)
    fix_abi_compat(ksu_dir, kernel_dir)


if __name__ == "__main__":
    main()
