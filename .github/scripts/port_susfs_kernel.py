#!/usr/bin/env python3
import os
import re
from pathlib import Path

def get_func_span(text, sig_regex):
    m = re.search(sig_regex, text, re.MULTILINE)
    if not m:
        return None
    start = m.start()
    end_m = re.search(r'^\}', text[m.end():], re.MULTILINE)
    if not end_m:
        return None
    return start, m.end() + end_m.end()

# 1. scripts/kallsyms.c
if os.path.exists("scripts/kallsyms.c.rej"):
    p = Path("scripts/kallsyms.c")
    s = p.read_text()
    ok1 = "ksu_susfs_symbol_hide;" in s
    if not ok1:
        s2, n = re.subn(
            r'(static void usage\(void\))',
            r'static int ksu_susfs_symbol_hide;\n\n\1',
            s, count=1
        )
        if n:
            s, ok1 = s2, True
    ok2 = "--ksu-susfs-symbol-hide" in s
    if not ok2:
        s2, n = re.subn(
            r'(Usage: kallsyms[^\n]*?) in\.map > out\.S\\n"',
            r'\1 [--ksu-susfs-symbol-hide] in.map > out.S\\n"',
            s, count=1
        )
        if n:
            s, ok2 = s2, True
    if ok1 and ok2:
        p.write_text(s)
        os.remove("scripts/kallsyms.c.rej")
        print("[AUTO-FIX] Resolved scripts/kallsyms.c")
    else:
        print("[AUTO-FIX FAIL] scripts/kallsyms.c:", ok1, ok2)

# 1b. Fix misplaced fuzz-3 hunks in scripts/kallsyms.c & scripts/link-vmlinux.sh (6.18.39)
ks_p = Path("scripts/kallsyms.c")
if ks_p.exists():
    ks = ks_p.read_text()
    ks_changed = False
    ks_fixed = ks.replace("out\\.S", "out.S")
    if ks_fixed != ks:
        ks = ks_fixed
        ks_changed = True
    opt_line = '\t\t\t{"ksu-susfs-symbol-hide",  no_argument, &ksu_susfs_symbol_hide,     1},\n'
    m_main = get_func_span(ks, r'^int main\(')
    if m_main:
        tail = ks[m_main[1]:]
        tail_clean, n_rm = re.subn(
            r'\n?[ \t]*\{"ksu-susfs-symbol-hide"[^\n]*\},\n?',
            '\n', tail
        )
        if n_rm:
            ks = ks[:m_main[1]] + tail_clean
            ks_changed = True
            print("[AUTO-FIX] Removed misplaced ksu-susfs-symbol-hide outside main() in scripts/kallsyms.c")
        m_main = get_func_span(ks, r'^int main\(')
        fn_main = ks[m_main[0]:m_main[1]]
        if '"ksu-susfs-symbol-hide"' not in fn_main:
            fn_main_new, n_ins = re.subn(
                r'^(\t+\{\},\n)',
                opt_line + r'\1',
                fn_main, count=1, flags=re.MULTILINE
            )
            if n_ins:
                ks = ks[:m_main[0]] + fn_main_new + ks[m_main[1]:]
                ks_changed = True
                print("[AUTO-FIX] Placed ksu-susfs-symbol-hide inside long_options[] in scripts/kallsyms.c")
    if ks_changed:
        ks_p.write_text(ks)

lv_p = Path("scripts/link-vmlinux.sh")
if lv_p.exists():
    lv = lv_p.read_text()
    lv_changed = False
    lv_block = (
        "\tif is_enabled CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS; then\n"
        "\t\tkallsymopt=\"${kallsymopt} --ksu-susfs-symbol-hide\"\n"
        "\tfi\n"
    )
    m_kal = get_func_span(lv, r'^kallsyms\(\)')
    if m_kal:
        inside = lv[m_kal[0]:m_kal[1]]
        if "CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS" not in inside:
            lv_clean, n_rm = re.subn(
                r'\n?[ \t]*if is_enabled CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS; then\n.*?\n[ \t]*fi\n',
                '\n', lv, flags=re.DOTALL
            )
            if n_rm:
                lv = lv_clean
                lv_changed = True
                print("[AUTO-FIX] Removed misplaced CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS from scripts/link-vmlinux.sh")
            m_kal = get_func_span(lv, r'^kallsyms\(\)')
            if m_kal:
                inside = lv[m_kal[0]:m_kal[1]]
                inside_new, n_ins = re.subn(
                    r'(\tif is_enabled CONFIG_KALLSYMS_ALL; then\n.*?\tfi\n)',
                    r'\1\n' + lv_block,
                    inside, count=1, flags=re.DOTALL
                )
                if n_ins:
                    lv = lv[:m_kal[0]] + inside_new + lv[m_kal[1]:]
                    lv_changed = True
                    print("[AUTO-FIX] Placed CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS inside kallsyms() in scripts/link-vmlinux.sh")
    if lv_changed:
        lv_p.write_text(lv)

# 2. fs/stat.c
if os.path.exists("fs/stat.c.rej"):
    p = Path("fs/stat.c")
    s = p.read_text()
    if '#include "mount.h"' not in s:
        s = s.replace('#include "internal.h"\n', '#include "internal.h"\n#include "mount.h"\n', 1)

    header_block = (
        '#ifdef CONFIG_KSU_SUSFS\n'
        '#include <linux/susfs_def.h>\n'
        'extern struct static_key_true ksu_is_init_rc_hook_enabled;\n'
        'extern void ksu_handle_vfs_fstat(int fd, loff_t *kstat_size_ptr);\n'
        'extern struct static_key_true ksu_su_compat_enabled;\n'
        'extern bool __ksu_is_allow_uid_for_current(uid_t uid);\n'
        'extern int ksu_handle_stat(int *dfd, struct filename **filename, int *flags);\n'
        '#endif\n'
        '#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n'
        'extern bool susfs_is_inode_sus_kstat(struct inode *inode, bool *out_is_fuse);\n'
        'extern void susfs_sus_kstat_spoof_generic_fillattr(struct inode *inode, struct kstat *stat, u32 result_mask);\n'
        'extern u64 susfs_get_non_sus_mnt_id_unique_from_mnt(struct mount *orig_mnt);\n'
        '#endif\n'
    )
    ok1 = "susfs_sus_kstat_spoof_generic_fillattr" in s
    if not ok1:
        if '#include "mount.h"\n' in s:
            s = s.replace('#include "mount.h"\n', '#include "mount.h"\n\n' + header_block, 1)
            ok1 = True

    ok2 = False
    span = get_func_span(s, r'^int vfs_getattr_nosec\(')
    if span:
        fn = s[span[0]:span[1]]
        if "STATX_SUS_KSTAT" in fn:
            ok2 = True
        else:
            m_idmap = re.search(r'^(\t+idmap = mnt_idmap\(path->mnt\);\n)', fn, re.MULTILINE)
            m_getattr = re.search(
                r'^(\t+)if \(inode->i_op->getattr\)\n(\t+)return (inode->i_op->getattr\([^;]+\));',
                fn, re.MULTILINE
            )
            m_fill = re.search(r'^(\t+)(generic_fillattr\([^;]+\);)', fn, re.MULTILINE)
            pre_block = (
                "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
                "\tif (susfs_is_current_app_uid()) {\n"
                "\t\tbool is_fuse = false;\n"
                "\t\tif (susfs_is_inode_sus_kstat(d_backing_inode(path->dentry), &is_fuse)) {\n"
                "\t\t\tif (!is_fuse) {\n"
                "\t\t\t\tstat->mnt_id = real_mount(path->mnt)->mnt_id;\n"
                "\t\t\t\tstat->result_mask |= STATX_SUS_KSTAT;\n"
                "\t\t\t}\n"
                "\t\t\tstat->mnt_id = real_mount(path->mnt)->mnt_id;\n"
                "\t\t\tstat->result_mask |= STATX_SUS_KSTAT_FUSE;\n"
                "\t\t}\n"
                "\t}\n"
                "#endif\n"
            )
            m_getattr_618 = re.search(
                r'^(\t+)if \(inode->i_op->getattr\) \{\n.*?^\1\} else \{\n.*?^\1\}\n',
                fn, re.MULTILINE | re.DOTALL
            )
            if m_idmap and m_getattr and m_fill:
                ind = m_getattr.group(1)
                gcall = m_getattr.group(3)
                fcall = m_fill.group(2)
                rep_getattr = (
                    f"{ind}if (inode->i_op->getattr)\n"
                    "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
                    f"{ind}{{\n"
                    f"{ind}\tint err = {gcall};\n"
                    f"{ind}\tif (!err) {{\n"
                    f"{ind}\t\tif (stat->result_mask & STATX_SUS_KSTAT) {{\n"
                    f"{ind}\t\t\tsusfs_sus_kstat_spoof_generic_fillattr(inode, stat, STATX_SUS_KSTAT);\n"
                    f"{ind}\t\t\treturn err;\n"
                    f"{ind}\t\t}}\n"
                    f"{ind}\t\tif (stat->result_mask & STATX_SUS_KSTAT_FUSE) {{\n"
                    f"{ind}\t\t\tsusfs_sus_kstat_spoof_generic_fillattr(inode, stat, STATX_SUS_KSTAT_FUSE);\n"
                    f"{ind}\t\t\treturn err;\n"
                    f"{ind}\t\t}}\n"
                    f"{ind}\t}}\n"
                    f"{ind}\treturn err;\n"
                    f"{ind}}}\n"
                    f"{ind}if (stat->result_mask & STATX_SUS_KSTAT) {{\n"
                    f"{ind}\t{fcall}\n"
                    f"{ind}\tsusfs_sus_kstat_spoof_generic_fillattr(inode, stat, STATX_SUS_KSTAT);\n"
                    f"{ind}\treturn 0;\n"
                    f"{ind}}}\n"
                    f"{ind}if (stat->result_mask & STATX_SUS_KSTAT_FUSE) {{\n"
                    f"{ind}\t{fcall}\n"
                    f"{ind}\tsusfs_sus_kstat_spoof_generic_fillattr(inode, stat, STATX_SUS_KSTAT_FUSE);\n"
                    f"{ind}\treturn 0;\n"
                    f"{ind}}}\n"
                    "#else\n"
                    f"{m_getattr.group(2)}return {gcall};\n"
                    "#endif"
                )
                fn = fn[:m_getattr.start()] + rep_getattr + fn[m_getattr.end():]
                fn = fn.replace(m_idmap.group(1), m_idmap.group(1) + pre_block, 1)
                s = s[:span[0]] + fn + s[span[1]:]
                ok2 = True
            elif m_idmap and m_getattr_618:
                ind = m_getattr_618.group(1)
                post_spoof = (
                    "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
                    f"{ind}if (stat->result_mask & STATX_SUS_KSTAT)\n"
                    f"{ind}\tsusfs_sus_kstat_spoof_generic_fillattr(inode, stat, STATX_SUS_KSTAT);\n"
                    f"{ind}else if (stat->result_mask & STATX_SUS_KSTAT_FUSE)\n"
                    f"{ind}\tsusfs_sus_kstat_spoof_generic_fillattr(inode, stat, STATX_SUS_KSTAT_FUSE);\n"
                    "#endif\n"
                )
                fn = fn[:m_getattr_618.end()] + post_spoof + fn[m_getattr_618.end():]
                fn = fn.replace(m_idmap.group(1), m_idmap.group(1) + pre_block, 1)
                s = s[:span[0]] + fn + s[span[1]:]
                ok2 = True
            else:
                print("[DUMP fs/stat.c vfs_getattr_nosec]\n" + fn)
    if ok1 and ok2:
        p.write_text(s)
        os.remove("fs/stat.c.rej")
        print("[AUTO-FIX] Resolved fs/stat.c")
    else:
        print("[AUTO-FIX FAIL] fs/stat.c:", ok1, ok2)

# 2b. Fix misplaced ksu_handle_vfs_fstat(fd, ...) fuzz hunk in fs/stat.c (6.18.39)
stat_p = Path("fs/stat.c")
if stat_p.exists():
    ss = stat_p.read_text()
    stat_changed = False
    span_gn = get_func_span(ss, r'^int vfs_getattr_nosec\(')
    if span_gn:
        fn_gn = ss[span_gn[0]:span_gn[1]]
        fn_gn_clean, n_rm = re.subn(
            r'#ifdef CONFIG_KSU_SUSFS\n\tif \(static_branch_unlikely\(&ksu_is_init_rc_hook_enabled\)\)\n\t\tksu_handle_vfs_fstat\(fd, &stat->size\);\n#endif[^\n]*\n',
            '', fn_gn
        )
        if n_rm:
            ss = ss[:span_gn[0]] + fn_gn_clean + ss[span_gn[1]:]
            stat_changed = True
            print("[AUTO-FIX] Removed misplaced ksu_handle_vfs_fstat from vfs_getattr_nosec")
    span_vf = get_func_span(ss, r'^int vfs_fstat\(')
    if span_vf:
        fn_vf = ss[span_vf[0]:span_vf[1]]
        if "ksu_handle_vfs_fstat" not in fn_vf:
            fn_vf_new, n_ins = re.subn(
                r'^(\t)return (vfs_getattr\([^;]+\));\n',
                r'\1error = \2;\n'
                r'#ifdef CONFIG_KSU_SUSFS\n'
                r'\1if (!error && static_branch_unlikely(&ksu_is_init_rc_hook_enabled))\n'
                r'\1\tksu_handle_vfs_fstat(fd, &stat->size);\n'
                r'#endif // #ifdef CONFIG_KSU_SUSFS\n'
                r'\1return error;\n',
                fn_vf, count=1, flags=re.MULTILINE
            )
            if n_ins and re.search(r'^\tint error;', fn_vf_new, re.MULTILINE) is None:
                fn_vf_new = fn_vf_new.replace("{\n", "{\n\tint error;\n", 1)
            if n_ins:
                ss = ss[:span_vf[0]] + fn_vf_new + ss[span_vf[1]:]
                stat_changed = True
                print("[AUTO-FIX] Added ksu_handle_vfs_fstat into vfs_fstat")
    if stat_changed:
        stat_p.write_text(ss)

# 3. fs/namespace.c
if os.path.exists("fs/namespace.c.rej"):
    p = Path("fs/namespace.c")
    s = p.read_text()

    ok4 = False
    span4 = get_func_span(s, r'^static int mnt_alloc_group_id\(')
    if span4:
        fn = s[span4[0]:span4[1]]
        if "DEFAULT_KSU_MNT_GROUP_ID" in fn:
            ok4 = True
        else:
            m = re.search(
                r'^(\t+)(int\s+)?(\w+)\s*=\s*ida_alloc_min\(([^,]+),\s*1,\s*([^)]+)\);',
                fn, re.MULTILINE
            )
            if m:
                ind, decl, var, ida, gfp = m.groups()
                decl_line = f"{ind}int {var};\n" if decl else ""
                rep = (
                    "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
                    f"{decl_line}"
                    f"{ind}if (susfs_is_current_ksu_domain()) {{\n"
                    f"{ind}\t{var} = ida_alloc_min({ida}, DEFAULT_KSU_MNT_GROUP_ID, {gfp});\n"
                    f"{ind}\tgoto bypass_orig_flow;\n"
                    f"{ind}}}\n"
                    f"{ind}{var} = ida_alloc_min({ida}, 1, {gfp});\n"
                    "bypass_orig_flow:\n"
                    "#else\n"
                    f"{m.group(0)}\n"
                    "#endif"
                )
                fn = fn[:m.start()] + rep + fn[m.end():]
                s = s[:span4[0]] + fn + s[span4[1]:]
                ok4 = True
            else:
                print("[DUMP fs/namespace.c mnt_alloc_group_id]\n" + fn)

    ok7 = False
    span7 = get_func_span(s, r'^struct vfsmount \*vfs_create_mount\(')
    if span7:
        fn = s[span7[0]:span7[1]]
        if "susfs_alloc_non_unshare_ksu_vfsmnt" in fn:
            ok7 = True
        else:
            m = re.search(r'^(\t+)mnt\s*=\s*alloc_vfsmnt\(([^;]+)\);', fn, re.MULTILINE)
            if m:
                ind, args = m.groups()
                rep = (
                    "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
                    f"{ind}if (static_branch_unlikely(&susfs_is_sdcard_android_data_not_decrypted)) {{\n"
                    f"{ind}\tif (susfs_is_current_ksu_domain()) {{\n"
                    f"{ind}\t\tmnt = susfs_alloc_non_unshare_ksu_vfsmnt({args});\n"
                    f"{ind}\t\tgoto bypass_orig_flow;\n"
                    f"{ind}\t}}\n"
                    f"{ind}}}\n"
                    "#endif\n"
                    f"{m.group(0)}\n"
                    "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
                    "bypass_orig_flow:\n"
                    "#endif"
                )
                fn = fn[:m.start()] + rep + fn[m.end():]
                s = s[:span7[0]] + fn + s[span7[1]:]
                ok7 = True
            else:
                print("[DUMP fs/namespace.c vfs_create_mount]\n" + fn)

    if ok4 and ok7:
        p.write_text(s)
        os.remove("fs/namespace.c.rej")
        print("[AUTO-FIX] Resolved fs/namespace.c")
    else:
        print("[AUTO-FIX FAIL] fs/namespace.c:", ok4, ok7)

# 4. mm/memory.c
if os.path.exists("mm/memory.c.rej"):
    p = Path("mm/memory.c")
    s = p.read_text()
    okm = False
    spanm = get_func_span(s, r'^static int __access_remote_vm\(')
    if spanm:
        fn = s[spanm[0]:spanm[1]]
        if "SUSFS_IS_INODE_SUS_MAP" in fn:
            okm = True
        else:
            m = re.search(
                r'^(\t+)(struct\s+page\s*\*\s*)?(\w+)\s*=\s*((?:ptshare_)?get_user_page_vma_remote\([^;]+\));',
                fn, re.MULTILINE
            )
            if m:
                ind, decl, var, gcall = m.groups()
                decl_line = f"{ind}struct page *{var} = NULL;\n" if decl else ""
                rep = (
                    "#ifdef CONFIG_KSU_SUSFS_SUS_MAP\n"
                    f"{decl_line}"
                    f"{ind}if (vma && vma->vm_file && SUSFS_IS_INODE_SUS_MAP(file_inode(vma->vm_file)))\n"
                    f"{ind}\tbreak;\n"
                    f"{ind}{var} = {gcall};\n"
                    "#else\n"
                    f"{m.group(0)}\n"
                    "#endif"
                )
                fn = fn[:m.start()] + rep + fn[m.end():]
                s = s[:spanm[0]] + fn + s[spanm[1]:]
                okm = True
            else:
                print("[DUMP mm/memory.c __access_remote_vm]\n" + fn)
    if okm:
        p.write_text(s)
        os.remove("mm/memory.c.rej")
        print("[AUTO-FIX] Resolved mm/memory.c")
    else:
        print("[AUTO-FIX FAIL] mm/memory.c")
# 5. fs/proc/task_mmu.c & security/selinux/hooks.c (Linux 6.18 API compat)
tm_p = Path("fs/proc/task_mmu.c")
if tm_p.exists():
    tm = tm_p.read_text()
    tm_new, n_tm = re.subn(
        r'\t+if \(flags & __VM_NO_COMPAT\) \{\n\t+srcu_read_unlock\(&susfs_srcu_open_redirect, srcu_idx\);\n\t+return;\n\t+\}\n\t+__fold_filemap_fixup_entry\([^;]+;\n',
        '',
        tm,
    )
    if n_tm:
        tm_p.write_text(tm_new)
        print("[AUTO-FIX] Removed 6.12-only __VM_NO_COMPAT / __fold_filemap_fixup_entry from fs/proc/task_mmu.c")

hk_p = Path("security/selinux/hooks.c")
if hk_p.exists():
    hk = hk_p.read_text()
    span_hk = get_func_span(hk, r'^static int susfs_selinux_lsm_setattr\(')
    if span_hk:
        fn_hk = hk[span_hk[0]:span_hk[1]]
        if "selinux_cred(new)" in fn_hk and "struct task_security_struct *tsec;" in fn_hk:
            fn_hk = fn_hk.replace(
                "struct task_security_struct *tsec;",
                "struct cred_security_struct *tsec;",
                1,
            )
            hk = hk[:span_hk[0]] + fn_hk + hk[span_hk[1]:]
            hk_p.write_text(hk)
            print("[AUTO-FIX] Switched susfs_selinux_lsm_setattr tsec to struct cred_security_struct")
# 6. fs/open.c: move misplaced ksu_handle_faccessat externs out of access_override_creds()
op_p = Path("fs/open.c")
if op_p.exists():
    op = op_p.read_text()
    ext_re = (
        r'#ifdef CONFIG_KSU_SUSFS\n'
        r'extern struct static_key_true ksu_su_compat_enabled;\n'
        r'extern bool __ksu_is_allow_uid_for_current\(uid_t uid\);\n'
        r'extern int ksu_handle_faccessat\([^;]+;\n'
        r'#endif\n\n?'
    )
    m_ov = get_func_span(op, r'^static const struct cred \*access_override_creds\(')
    if m_ov:
        fn_ov = op[m_ov[0]:m_ov[1]]
        m_ext = re.search(ext_re, fn_ov)
        if m_ext:
            ext_blk = m_ext.group(0).rstrip("\n") + "\n\n"
            fn_ov_clean = fn_ov[:m_ext.start()] + fn_ov[m_ext.end():]
            op = op[:m_ov[0]] + fn_ov_clean + "\n\n" + ext_blk + op[m_ov[1]:].lstrip("\n")
            op_p.write_text(op)
            print("[AUTO-FIX] Moved ksu_handle_faccessat externs out of access_override_creds() in fs/open.c")

# 7. fs/namespace.c (Linux 6.18 API compat + misplaced fuzz-3 hunks)
ns_p = Path("fs/namespace.c")
if ns_p.exists():
    ns = ns_p.read_text()
    ns_changed = False

    # 7a. Ensure #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT return; inside mnt_add_count() is AFTER '{'
    ns2, n_mac = re.subn(
        r'(static inline void mnt_add_count\(struct mount \*mnt, int n\)\n)'
        r'(#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n'
        r'\tif \(unlikely\(mnt->mnt\.mnt_flags & VFSMOUNT_MNT_FLAGS_KSU_UNSHARED_MNT\)\)\n'
        r'\t\treturn;\n'
        r'#endif[^\n]*\n)'
        r'(\{\n)',
        r'\1\3\2',
        ns,
        count=1,
    )
    if n_mac:
        ns = ns2
        ns_changed = True
        print("[AUTO-FIX] Moved VFSMOUNT_MNT_FLAGS_KSU_UNSHARED_MNT check inside mnt_add_count()")

    # 7a2. Same snippet landed before the signature entirely (munch branch)
    ns2, n_mac2 = re.subn(
        r'(#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n'
        r'\tif \(unlikely\(mnt->mnt\.mnt_flags & VFSMOUNT_MNT_FLAGS_KSU_UNSHARED_MNT\)\)\n'
        r'\t\treturn;\n'
        r'#endif[^\n]*\n)'
        r'(static inline void mnt_add_count\(struct mount \*mnt, int n\)\n\{\n)',
        r'\2\1',
        ns,
        count=1,
    )
    if n_mac2:
        ns = ns2
        ns_changed = True
        print("[AUTO-FIX] Moved VFSMOUNT_MNT_FLAGS_KSU_UNSHARED_MNT check inside mnt_add_count()")

    # 7b. Replace 6.12 susfs_alloc_unshare_ksu_vfsmnt / susfs_alloc_non_unshare_ksu_vfsmnt with 6.18 mnt_id_xa/hlist versions
    new_alloc_block = """#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
static struct mount *susfs_alloc_unshare_ksu_vfsmnt(const char *name, int old_mnt_id)
{
\tstruct mount *mnt = kmem_cache_zalloc(mnt_cache, GFP_KERNEL);

\tif (mnt) {
\t\tmnt->mnt_id = old_mnt_id;
\t\tmnt->mnt_id_unique = READ_ONCE(mnt_id_ctr) + atomic64_inc_return(&sus_mnt_id_ctr);

\t\tif (name)
\t\t\tmnt->mnt_devname = kstrdup_const(name, GFP_KERNEL_ACCOUNT);
\t\telse
\t\t\tmnt->mnt_devname = "none";
\t\tif (!mnt->mnt_devname)
\t\t\tgoto out_free_cache;

#ifdef CONFIG_SMP
\t\tmnt->mnt_pcp = alloc_percpu(struct mnt_pcp);
\t\tif (!mnt->mnt_pcp)
\t\t\tgoto out_free_devname;

\t\tthis_cpu_add(mnt->mnt_pcp->mnt_count, 1);
#else
\t\tmnt->mnt_count = 1;
\t\tmnt->mnt_writers = 0;
#endif

\t\tINIT_HLIST_NODE(&mnt->mnt_hash);
\t\tINIT_LIST_HEAD(&mnt->mnt_child);
\t\tINIT_LIST_HEAD(&mnt->mnt_mounts);
\t\tINIT_LIST_HEAD(&mnt->mnt_list);
\t\tINIT_LIST_HEAD(&mnt->mnt_expire);
\t\tINIT_LIST_HEAD(&mnt->mnt_share);
\t\tINIT_HLIST_HEAD(&mnt->mnt_slave_list);
\t\tINIT_HLIST_NODE(&mnt->mnt_slave);
\t\tINIT_HLIST_NODE(&mnt->mnt_mp_list);
\t\tINIT_HLIST_HEAD(&mnt->mnt_stuck_children);
#ifdef CONFIG_FSNOTIFY
\t\tINIT_LIST_HEAD(&mnt->to_notify);
#endif
\t\tRB_CLEAR_NODE(&mnt->mnt_node);
\t\tmnt->mnt.mnt_idmap = &nop_mnt_idmap;
\t}
\treturn mnt;

#ifdef CONFIG_SMP
out_free_devname:
\tkfree_const(mnt->mnt_devname);
#endif
out_free_cache:
\tkmem_cache_free(mnt_cache, mnt);
\treturn NULL;
}

static struct mount *susfs_alloc_non_unshare_ksu_vfsmnt(const char *name)
{
\tstruct mount *mnt = kmem_cache_zalloc(mnt_cache, GFP_KERNEL);
\tint res;

\tif (mnt) {
\t\txa_lock(&mnt_id_xa);
\t\tres = __xa_alloc(&mnt_id_xa, &mnt->mnt_id, mnt,
\t\t\t\t XA_LIMIT(DEFAULT_KSU_MNT_ID, INT_MAX),
\t\t\t\t GFP_KERNEL);
\t\tif (!res)
\t\t\tmnt->mnt_id_unique = mnt_id_ctr + atomic64_inc_return(&sus_mnt_id_ctr);
\t\txa_unlock(&mnt_id_xa);
\t\tif (res)
\t\t\tgoto out_free_cache;

\t\tif (name)
\t\t\tmnt->mnt_devname = kstrdup_const(name, GFP_KERNEL_ACCOUNT);
\t\telse
\t\t\tmnt->mnt_devname = "none";
\t\tif (!mnt->mnt_devname)
\t\t\tgoto out_free_id;

#ifdef CONFIG_SMP
\t\tmnt->mnt_pcp = alloc_percpu(struct mnt_pcp);
\t\tif (!mnt->mnt_pcp)
\t\t\tgoto out_free_devname;

\t\tthis_cpu_add(mnt->mnt_pcp->mnt_count, 1);
#else
\t\tmnt->mnt_count = 1;
\t\tmnt->mnt_writers = 0;
#endif

\t\tINIT_HLIST_NODE(&mnt->mnt_hash);
\t\tINIT_LIST_HEAD(&mnt->mnt_child);
\t\tINIT_LIST_HEAD(&mnt->mnt_mounts);
\t\tINIT_LIST_HEAD(&mnt->mnt_list);
\t\tINIT_LIST_HEAD(&mnt->mnt_expire);
\t\tINIT_LIST_HEAD(&mnt->mnt_share);
\t\tINIT_HLIST_HEAD(&mnt->mnt_slave_list);
\t\tINIT_HLIST_NODE(&mnt->mnt_slave);
\t\tINIT_HLIST_NODE(&mnt->mnt_mp_list);
\t\tINIT_HLIST_HEAD(&mnt->mnt_stuck_children);
#ifdef CONFIG_FSNOTIFY
\t\tINIT_LIST_HEAD(&mnt->to_notify);
#endif
\t\tRB_CLEAR_NODE(&mnt->mnt_node);
\t\tmnt->mnt.mnt_idmap = &nop_mnt_idmap;
\t}
\treturn mnt;

#ifdef CONFIG_SMP
out_free_devname:
\tkfree_const(mnt->mnt_devname);
#endif
out_free_id:
\tmnt_free_id(mnt);
out_free_cache:
\tkmem_cache_free(mnt_cache, mnt);
\treturn NULL;
}
#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT"""

    if "mnt_id_ida" in ns or "mnt->mnt_umounting" in ns:
        ns2, n_ab = re.subn(
            r'#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n'
            r'(?:/\*.*?\*/\n)?'
            r'static struct mount \*susfs_alloc_unshare_ksu_vfsmnt\('
            r'.*?'
            r'kmem_cache_free\(mnt_cache, mnt\);\n\treturn NULL;\n\}\n'
            r'#endif[^\n]*',
            lambda _m: new_alloc_block,
            ns,
            count=1,
            flags=re.DOTALL,
        )
        if n_ab:
            ns = ns2
            ns_changed = True
            print("[AUTO-FIX] Updated susfs_alloc_*_ksu_vfsmnt() to Linux 6.18 mnt_id_xa/hlist API")

    # 7c. Move misplaced `copy_flags |= CL_COPY_MNT_NS;` into copy_mnt_ns()
    m_cmn = get_func_span(ns, r'^struct mnt_namespace \*copy_mnt_ns\(')
    if m_cmn and "CL_COPY_MNT_NS" not in ns[m_cmn[0]:m_cmn[1]]:
        ns_clean, n_rm = re.subn(
            r'#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n\tcopy_flags \|= CL_COPY_MNT_NS;\n#endif[^\n]*\n',
            '',
            ns,
        )
        if n_rm:
            ns = ns_clean
            ns_changed = True
            print("[AUTO-FIX] Removed misplaced CL_COPY_MNT_NS from fs/namespace.c")
        m_cmn = get_func_span(ns, r'^struct mnt_namespace \*copy_mnt_ns\(')
        if m_cmn:
            fn_cmn = ns[m_cmn[0]:m_cmn[1]]
            fn_cmn_new, n_ins = re.subn(
                r'(\tnew = copy_tree\(old, old->mnt\.mnt_root, copy_flags\);\n)',
                '#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n\tcopy_flags |= CL_COPY_MNT_NS;\n#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n' + r'\1',
                fn_cmn,
                count=1,
            )
            if n_ins:
                ns = ns[:m_cmn[0]] + fn_cmn_new + ns[m_cmn[1]:]
                ns_changed = True
                print("[AUTO-FIX] Placed CL_COPY_MNT_NS inside copy_mnt_ns() in fs/namespace.c")

    # 7d. Ensure static atomic64_t sus_mnt_id_ctr exists if used
    if "sus_mnt_id_ctr" in ns and "static atomic64_t sus_mnt_id_ctr" not in ns:
        ns2, n_ctr = re.subn(
            r'(static u64 mnt_id_ctr = MNT_UNIQUE_ID_OFFSET;\n)',
            r'\1#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\nstatic atomic64_t sus_mnt_id_ctr = ATOMIC64_INIT(0);\n#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n',
            ns,
            count=1,
        )
        if n_ctr:
            ns = ns2
            ns_changed = True
            print("[AUTO-FIX] Added sus_mnt_id_ctr declaration in fs/namespace.c")

    if ns_changed:
        ns_p.write_text(ns)
