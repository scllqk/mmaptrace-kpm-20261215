/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Read-only PROT_EXEC mmap/mprotect tracer for locating anonymous code pages. */

#include <compiler.h>
#include <kpmodule.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <uapi/asm-generic/unistd.h>
#include <syscall.h>
#include <asm/current.h>
#include <kputils.h>
#include <linux/kernel.h>

#ifndef KPM_MODULE_INFO
#define KPM_MODULE_INFO(name, version, license, author, description) \
    KPM_NAME(name);                                                  \
    KPM_VERSION(version);                                            \
    KPM_LICENSE(license);                                            \
    KPM_AUTHOR(author);                                              \
    KPM_DESCRIPTION(description)
#endif

KPM_MODULE_INFO("mmaptrace", "1.0.2", "GPL v2", "ScllQk",
                "Read-only PROT_EXEC mmap/mprotect caller tracer");

#define TRACE_PROT_EXEC 0x4
#define TRACE_MAX 4096
#ifndef __NR_mmap
#define __NR_mmap 222
#endif
#ifndef __NR_mprotect
#define __NR_mprotect 226
#endif

enum pid_type
{
    PIDTYPE_PID,
    PIDTYPE_TGID,
    PIDTYPE_PGID,
    PIDTYPE_SID,
    PIDTYPE_MAX,
};
struct pid_namespace;
pid_t (*mt_task_pid_nr_ns)(struct task_struct *task, enum pid_type type,
                           struct pid_namespace *ns) = 0;

static int target_tgid = 0;
static unsigned long trace_count = 0;
static unsigned long dropped_count = 0;

static int mt_parse_pid(const char *s)
{
    int v = 0;
    if (!s)
        return 0;
    while (*s >= '0' && *s <= '9') {
        v = v * 10 + (*s - '0');
        s++;
        if (v > 0x7fffffff)
            return 0;
    }
    return v;
}

static int mt_tgid(void)
{
    if (!mt_task_pid_nr_ns)
        return -1;
    return mt_task_pid_nr_ns(current, PIDTYPE_TGID, 0);
}

/* arm64 struct pt_regs: pc is after 31 x registers + sp => 0x100. */
static unsigned long mt_caller_pc(hook_fargs0_t *a)
{
    void *regs;
    if (!has_syscall_wrapper)
        return 0;
    regs = (void *)a->args[0];
    if (!regs)
        return 0;
    return *(unsigned long *)((char *)regs + 0x100);
}

/* arm64 struct pt_regs: lr is right before sp/pc => 0xF0. */
static unsigned long mt_caller_lr(hook_fargs0_t *a)
{
    void *regs;
    if (!has_syscall_wrapper)
        return 0;
    regs = (void *)a->args[0];
    if (!regs)
        return 0;
    return *(unsigned long *)((char *)regs + 0xF0);
}

static int mt_trace_allowed(int tgid)
{
    if (target_tgid != 0 && tgid != target_tgid)
        return 0;
    if (trace_count >= TRACE_MAX) {
        dropped_count++;
        return 0;
    }
    trace_count++;
    return 1;
}

static void mt_before_mmap(hook_fargs6_t *args, void *udata)
{
    unsigned long prot = (unsigned long)syscall_argn(args, 2);
    unsigned long flags = (unsigned long)syscall_argn(args, 3);
    long fd = (long)syscall_argn(args, 4);
    int tgid = mt_tgid();

    (void)udata;
    args->local.data0 = prot;
    args->local.data1 = flags;
    args->local.data2 = (uint64_t)syscall_argn(args, 1);
    args->local.data3 = mt_caller_pc((hook_fargs0_t *)args);
    args->local.data4 = (uint64_t)tgid;
    args->local.data5 = mt_caller_lr((hook_fargs0_t *)args);

    if (!(prot & TRACE_PROT_EXEC) || !mt_trace_allowed(tgid))
        return;

    pr_info("[mmaptrace] mmap tgid=%d pc=%lx lr=%lx len=%lu prot=%lx flags=%lx fd=%ld\n",
            tgid, args->local.data3, args->local.data5,
            args->local.data2, prot, flags, fd);
}

static void mt_after_mmap(hook_fargs6_t *args, void *udata)
{
    unsigned long prot = (unsigned long)args->local.data0;
    int tgid = (int)args->local.data4;

    (void)udata;
    if (!(prot & TRACE_PROT_EXEC))
        return;
    if (target_tgid != 0 && tgid != target_tgid)
        return;

    pr_info("[mmaptrace] mmap-ret tgid=%d pc=%lx lr=%lx ret=%lx\n",
            tgid, args->local.data3, args->local.data5, args->ret);
}

static void mt_before_mprotect(hook_fargs3_t *args, void *udata)
{
    unsigned long prot = (unsigned long)syscall_argn(args, 2);
    int tgid = mt_tgid();

    (void)udata;
    if (!(prot & TRACE_PROT_EXEC) || !mt_trace_allowed(tgid))
        return;

    pr_info("[mmaptrace] mprotect tgid=%d pc=%lx lr=%lx addr=%lx len=%lu prot=%lx\n",
            tgid, mt_caller_pc((hook_fargs0_t *)args),
            mt_caller_lr((hook_fargs0_t *)args),
            (unsigned long)syscall_argn(args, 0),
            (unsigned long)syscall_argn(args, 1), prot);
}

static long mmaptrace_init(const char *args, const char *event, void *__user reserved)
{
    hook_err_t err;

    (void)event;
    (void)reserved;
    pr_info("[mmaptrace] init args=%s\n", args ? args : "(null)");

    mt_task_pid_nr_ns = (typeof(mt_task_pid_nr_ns))
        kallsyms_lookup_name("__task_pid_nr_ns");
    if (!mt_task_pid_nr_ns) {
        pr_err("[mmaptrace] __task_pid_nr_ns not found\n");
        return -1;
    }

    target_tgid = mt_parse_pid(args);

    err = hook_syscalln(__NR_mmap, 6, mt_before_mmap, mt_after_mmap, 0);
    if (err) {
        pr_err("[mmaptrace] hook mmap failed: %d\n", err);
        return -1;
    }
    err = hook_syscalln(__NR_mprotect, 3, mt_before_mprotect, 0, 0);
    if (err) {
        pr_err("[mmaptrace] hook mprotect failed: %d\n", err);
        unhook_syscalln(__NR_mmap, mt_before_mmap, mt_after_mmap);
        return -1;
    }

    pr_info("[mmaptrace] installed mmap+mprotect target=%d cap=%u\n",
            target_tgid, TRACE_MAX);
    return 0;
}

static long mmaptrace_control(const char *args, char *__user out_msg, int outlen)
{
    char buf[128];
    int old = target_tgid;

    target_tgid = mt_parse_pid(args);
    trace_count = 0;
    dropped_count = 0;
    snprintf(buf, sizeof(buf), "target %d -> %d traced=%lu dropped=%lu",
             old, target_tgid, trace_count, dropped_count);
    pr_info("[mmaptrace] ctl0 %s\n", buf);
    if (out_msg && outlen > 0) {
        int len = strlen(buf);
        if (len >= outlen)
            len = outlen - 1;
        compat_copy_to_user(out_msg, buf, len + 1);
    }
    return 0;
}

static long mmaptrace_exit(void *__user reserved)
{
    (void)reserved;
    unhook_syscalln(__NR_mmap, mt_before_mmap, mt_after_mmap);
    unhook_syscalln(__NR_mprotect, mt_before_mprotect, 0);
    pr_info("[mmaptrace] exit traced=%lu dropped=%lu\n", trace_count, dropped_count);
    return 0;
}

KPM_INIT(mmaptrace_init);
KPM_CTL0(mmaptrace_control);
KPM_EXIT(mmaptrace_exit);
