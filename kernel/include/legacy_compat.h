#ifndef __KSU_H_LEGACY_COMPAT
#define __KSU_H_LEGACY_COMPAT

#include <linux/gfp.h>
#include <linux/types.h>
#include <linux/compiler.h>
#include <linux/version.h>
#include <linux/task_work.h>

/*
 * Linux >= 5.7: task_work_add(task, work, enum task_work_notify_mode)
 * Linux <  5.7: task_work_add(task, work, bool notify)
 * Same approach as KernelSU-Next's compat/kernel_compat.h.
 */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 7, 0)
#ifndef TWA_RESUME
#define TWA_RESUME true
#endif
#endif

/*
 * path_mount() only exists from Linux 5.9. On older kernels it is provided
 * by infra/legacy_compat.c on top of do_mount(), as KernelSU-Next does.
 */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 9, 0)
struct path;
extern int ksu_legacy_path_mount(const char *dev_name, struct path *path, const char *type_page,
                                 unsigned long flags, void *data_page);
#define path_mount ksu_legacy_path_mount
#endif

/*
 * path_umount() is also 5.9+. KSU_HAS_PATH_UMOUNT is set by Kbuild when the
 * kernel tree carries the backport; otherwise umount goes through
 * sys_umount()/ksys_umount() with a kernel-string path, as KernelSU-Next does.
 */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 9, 0) && !defined(KSU_HAS_PATH_UMOUNT)
struct path;
extern int ksu_legacy_path_umount(struct path *path, int flags);
#define path_umount ksu_legacy_path_umount
#endif

/*
 * The *_nofault user accessors were introduced in 5.8 (renamed from the
 * probe_kernel/strncpy_from_unsafe family). Kbuild sets KSU_HAS_*_NOFAULT
 * when a kernel carries a backport so the names are not redefined.
 */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 8, 0)
#ifndef KSU_HAS_STRNCPY_FROM_USER_NOFAULT
extern long ksu_strncpy_from_user_nofault(char *dst, const void __user *unsafe_addr, long count);
#define strncpy_from_user_nofault ksu_strncpy_from_user_nofault
#endif
#ifndef KSU_HAS_COPY_FROM_USER_NOFAULT
extern long ksu_copy_from_user_nofault(void *dst, const void __user *src, size_t size);
#define copy_from_user_nofault ksu_copy_from_user_nofault
#endif
#ifndef KSU_HAS_COPY_TO_USER_NOFAULT
extern long ksu_copy_to_user_nofault(void __user *dst, const void *src, size_t size);
#define copy_to_user_nofault ksu_copy_to_user_nofault
#endif
#endif

/*
 * kvcalloc() is 4.18+. kvmalloc_array() exists from 4.12 and, with
 * __GFP_ZERO, is the same thing. Used for the policydb array copies, which
 * can be large enough that kzalloc() would fail.
 */
#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 18, 0) && !defined(KSU_HAS_KVCALLOC)
#define kvcalloc(n, size, flags) kvmalloc_array((n), (size), (flags) | __GFP_ZERO)
#endif

/*
 * kvrealloc() is 6.12+. sepolicy.c grows the policydb arrays with it.
 */
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 12, 0)
extern void *ksu_compat_kvrealloc(const void *p, size_t oldsize, size_t newsize, gfp_t flags);
#endif

#endif /* __KSU_H_LEGACY_COMPAT */
