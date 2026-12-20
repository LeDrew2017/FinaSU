#include <linux/version.h>

#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/mm.h>
#include <linux/path.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/syscalls.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>

#include "klog.h" // IWYU pragma: keep
#include "legacy_compat.h"

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 9, 0)
/* Mount through do_mount() with the target path rendered as a kernel string. */
#undef path_mount
int ksu_legacy_path_mount(const char *dev_name, struct path *path, const char *type_page, unsigned long flags,
                          void *data_page)
{
    mm_segment_t old_fs;
    long ret;
    char buf[384];
    char *realpath = d_path(path, buf, sizeof(buf));

    if (IS_ERR(realpath)) {
        pr_err("path_mount: d_path failed: %ld\n", PTR_ERR(realpath));
        return PTR_ERR(realpath);
    }

    old_fs = get_fs();
    set_fs(KERNEL_DS);
    ret = do_mount(dev_name, (const char __user *)realpath, type_page, flags, data_page);
    set_fs(old_fs);
    return ret;
}

#ifndef KSU_HAS_PATH_UMOUNT
/* Umount through sys_umount() with the target path rendered as a kernel string. */
int ksu_legacy_path_umount(struct path *path, int flags)
{
    mm_segment_t old_fs;
    long ret;
    char buf[384];
    char *realpath = d_path(path, buf, sizeof(buf));

    if (IS_ERR(realpath)) {
        pr_err("path_umount: d_path failed: %ld\n", PTR_ERR(realpath));
        return PTR_ERR(realpath);
    }

    old_fs = get_fs();
    set_fs(KERNEL_DS);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 17, 0)
    ret = ksys_umount((char __user *)realpath, flags);
#else
    ret = sys_umount((char __user *)realpath, flags);
#endif
    set_fs(old_fs);
    return ret;
}
#endif /* !KSU_HAS_PATH_UMOUNT */
#endif /* < 5.9 */

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 8, 0)
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0)
#define KSU_ACCESS_OK(type, addr, size) access_ok(addr, size)
#else
#define KSU_ACCESS_OK(type, addr, size) access_ok(type, addr, size)
#endif

#ifndef KSU_HAS_STRNCPY_FROM_USER_NOFAULT
/*
 * Same contract as the 5.8 helper: returns the string length including the
 * trailing NUL, truncates (and NUL-terminates) at count, <0 on fault.
 */
long ksu_strncpy_from_user_nofault(char *dst, const void __user *unsafe_addr, long count)
{
    mm_segment_t old_fs = get_fs();
    long ret;

    if (unlikely(count <= 0))
        return 0;

    set_fs(USER_DS);
    pagefault_disable();
    ret = strncpy_from_user(dst, unsafe_addr, count);
    pagefault_enable();
    set_fs(old_fs);

    if (ret >= count) {
        ret = count;
        dst[ret - 1] = '\0';
    } else if (ret > 0) {
        ret++;
    }

    return ret;
}
#endif

#ifndef KSU_HAS_COPY_FROM_USER_NOFAULT
long ksu_copy_from_user_nofault(void *dst, const void __user *src, size_t size)
{
    mm_segment_t old_fs = get_fs();
    long ret = -EFAULT;

    set_fs(USER_DS);
    if (KSU_ACCESS_OK(VERIFY_READ, src, size)) {
        pagefault_disable();
        ret = __copy_from_user_inatomic(dst, src, size);
        pagefault_enable();
    }
    set_fs(old_fs);

    return ret ? -EFAULT : 0;
}
#endif

#ifndef KSU_HAS_COPY_TO_USER_NOFAULT
long ksu_copy_to_user_nofault(void __user *dst, const void *src, size_t size)
{
    mm_segment_t old_fs = get_fs();
    long ret = -EFAULT;

    set_fs(USER_DS);
    if (KSU_ACCESS_OK(VERIFY_WRITE, dst, size)) {
        pagefault_disable();
        ret = __copy_to_user_inatomic(dst, src, size);
        pagefault_enable();
    }
    set_fs(old_fs);

    return ret ? -EFAULT : 0;
}
#endif
#endif /* < 5.8 */

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 12, 0)
/* kvrealloc() backport, see mm/util.c; the caller passes the old size. */
void *ksu_compat_kvrealloc(const void *p, size_t oldsize, size_t newsize, gfp_t flags)
{
    void *newp;

    if (oldsize >= newsize)
        return (void *)p;
    newp = kvmalloc(newsize, flags);
    if (!newp)
        return NULL;
    if (p)
        memcpy(newp, p, oldsize);
    kvfree(p);
    return newp;
}
#endif
