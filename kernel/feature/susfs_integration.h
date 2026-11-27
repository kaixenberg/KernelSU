/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __KSU_H_SUSFS_INTEGRATION
#define __KSU_H_SUSFS_INTEGRATION

#include <linux/types.h>
#include <linux/cred.h>

#ifdef CONFIG_KSU_SUSFS
void ksu_susfs_cache_sid(void);
void ksu_susfs_handle_setresuid(const struct cred *old, uid_t new_uid);
void ksu_susfs_on_boot_completed(void);
void ksu_susfs_on_packages_changed(void);
#else
static inline void ksu_susfs_cache_sid(void) { }
static inline void ksu_susfs_handle_setresuid(const struct cred *old, uid_t new_uid) { }
static inline void ksu_susfs_on_boot_completed(void) { }
static inline void ksu_susfs_on_packages_changed(void) { }
#endif

#endif
