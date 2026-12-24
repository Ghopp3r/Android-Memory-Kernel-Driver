// SPDX-License-Identifier: GPL-2.0-only
// trace_hook.h — kernel-side file-access tracing via hook_engine inline hooks.
#ifndef DRIVER_TRACE_HOOK_H
#define DRIVER_TRACE_HOOK_H

#include <linux/types.h>

/* Install inline hooks on do_faccessat / filp_open, filtered by comm.
 * Idempotent: returns 0 when already installed. Returns -ENOENT when no hook
 * could be installed (neither symbol resolved / negotiated).
 */
int trace_hook_init(void);

/* Restore hooked functions, dump captured paths to dmesg, free buffers.
 * Safe to call when init never succeeded.
 */
void trace_hook_exit(void);

#endif /* DRIVER_TRACE_HOOK_H */
