// SPDX-License-Identifier: GPL-2.0-only
// trace_hook.c —— 内核态文件访问追踪（基于 hook_engine 的 inline hook）
//
// 用途：抓取指定进程（默认含 "sgame" 的 comm）在内核里做了哪些文件/路径访问。
// 通过 inline hook 拦截 do_faccessat / filp_open 两个内核函数。
//
// 注意 hook_engine 的字段语义（见 hook_engine.h）：
//   origin_addr  = 被替换的目标函数地址（内核符号地址）
//   replace_addr = 替换函数地址（我们自己写的 hook_xxx）
//   relo_addr    = 跳板缓冲区地址（存重定位后的原指令 + 跳回）
//   origin_insts = [out] 保存被覆盖的原指令
//   hook_prepare() 会读取 origin_addr 处最多 TRAMPOLINE_MAX_NUM 条指令并重定位。
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/slab.h>
#include <linux/ktime.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#include <linux/mm.h>

#include "hook_engine.h"
#include "kallsym.h"
#include "log.h"

/* 每个函数需要 1 条跳板（relo），最多 41 条 4 字节指令 = 164 字节 + 余量。
 * 用 vmalloc 拿到可执行（指令缓存一致）的页。缓冲区必须 >= RELOCATE_INST_NUM*4，
 * 否则 hook_engine_write_relo() 会把 relo_insts[] 写爆。
 */
#define TRACE_TRAMP_BYTES 256

struct hit_rec {
	pid_t pid;
	char comm[16];
	char path[256];
};

#define TRACE_MAX_HITS 4096

static struct hit_rec *g_hits;
static atomic_t g_hit_cnt = ATOMIC_INIT(0);

static hook_t hk_access;
static hook_t hk_open;
static int (*orig_faccessat)(int dfd, const char __user *fn, int mode);
static struct file *(*orig_filp_open)(const char *fn, int flags, umode_t mode);
static int g_hooked_access;
static int g_hooked_open;

static int is_target(void)
{
	return strstr(current->comm, "sgame") != NULL;
}

static void record_hit(const char *path)
{
	int idx;
	struct hit_rec *r;

	if (!path || !g_hits)
		return;
	idx = atomic_inc_return(&g_hit_cnt) - 1;
	if (idx < 0 || idx >= TRACE_MAX_HITS)
		return;

	r = &g_hits[idx];
	r->pid = current->pid;
	memcpy(r->comm, current->comm, sizeof(r->comm) - 1);
	r->comm[sizeof(r->comm) - 1] = 0;
	strscpy(r->path, path, sizeof(r->path));
}

static int hook_faccessat(int dfd, const char __user *filename, int mode)
{
	char kbuf[256];

	if (is_target() && filename) {
		if (copy_from_user(kbuf, filename, sizeof(kbuf) - 1) == 0) {
			kbuf[sizeof(kbuf) - 1] = 0;
			record_hit(kbuf);
		}
	}
	return orig_faccessat(dfd, filename, mode);
}

static struct file *hook_filp_open(const char *filename, int flags, umode_t mode)
{
	if (is_target() && filename)
		record_hit(filename);
	return orig_filp_open(filename, flags, mode);
}

/* 安装单个 inline hook。
 *
 * @hk    hook 上下文
 * @sym   内核符号名
 * @repl  替换函数
 * @orig  输出：跳板地址（原函数被重定位后的入口）
 */
static int install_one(hook_t *hk, const char *sym, void *repl, void **orig)
{
	unsigned long addr;
	unsigned long relo;
	hook_err_t e;
	unsigned long res[3];
	int n;

	addr = kallsym_lookup(sym);
	if (!addr) {
		LOGW("trace_hook: symbol not found: %s\n", sym);
		return -ENOENT;
	}

	/* 跳板缓冲区必须落在内核可执行地址区间（relo_in_tramp 用高位置位判定）。 */
	relo = (unsigned long)vmalloc(TRACE_TRAMP_BYTES);
	if (!relo) {
		LOGE("trace_hook: vmalloc(%u) failed\n", TRACE_TRAMP_BYTES);
		return -ENOMEM;
	}

	memset(hk, 0, sizeof(*hk));
	hk->func_addr = addr;
	hk->origin_addr = addr;
	hk->replace_addr = (u64)repl;
	hk->relo_addr = relo;

	e = hook_prepare(hk);
	if (e != HOOK_NO_ERR) {
		LOGW("trace_hook: hook_prepare(%s) err=%d\n", sym, e);
		vfree((void *)relo);
		return -EINVAL;
	}

	hook_install(hk);
	LOGI("trace_hook: hooked %s @ %lx -> %px, tramp %lx\n",
	     sym, addr, repl, relo);

	(void)n;
	(void)res;
	*orig = (void *)relo;
	return 0;
}

int trace_hook_init(void)
{
	int rc = 0;
	unsigned long access_addr, open_addr;

	if (g_hits)
		return 0; /* idempotent */

	g_hits = kvzalloc(sizeof(struct hit_rec) * TRACE_MAX_HITS, GFP_KERNEL);
	if (!g_hits)
		return -ENOMEM;

	access_addr = kallsym_lookup("do_faccessat");
	open_addr = kallsym_lookup("filp_open");

	if (access_addr) {
		rc = install_one(&hk_access, "do_faccessat",
				 (void *)hook_faccessat,
				 (void **)&orig_faccessat);
		g_hooked_access = (rc == 0);
	} else {
		LOGW("trace_hook: do_faccessat not resolvable\n");
	}

	if (open_addr) {
		rc = install_one(&hk_open, "filp_open",
				 (void *)hook_filp_open,
				 (void **)&orig_filp_open);
		g_hooked_open = (rc == 0);
	} else {
		LOGW("trace_hook: filp_open not resolvable\n");
	}

	LOGI("trace_hook: ready access=%d open=%d\n",
	     g_hooked_access, g_hooked_open);

	if (!g_hooked_access && !g_hooked_open) {
		kvfree(g_hits);
		g_hits = NULL;
		return -ENOENT;
	}
	return 0;
}

void trace_hook_exit(void)
{
	int n = atomic_read(&g_hit_cnt);
	int i;

	if (g_hooked_access) {
		hook_remove(&hk_access);
		vfree((void *)hk_access.relo_addr);
		g_hooked_access = 0;
	}
	if (g_hooked_open) {
		hook_remove(&hk_open);
		vfree((void *)hk_open.relo_addr);
		g_hooked_open = 0;
	}

	LOGI("trace_hook: captured %d hits\n", n);
	for (i = 0; i < n && i < TRACE_MAX_HITS; i++)
		LOGI("THIT|%d|%s|%s\n", g_hits[i].pid, g_hits[i].comm, g_hits[i].path);

	kvfree(g_hits);
	g_hits = NULL;
}